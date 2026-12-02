//! Long-lived PIR worker.
//!
//! Holds one epoch's database and its offline precomputation, and answers
//! queries against it. The offline phase is expensive and the database is
//! hundreds of megabytes, so this is a persistent process rather than a
//! per-query invocation.
//!
//! Framing is length-prefixed binary on stdin/stdout. Queries and expansion
//! parameters are hundreds of kilobytes, and base64 inside JSON would inflate
//! them for no benefit.
//!
//! The worker never learns which row a query selects. That is the whole point of
//! the scheme, and nothing here inspects or logs a query's contents.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};

use spiral_rs::aligned_memory::AlignedMemory64;
use spiral_rs::params::Params;
use spiral_rs::poly::PolyMatrixNTT;

use ypir::params::{params_for_scenario_simplepir, GetQPrime};
use ypir::qorc_spool::{pack_record_into, wire, words_for_bytes};
use ypir::server::{DbRowsPadded, OfflinePrecomputedValues, YServer};

const OP_BUILD: u8 = 1;
const OP_ANSWER: u8 = 2;
const OP_INFO: u8 = 3;
const OP_ANSWER_BATCH: u8 = 4;
const OP_EXPORT_SPOOL_RECORDS: u8 = 5;

const STATUS_OK: u8 = 0;
const STATUS_ERROR: u8 = 1;

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_ANSWER_FRAME_BYTES: usize = 760 * 1024;
const MAX_PUB_PARAM_MATRICES: usize = 64;
const MAX_BATCH_QUERIES: usize = 16;
const SPOOL_ROW_BYTES: usize = 16 * 1024;
const SPOOL_RECORD_BYTES: usize = 132_668;
const MAX_EXPORTED_RECORDS: usize = 16;

struct Loaded {
    epoch: u32,
    params: &'static Params,
    db_rows: usize,
    db_cols: usize,
    entry_bytes: usize,
    row_count: usize,
    server: YServer<'static, u16>,
    offline: OfflinePrecomputedValues<'static>,
}

fn read_frame(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match input.read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; length];
    input.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn write_frame(output: &mut impl Write, status: u8, payload: &[u8]) -> io::Result<()> {
    let length = (payload.len() + 1) as u32;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(&[status])?;
    output.write_all(payload)?;
    output.flush()
}

fn bounded_answer(response: Vec<u8>) -> Result<Vec<u8>, String> {
    if response.is_empty() || response.len() > MAX_ANSWER_FRAME_BYTES {
        return Err("PIR answer exceeds the anonymous response cell".to_string());
    }
    Ok(response)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)
}

/// Builds the database for one epoch from a flat file of fixed size records.
fn build(payload: &[u8], loaded: Option<&Loaded>) -> Result<Loaded, String> {
    let epoch = read_u32(payload, 0).ok_or("missing epoch")?;
    let count = read_u32(payload, 4).ok_or("missing count")? as usize;
    let entry_bytes = read_u32(payload, 8).ok_or("missing entry size")? as usize;
    let path = std::str::from_utf8(payload.get(12..).ok_or("missing path")?)
        .map_err(|_| "path is not utf-8")?;

    if count == 0 || count > 1 << 20 {
        return Err("unreasonable record count".to_string());
    }
    if entry_bytes == 0 || entry_bytes > 1 << 20 {
        return Err("unreasonable entry size".to_string());
    }

    let file = File::open(path).map_err(|error| format!("cannot read records: {error}"))?;
    let size = file
        .metadata()
        .map_err(|error| format!("cannot stat records: {error}"))?
        .len();
    let expected = count as u64 * entry_bytes as u64;
    if size != expected {
        return Err(format!("record file is {size} bytes, expected {expected}"));
    }

    let padded_rows = count.next_power_of_two().max(2048);
    // Both the database and its precomputation borrow the shape parameters.
    let params = loaded
        .filter(|state| state.db_rows == padded_rows && state.entry_bytes == entry_bytes)
        .map(|state| state.params)
        .unwrap_or_else(|| Box::leak(Box::new(params_for_scenario_simplepir(padded_rows, entry_bytes * 8))));
    let pt_bits = (params.pt_modulus as f64).log2().floor() as usize;
    let db_rows = 1usize << (params.db_dim_1 + params.poly_len_log2);
    let db_cols = params.instances * params.poly_len;

    if count > db_rows {
        return Err(format!("{count} records exceed {db_rows} rows"));
    }

    let server = {
        let mut reader = BufReader::with_capacity(1024 * 1024, file);
        let mut record = vec![0; entry_bytes];
        let database = YServer::<u16>::new_simplepir_from_rows(params, count, |row| {
            reader.read_exact(&mut record)?;
            pack_record_into(&record, pt_bits, row);
            Ok::<_, io::Error>(())
        })
        .map_err(|error| format!("cannot read records: {error}"))?;
        if reader
            .read(&mut [0])
            .map_err(|error| format!("cannot read records: {error}"))? != 0
        {
            return Err("record file grew during build".to_string());
        }
        database
    };
    let offline = server.perform_offline_precomputation_simplepir(None);

    Ok(Loaded {
        epoch,
        params,
        db_rows,
        db_cols,
        entry_bytes,
        row_count: count,
        server,
        offline,
    })
}

/// Reconstruct public spool records from the already packed snapshot.
fn export_spool_records(state: &Loaded, payload: &[u8]) -> Result<Vec<u8>, String> {
    let rows_per_record = SPOOL_RECORD_BYTES.div_ceil(SPOOL_ROW_BYTES);
    if state.entry_bytes != SPOOL_ROW_BYTES || state.row_count % rows_per_record != 0 ||
        read_u32(payload, 0) != Some(state.epoch) || payload.len() < 8 ||
        payload.len() > 4 + 4 * MAX_EXPORTED_RECORDS || payload.len() % 4 != 0
    {
        return Err("invalid spool export request".to_string());
    }

    let indices = payload[4..].chunks_exact(4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
        .collect::<Vec<_>>();
    if indices.iter().any(|&index| index >= state.row_count / rows_per_record) {
        return Err("spool record index out of range".to_string());
    }

    let pt_bits = state.params.pt_modulus.ilog2() as usize;
    let mut response = vec![0; indices.len() * SPOOL_RECORD_BYTES];
    for (record, index) in response.chunks_exact_mut(SPOOL_RECORD_BYTES).zip(indices) {
        for (offset, destination) in record.chunks_mut(SPOOL_ROW_BYTES).enumerate() {
            let row = index * rows_per_record + offset;
            let mut pending = 0u32;
            let mut pending_bits = 0;
            let columns = words_for_bytes(destination.len(), pt_bits);
            let mut output = destination.iter_mut();
            for col in 0..columns {
                pending |= u32::from(state.server.get_elem(row, col)) << pending_bits;
                pending_bits += pt_bits;
                while pending_bits >= 8 {
                    if let Some(byte) = output.next() {
                        *byte = pending as u8;
                    }
                    pending >>= 8;
                    pending_bits -= 8;
                }
            }
        }
    }
    Ok(response)
}

fn answer(loaded: &Loaded, payload: &[u8]) -> Result<Vec<u8>, String> {
    let epoch = read_u32(payload, 0).ok_or("missing epoch")?;
    if epoch != loaded.epoch {
        return Err(format!("epoch {epoch} is not loaded"));
    }
    let query_len = read_u32(payload, 4).ok_or("missing query length")? as usize;
    let query_bytes = payload.get(8..8 + query_len).ok_or("truncated query")?;
    let pub_param_bytes = payload.get(8 + query_len..).ok_or("truncated parameters")?;

    let query = decode_query(loaded, query_bytes)?;
    let pub_params = decode_public_parameters(loaded.params, pub_param_bytes)?;
    let response = loaded.server.perform_online_computation_simplepir(
        query.as_slice(),
        &loaded.offline,
        &[&pub_params],
        None,
    );
    Ok(encode_answer(&response))
}

fn decode_query(loaded: &Loaded, query_bytes: &[u8]) -> Result<AlignedMemory64, String> {
    let query = wire::decode_u64s(query_bytes).ok_or("malformed query")?;
    if query.len() != loaded.db_rows {
        return Err(format!(
            "query covers {} rows, database has {}",
            query.len(),
            loaded.db_rows
        ));
    }

    let mut packed = AlignedMemory64::new(loaded.params.db_rows_padded());
    packed.as_mut_slice()[..loaded.db_rows].copy_from_slice(&query);
    Ok(packed)
}

fn decode_public_parameters<'a>(
    params: &'a Params,
    bytes: &[u8],
) -> Result<Vec<PolyMatrixNTT<'a>>, String> {
    let matrices = wire::decode_matrices(params, bytes, MAX_PUB_PARAM_MATRICES)
        .ok_or("malformed expansion parameters")?;
    if matrices.len() != params.poly_len_log2
        || matrices
            .iter()
            .any(|matrix| matrix.rows != 1 || matrix.cols != params.t_exp_left)
    {
        return Err("invalid expansion parameter shape".to_string());
    }
    Ok(matrices)
}

fn encode_answer(response: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(response.len() as u32).to_le_bytes());
    for part in response {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn answer_batch(loaded: &Loaded, payload: &[u8]) -> Result<Vec<u8>, String> {
    let epoch = read_u32(payload, 0).ok_or("missing epoch")?;
    if epoch != loaded.epoch {
        return Err(format!("epoch {epoch} is not loaded"));
    }
    let query_len = read_u32(payload, 4).ok_or("missing query length")? as usize;
    let query_bytes = payload
        .get(8..8 + query_len)
        .ok_or("truncated query batch")?;
    let pub_param_bytes = payload.get(8 + query_len..).ok_or("truncated parameters")?;
    let queries = wire::decode_batch(query_bytes, MAX_BATCH_QUERIES, MAX_FRAME_BYTES)
        .ok_or("malformed query batch")?;
    let packed = queries
        .iter()
        .map(|query| decode_query(loaded, query))
        .collect::<Result<Vec<_>, _>>()?;
    let pub_params = decode_public_parameters(loaded.params, pub_param_bytes)?;
    let answers = loaded
        .server
        .perform_online_computation_simplepir_batch(&packed, &loaded.offline, &pub_params)
        .iter()
        .map(|answer| encode_answer(answer))
        .collect::<Vec<_>>();
    Ok(wire::encode_batch(&answers))
}

fn info(loaded: Option<&Loaded>) -> Vec<u8> {
    let mut out = Vec::new();
    match loaded {
        Some(state) => {
            out.extend_from_slice(&state.epoch.to_le_bytes());
            out.extend_from_slice(&(state.db_rows as u32).to_le_bytes());
            out.extend_from_slice(&(state.db_cols as u32).to_le_bytes());
            out.extend_from_slice(&(state.entry_bytes as u32).to_le_bytes());
            out.extend_from_slice(&state.params.get_q_prime_1().to_le_bytes());
            out.extend_from_slice(&state.params.get_q_prime_2().to_le_bytes());
        }
        None => out.extend_from_slice(&u32::MAX.to_le_bytes()),
    }
    out
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();

    let mut loaded: Option<Loaded> = None;

    while let Some(frame) = read_frame(&mut input)? {
        let op = frame[0];
        let payload = &frame[1..];
        let result = match op {
            OP_BUILD => match build(payload, loaded.as_ref()) {
                Ok(state) => {
                    let response = info(Some(&state));
                    loaded = Some(state);
                    Ok(response)
                }
                Err(error) => Err(error),
            },
            OP_ANSWER => match loaded.as_ref() {
                Some(state) => answer(state, payload).and_then(bounded_answer),
                None => Err("no database loaded".to_string()),
            },
            OP_INFO => Ok(info(loaded.as_ref())),
            OP_ANSWER_BATCH => match loaded.as_ref() {
                Some(state) => answer_batch(state, payload).and_then(bounded_answer),
                None => Err("no database loaded".to_string()),
            },
            OP_EXPORT_SPOOL_RECORDS => match loaded.as_ref() {
                Some(state) => export_spool_records(state, payload),
                None => Err("no database loaded".to_string()),
            },
            _ => Err(format!("unknown operation {op}")),
        };

        match result {
            Ok(response) => write_frame(&mut output, STATUS_OK, &response)?,
            Err(error) => write_frame(&mut output, STATUS_ERROR, error.as_bytes())?,
        }
    }
    Ok(())
}
