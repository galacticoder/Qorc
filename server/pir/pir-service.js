import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blake3 } from '@noble/hashes/blake3.js';

import {
  SPOOL_PIR_RECORD_BYTES,
  SPOOL_PIR_ROW_BYTES,
  SPOOL_PIR_ROWS_PER_RECORD,
} from '../../shared/spool-pir-layout.js';
import { SPOOL_TAG_INDEX_POLL_INTERVAL_MS } from '../../shared/spool-tag-protocol.js';
import { INVALID_PIR_EPOCH_MESSAGE } from '../config/error-codes.js';
import { readGlobalMixPirSnapshot } from '../routing/blind-router.js';
import { UTF8_ENCODER } from '../utils/encoding.js';
import { createPirBuildFile, PirWorkerClient } from './pir-worker-client.js';
import { PROTOCOL_KEYS } from '../config/protocol-keys.js';
import { HASH_OUTPUT_BYTES } from '../../shared/crypto-sizes.js';
import { SPOOL_PIR_LAYOUT } from '../../shared/protocol-keys.js';

const PIR_SNAPSHOT_MIN_REFRESH_MS = Math.max(SPOOL_TAG_INDEX_POLL_INTERVAL_MS, 180_000);
const PIR_RECORDS_PER_WRITE = 16;
const PIR_PADDED_RECORD_BYTES = SPOOL_PIR_ROW_BYTES * SPOOL_PIR_ROWS_PER_RECORD;

const moduleDir = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WORKER_PATH = path.resolve(
  moduleDir,
  '../../workers/ypir/target/release/qorc-pir-worker'
);

/**
 * Two fixed worker slots retain published snapshot and its predecessor
 */
let slots = [];
let publishedSlot = null;
let refreshPromise = null;
let lastRefreshAt = 0;
let started = false;

export function pirWorkerPath() {
  return process.env.QORC_PIR_WORKER_PATH || DEFAULT_WORKER_PATH;
}

function createSlot(worker) {
  return { worker, snapshot: null, building: false, activeAnswers: 0 };
}

function snapshotEpoch(source) {
  const hasher = blake3.create({ dkLen: HASH_OUTPUT_BYTES });
  hasher.update(UTF8_ENCODER.encode(`${PROTOCOL_KEYS.PIR_SNAPSHOT}\0${SPOOL_PIR_LAYOUT}\0`));
  for (let index = 0; index < source.ids.length; index += 1) {
    hasher.update(UTF8_ENCODER.encode(source.ids[index]));
    hasher.update(UTF8_ENCODER.encode(source.tags[index]));
    hasher.update(UTF8_ENCODER.encode(source.probes[index]));
  }
  const digest = hasher.digest();
  try {
    const epoch = new DataView(digest.buffer, digest.byteOffset, digest.byteLength)
      .getUint32(0, false);
      
    return epoch === 0xFFFF_FFFF ? 0xFFFF_FFFE : epoch;
  } finally {
    digest.fill(0);
  }
}

async function writePirRecords(output, records, checkSlot) {
  const batch = Buffer.alloc(PIR_RECORDS_PER_WRITE * PIR_PADDED_RECORD_BYTES);
  let offset = 0;
  try {
    for await (const record of records) {
      checkSlot();
      if (!Buffer.isBuffer(record) || record.length !== SPOOL_PIR_RECORD_BYTES) {
        throw new Error('Invalid fixed-width PIR spool record');
      }
      record.copy(batch, offset);
      offset += PIR_PADDED_RECORD_BYTES;
      if (offset === batch.length) {
        await output.writeFile(batch);
        offset = 0;
      }
    }
    if (offset > 0) await output.writeFile(batch.subarray(0, offset));
  } finally {
    batch.fill(0);
  }
}

async function prepareBuildSlot(slot) {
  if (slot.worker.loadedEpoch === null) {
    await slot.worker.start();
    return;
  }
  
  await slot.worker.restart();
}

export async function startPirService() {
  if (started) return;
  const binaryPath = pirWorkerPath();
  const first = new PirWorkerClient(binaryPath);
  const second = new PirWorkerClient(binaryPath);
  try {
    await first.start();
    await second.start();
  } catch (error) {
    await first.stop().catch(() => { });
    await second.stop().catch(() => { });
    const repairInstruction = process.env.QORC_PIR_WORKER_PATH
      ? 'Rebuild the server image or correct QORC_PIR_WORKER_PATH.'
      : 'Build it with `pnpm build:pir` or set QORC_PIR_WORKER_PATH.';
    throw new Error(
      `PIR worker is unavailable at ${binaryPath}: ${error?.message ?? error}. ` +
      'Small spool entries are served only by PIR, so ongoing messages cannot be ' +
      `delivered until this is fixed. ${repairInstruction}`
    );
  }
  slots = [createSlot(first), createSlot(second)];
  publishedSlot = null;
  refreshPromise = null;
  lastRefreshAt = 0;
  started = true;
}

export async function stopPirService() {
  const workers = slots.map((slot) => slot.worker);
  const pending = refreshPromise;
  slots = [];
  publishedSlot = null;
  refreshPromise = null;
  lastRefreshAt = 0;
  started = false;
  await Promise.all(workers.map((worker) => worker.stop()));
  if (pending) {
    await pending.catch(() => { });
    // A worker start can finish after the initial stop.
    await Promise.all(workers.map((worker) => worker.stop()));
  }
}

function availableBuildSlot() {
  return slots.find((slot) => (
    slot !== publishedSlot && !slot.building && slot.activeAnswers === 0
  )) || null;
}

async function buildAndPublishSnapshot(now) {
  const previous = publishedSlot;
  const slot = previous === null ? slots[0] : availableBuildSlot();
  if (!slot) return publishedSlot?.snapshot?.epoch ?? null;
  slot.building = true;
  let staged = null;
  slot.snapshot = null;
  const startedAt = Date.now();
  const checkSlot = () => {
    if (!slots.includes(slot)) throw new Error('PIR snapshot build was stopped');
  };
  try {
    const priorSnapshot = previous?.worker.loadedEpoch === previous?.snapshot?.epoch
      ? previous?.snapshot : null;
    let exportAvailable = Boolean(priorSnapshot?.records);
    const source = await readGlobalMixPirSnapshot(now, priorSnapshot, async (records) => {
      checkSlot();
      staged = await createPirBuildFile();
      await writePirRecords(staged.output, records, checkSlot);
      await staged.output.close();
    }, async positions => {
      checkSlot();
      if (!exportAvailable || previous.activeAnswers !== 0) return null;
      try {
        return await previous.worker.exportSpoolRecords(priorSnapshot.epoch, positions);
      } catch {
        exportAvailable = false;
        return null;
      }
    });
    checkSlot();
    const preparationMs = Date.now() - startedAt;
    if (source.records === null) {
      await prepareBuildSlot(slot);
      checkSlot();
      lastRefreshAt = Date.now();
      return publishedSlot.snapshot.epoch;
    }

    const epoch = snapshotEpoch(source);
    console.log('[PIR] Spool snapshot build started', {
      epoch,
      records: source.records,
      preparationMs
    });
    await prepareBuildSlot(slot);
    checkSlot();
    if (source.records > 0) {
      await slot.worker.buildFromFile(
        epoch,
        source.records * SPOOL_PIR_ROWS_PER_RECORD,
        SPOOL_PIR_ROW_BYTES,
        staged.filename
      );
      await staged.remove();
      staged = null;
    }
    checkSlot();
    slot.snapshot = {
      epoch,
      ids: source.ids,
      tags: source.tags,
      probes: source.probes,
      digests: source.digests,
      records: source.records
    };
    publishedSlot = slot;
    lastRefreshAt = Date.now();
    console.log('[PIR] Spool snapshot published', {
      epoch,
      records: source.records,
      elapsedMs: Date.now() - startedAt
    });
    return epoch;
  } finally {
    try {
      await staged?.remove();
    } finally {
      slot.building = false;
    }
  }
}

function refreshPirSnapshot(now = Date.now(), force = false) {
  if (!started) return null;
  if (refreshPromise) return refreshPromise;
  if (
    !force &&
    publishedSlot?.snapshot &&
    now - lastRefreshAt < PIR_SNAPSHOT_MIN_REFRESH_MS
  ) {
    return Promise.resolve(publishedSlot.snapshot.epoch);
  }

  const refresh = buildAndPublishSnapshot(now).finally(() => {
    if (refreshPromise === refresh) refreshPromise = null;
  });
  refreshPromise = refresh;
  return refresh;
}

// Builds the first requestable snapshot before the HTTPS listener opens
export function prebuildCurrentPirEpoch(now = Date.now()) {
  return refreshPirSnapshot(now, publishedSlot === null);
}

// Refreshes the spare slot without changing the index until it is complete
export function prebuildNextPirEpoch(now = Date.now()) {
  return refreshPirSnapshot(now, false);
}

// Returns the exact index backed by the currently published worker snapshot
export function readReadyPirTagIndex() {
  const snapshot = publishedSlot?.snapshot;
  if (!snapshot) throw new Error('PIR snapshot is unavailable');
  return {
    epoch: snapshot.epoch,
    tags: [...snapshot.tags],
    probes: [...snapshot.probes]
  };
}

export async function checkPirEpoch(epoch) {
  if (!started) throw new Error('PIR service is not running');
  const slot = slots.find((candidate) => (
    !candidate.building && candidate.snapshot?.epoch === epoch
  ));
  if (!slot) throw new Error('PIR epoch is unavailable');
  return epoch;
}

export async function answerPirQuery(epoch, query, pubParams) {
  if (!started) throw new Error('PIR service is not running');
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error(INVALID_PIR_EPOCH_MESSAGE);
  const slot = slots.find((candidate) => (
    !candidate.building &&
    candidate.snapshot?.epoch === epoch &&
    candidate.snapshot.records > 0
  ));
  if (!slot) throw new Error('PIR epoch is unavailable');
  slot.activeAnswers += 1;
  try {
    return await slot.worker.answerBatch(epoch, query, pubParams);
  } finally {
    slot.activeAnswers = Math.max(0, slot.activeAnswers - 1);
  }
}

export function pirEpochWindowMs() {
  return PIR_SNAPSHOT_MIN_REFRESH_MS;
}

export function pirServiceState() {
  return {
    started,
    publishedEpoch: publishedSlot?.snapshot?.epoch ?? null,
    retainedEpochs: slots
      .map((slot) => slot.snapshot?.epoch)
      .filter(Number.isSafeInteger),
    activeAnswers: slots.reduce((total, slot) => total + slot.activeAnswers, 0),
    building: refreshPromise !== null,
    epochMs: PIR_SNAPSHOT_MIN_REFRESH_MS
  };
}
