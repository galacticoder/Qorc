import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  PRIVATE_AUTH_ANONYMITY_SET_SIZE,
  PRIVATE_AUTH_PIR_RECORD_BYTES,
} from '../../shared/private-auth-protocol.js';
import { PirWorkerClient } from '../pir/pir-worker-client.js';
import { decodeCanonicalBase64 } from '../utils/encoding.js';
import {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  OPAQUE_ENVELOPE_BYTES,
  OPAQUE_SALT_BYTES,
} from '../../shared/crypto-sizes.js';
import { PROTOCOL_KEYS } from '../config/protocol-keys.js';
import { throwIfAuthConnectionClosed } from './auth-utils.js';
import { PRIVATE_AUTH_PIR_RECORD_MAGIC } from '../../shared/protocol-keys.js';

const moduleDir = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WORKER_PATH = path.resolve(
  moduleDir,
  '../../workers/ypir/target/release/qorc-pir-worker'
);
const RECORD_MAGIC = Buffer.from(PRIVATE_AUTH_PIR_RECORD_MAGIC, 'ascii');
const RECORD_ENVELOPE_OFFSET = RECORD_MAGIC.length;
const RECORD_SALT_OFFSET = RECORD_ENVELOPE_OFFSET + OPAQUE_ENVELOPE_BYTES;
const STORED_RECORD_KEYS = Object.freeze(['authPublicKey', 'envelope', 'salt']);

let worker = null;
let currentFingerprint = null;
let currentEpoch = null;
let operationTail = Promise.resolve();
let serviceGeneration = 0;
let stopping = false;

export function privateAuthPirWorkerPath() {
  return process.env.QORC_PIR_WORKER_PATH || DEFAULT_WORKER_PATH;
}

function wipeRows(rows) {
  if (!Array.isArray(rows)) return;
  for (const row of rows) row?.fill?.(0);
}

function parseStoredRecord(value) {
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Object.prototype ||
    Object.keys(value).sort().join(',') !== STORED_RECORD_KEYS.join(',')
  ) {
    throw new Error('Invalid private-auth record in database');
  }

  let envelope = null;
  let salt = null;
  let authPublicKey = null;
  try {
    envelope = decodeCanonicalBase64(value.envelope, OPAQUE_ENVELOPE_BYTES);
    salt = decodeCanonicalBase64(value.salt, OPAQUE_SALT_BYTES);
    authPublicKey = decodeCanonicalBase64(value.authPublicKey, ML_DSA_87_PUBLIC_KEY_BYTES);
    return { envelope, salt, authPublicKey };
  } catch (error) {
    envelope?.fill(0);
    salt?.fill(0);
    authPublicKey?.fill(0);
    throw error;
  }
}

export function createPrivateAuthPirSnapshot(records) {
  if (!Array.isArray(records) || records.length > PRIVATE_AUTH_ANONYMITY_SET_SIZE) {
    throw new Error('Invalid private-auth record set');
  }

  const slab = crypto.randomBytes(
    PRIVATE_AUTH_ANONYMITY_SET_SIZE * PRIVATE_AUTH_PIR_RECORD_BYTES
  );
  const rows = Array.from({ length: PRIVATE_AUTH_ANONYMITY_SET_SIZE }, (_, index) => (
    slab.subarray(
      index * PRIVATE_AUTH_PIR_RECORD_BYTES,
      (index + 1) * PRIVATE_AUTH_PIR_RECORD_BYTES
    )
  ));
  const seenSlots = new Uint8Array(PRIVATE_AUTH_ANONYMITY_SET_SIZE);
  const hash = crypto.createHash('sha256');
  hash.update(PROTOCOL_KEYS.PRIVATE_AUTH_PIR_SNAPSHOT);

  try {
    for (const databaseRow of records) {
      if (
        !databaseRow ||
        typeof databaseRow !== 'object' ||
        Array.isArray(databaseRow) ||
        Object.getPrototypeOf(databaseRow) !== Object.prototype ||
        Object.keys(databaseRow).sort().join(',') !== 'credential_index,opaqueRecord'
      ) {
        throw new Error('Invalid private-auth database row');
      }
      const slot = Number(databaseRow.credential_index);
      if (
        !Number.isInteger(slot) ||
        slot < 0 ||
        slot >= PRIVATE_AUTH_ANONYMITY_SET_SIZE ||
        seenSlots[slot] !== 0 ||
        typeof databaseRow.opaqueRecord !== 'string' ||
        Buffer.byteLength(databaseRow.opaqueRecord, 'utf8') > 4096
      ) {
        throw new Error('Invalid private-auth slot in database');
      }
      seenSlots[slot] = 1;

      let decoded = null;
      try {
        decoded = JSON.parse(databaseRow.opaqueRecord);
      } catch {
        throw new Error('Invalid private-auth record in database');
      }

      const parsed = parseStoredRecord(decoded);
      try {
        const row = rows[slot];
        RECORD_MAGIC.copy(row, 0);
        parsed.envelope.copy(row, RECORD_ENVELOPE_OFFSET);
        parsed.salt.copy(row, RECORD_SALT_OFFSET);

        const slotBytes = Buffer.allocUnsafe(4);
        slotBytes.writeUInt32BE(slot, 0);
        hash.update(slotBytes);
        hash.update(parsed.envelope);
        hash.update(parsed.salt);
        hash.update(parsed.authPublicKey);
        slotBytes.fill(0);
      } finally {
        parsed.envelope.fill(0);
        parsed.salt.fill(0);
        parsed.authPublicKey.fill(0);
      }
    }

    const digest = hash.digest();
    const rawEpoch = digest.readUInt32BE(0);
    return {
      rows,
      fingerprint: digest.toString('base64'),
      epoch: rawEpoch === 0xFFFF_FFFF ? 0xFFFF_FFFE : rawEpoch,
    };
  } catch (error) {
    wipeRows(rows);
    throw error;
  }
}

function checkServiceGeneration(generation) {
  if (stopping || generation !== serviceGeneration) {
    throw new Error('Private authentication PIR service is stopping');
  }
}

function queuePirOperation(operation) {
  const generation = serviceGeneration;
  const result = operationTail.then(() => {
    checkServiceGeneration(generation);
    return operation(generation);
  });
  operationTail = result.then(() => undefined, () => undefined);
  return result;
}

async function prepareSnapshot(records, signal, generation) {
  throwIfAuthConnectionClosed(signal);
  const prepared = createPrivateAuthPirSnapshot(records);
  try {
    if (
      prepared.fingerprint === currentFingerprint &&
      worker?.loadedEpoch === currentEpoch
    ) {
      return currentEpoch;
    }

    const target = worker ??= new PirWorkerClient(privateAuthPirWorkerPath());
    try {
      if (target.loadedEpoch !== null) await target.stop();
      checkServiceGeneration(generation);
      throwIfAuthConnectionClosed(signal);
      await target.start();
      checkServiceGeneration(generation);
      throwIfAuthConnectionClosed(signal);
      await target.build(
        prepared.epoch,
        prepared.rows,
        PRIVATE_AUTH_PIR_RECORD_BYTES
      );
      checkServiceGeneration(generation);
      currentFingerprint = prepared.fingerprint;
      currentEpoch = prepared.epoch;
      return currentEpoch;
    } catch (error) {
      if (worker === target) {
        worker = null;
        currentFingerprint = null;
        currentEpoch = null;
      }
      await target.stop();
      throw error;
    }
  } finally {
    wipeRows(prepared.rows);
  }
}

export function ensurePrivateAuthPirSnapshot(records, signal) {
  return queuePirOperation(generation => prepareSnapshot(records, signal, generation));
}

export function answerPrivateAuthPir(records, query, pubParams, signal) {
  return queuePirOperation(async (generation) => {
    const epoch = await prepareSnapshot(records, signal, generation);
    checkServiceGeneration(generation);
    throwIfAuthConnectionClosed(signal);
    const response = await worker.answer(epoch, query, pubParams);
    checkServiceGeneration(generation);
    throwIfAuthConnectionClosed(signal);
    return response;
  });
}

export async function startPrivateAuthPirService(records = []) {
  stopping = false;
  await ensurePrivateAuthPirSnapshot(records);
}

export async function stopPrivateAuthPirService() {
  stopping = true;
  serviceGeneration += 1;
  const pending = operationTail;
  const target = worker;
  worker = null;
  currentFingerprint = null;
  currentEpoch = null;
  await target?.stop();
  await pending;
}
