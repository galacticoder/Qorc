import { createHash } from 'node:crypto';
import { canonicalBase64Shape } from '../../shared/canonical-base64.js';
import {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_KEM_1024_PUBLIC_KEY_BYTES,
  X25519_KEY_BYTES,
} from '../../shared/crypto-sizes.js';
import { hasExactPlainObjectKeys } from '../utils/validation.js';
import { CLUSTER_SERVER_ID_RE } from './signed-message.js';
import { REDIS_KEYS } from '../config/redis-keys.js';

const MAX_KEY_CACHE_ENTRIES = 100;

const CLUSTER_SERVER_RECORD_KEYS = new Set([
  'approvedBy',
  'host',
  'isPrimary',
  'joinedAt',
  'lastHeartbeat',
  'port',
  'publicKeys',
  'serverId',
  'status',
]);

export function isValidAdvertisedHost(value) {
  return typeof value === 'string' &&
    /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(value);
}

export function isValidAdvertisedPort(value) {
  return Number.isSafeInteger(value) && value >= 1 && value <= 65535;
}

export function isValidClusterPublicKeys(value) {
  return Boolean(
    hasExactPlainObjectKeys(value, ['dilithium', 'kyber', 'x25519']) &&
    canonicalBase64Shape(value.kyber, { exactBytes: ML_KEM_1024_PUBLIC_KEY_BYTES }) &&
    canonicalBase64Shape(value.dilithium, { exactBytes: ML_DSA_87_PUBLIC_KEY_BYTES }) &&
    canonicalBase64Shape(value.x25519, { exactBytes: X25519_KEY_BYTES })
  );
}

function isValidClusterDescriptor(value, serverId, now) {
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Object.prototype ||
    typeof serverId !== 'string' ||
    !CLUSTER_SERVER_ID_RE.test(serverId) ||
    !Number.isSafeInteger(now)
  ) return false;
  if (Object.keys(value).some((key) => !CLUSTER_SERVER_RECORD_KEYS.has(key))) return false;
  if (
    value.serverId !== serverId ||
    typeof value.isPrimary !== 'boolean' ||
    !Number.isSafeInteger(value.joinedAt) ||
    value.joinedAt <= 0 ||
    value.joinedAt > now + 30_000 ||
    !Number.isSafeInteger(value.lastHeartbeat) ||
    value.lastHeartbeat < value.joinedAt ||
    value.lastHeartbeat > now + 30_000 ||
    value.status !== 'active' ||
    !isValidAdvertisedHost(value.host) ||
    !isValidAdvertisedPort(value.port)
  ) return false;
  if ('approvedBy' in value) {
    if (value.approvedBy !== 'auto-approve' && !CLUSTER_SERVER_ID_RE.test(value.approvedBy)) return false;
  } else if (!value.isPrimary) {
    return false;
  }
  return true;
}

export function isValidClusterServerRecord(value, serverId, now = Date.now()) {
  return isValidClusterDescriptor(value, serverId, now) && isValidClusterPublicKeys(value.publicKeys);
}

export function parseClusterServerRecord(raw, serverId, now = Date.now()) {
  if (typeof raw !== 'string') return null;
  try {
    const parsed = JSON.parse(raw);
    return isValidClusterServerRecord(parsed, serverId, now) ? parsed : null;
  } catch {
    return null;
  }
}

function publicKeyReference({ dilithium, kyber, x25519 }) {
  return createHash('sha256')
    .update(`qorc-cluster-public-keys-v1\0${dilithium}\0${kyber}\0${x25519}`)
    .digest('hex');
}

export function compactClusterServerRecord({ publicKeys, ...descriptor }) {
  if (!isValidClusterPublicKeys(publicKeys)) throw new Error('Invalid cluster public keys');
  return { ...descriptor, publicKeyRef: publicKeyReference(publicKeys) };
}

export class ClusterServerRecordReader {
  #keys = new Map();

  async read(client, raw, serverId, now = Date.now()) {
    if (typeof raw !== 'string') return null;
    let record;
    try { record = JSON.parse(raw); } catch { return null; }
    if (!record || Object.getPrototypeOf(record) !== Object.prototype) return null;
    if (!Object.hasOwn(record, 'publicKeyRef')) {
      return isValidClusterServerRecord(record, serverId, now) ? record : null;
    }
    const { publicKeyRef, ...descriptor } = record;
    if (typeof publicKeyRef !== 'string' || !/^[a-f0-9]{64}$/.test(publicKeyRef) ||
        Object.hasOwn(descriptor, 'publicKeys') || !isValidClusterDescriptor(descriptor, serverId, now)) return null;

    const cached = this.#keys.get(serverId);
    let publicKeys = cached?.reference === publicKeyRef ? cached.keys : null;
    if (!publicKeys) {
      const rawKeys = await client.hget(REDIS_KEYS.CLUSTER_KEYS, serverId);
      let keyRecord;
      try { keyRecord = JSON.parse(rawKeys); } catch { return null; }
      if (!hasExactPlainObjectKeys(keyRecord, ['clusterPublicKey', 'publicKeys', 'serverId']) ||
          keyRecord.serverId !== serverId ||
          !canonicalBase64Shape(keyRecord.clusterPublicKey, { exactBytes: ML_DSA_87_PUBLIC_KEY_BYTES }) ||
          !isValidClusterPublicKeys(keyRecord.publicKeys) ||
          publicKeyReference(keyRecord.publicKeys) !== publicKeyRef) return null;
      publicKeys = Object.freeze(keyRecord.publicKeys);
      if (!cached && this.#keys.size >= MAX_KEY_CACHE_ENTRIES) {
        this.#keys.delete(this.#keys.keys().next().value);
      }
      this.#keys.set(serverId, { reference: publicKeyRef, keys: publicKeys });
    }

    return { ...descriptor, publicKeys };
  }
}
