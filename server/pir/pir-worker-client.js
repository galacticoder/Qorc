import { spawn } from 'node:child_process';
import { access, constants } from 'node:fs/promises';
import { once } from 'node:events';
import fs from 'node:fs/promises';
import path from 'node:path';
import { INVALID_PIR_EPOCH_MESSAGE } from '../config/error-codes.js';
import { TEMP_DIRECTORY } from '../config/infrastructure.js';
import { SPOOL_PIR_RECORD_BYTES } from '../../shared/spool-pir-layout.js';
import { SPOOL_INDEX_MAX_ENTRIES } from '../../shared/spool-index-updates.js';

const OP_BUILD = 1;
const OP_ANSWER = 2;
const OP_INFO = 3;
const OP_ANSWER_BATCH = 4;
const OP_EXPORT_SPOOL_RECORDS = 5;

const STATUS_OK = 0;

const MAX_FRAME_BYTES = 64 * 1024 * 1024;
const MAX_EXPORTED_RECORDS = 16;
const REQUEST_TIMEOUT_MS = 120_000;
const BUILD_TIMEOUT_MS = 600_000;

export async function createPirBuildFile() {
  const directory = await fs.mkdtemp(path.join(TEMP_DIRECTORY, 'qorc-pir-'));
  const filename = path.join(directory, 'records.bin');
  try {
    const output = await fs.open(filename, 'wx', 0o600);
    return {
      filename,
      output,
      async remove() {
        try {
          await output.close();
        } finally {
          await fs.rm(directory, { recursive: true, force: true });
        }
      }
    };
  } catch (error) {
    await fs.rm(directory, { recursive: true, force: true });
    throw error;
  }
}

export class PirWorkerClient {
  constructor(binaryPath, {
    requestTimeoutMs = REQUEST_TIMEOUT_MS,
    buildTimeoutMs = BUILD_TIMEOUT_MS,
  } = {}) {
    if (typeof binaryPath !== 'string' || binaryPath.length === 0) {
      throw new Error('PIR worker binary path is required');
    }
    this.binaryPath = binaryPath;
    this.child = null;
    this.responseHeader = Buffer.alloc(4);
    this.responseHeaderBytes = 0;
    this.responseFrame = null;
    this.responseBytes = 0;
    this.pending = null;
    this.queue = Promise.resolve();
    this.loadedEpoch = null;
    this.requestTimeoutMs = Math.min(REQUEST_TIMEOUT_MS, Math.max(10, Number(requestTimeoutMs) || REQUEST_TIMEOUT_MS));
    this.buildTimeoutMs = Math.min(BUILD_TIMEOUT_MS, Math.max(10, Number(buildTimeoutMs) || BUILD_TIMEOUT_MS));
  }

  async start() {
    if (this.child) return;
    
    await access(this.binaryPath, constants.X_OK);

    this.#resetResponseReader();
    const child = spawn(this.binaryPath, [], {
      stdio: ['pipe', 'pipe', 'inherit'],
      windowsHide: true
    });
    
    child.on('error', (error) => this.#fail(error, child));
    child.stdin.on('error', (error) => this.#fail(error, child));
    child.stdout.on('data', (chunk) => {
      if (this.child === child) this.#consume(chunk);
    });
    child.once('exit', (code, signal) => {
      if (this.child !== child) return;
      const detail = signal ? `signal ${signal}` : `code ${code}`;
      const error = new Error(`PIR worker exited with ${detail}`);
      this.child = null;
      this.loadedEpoch = null;
      this.#resetResponseReader();
      if (this.pending) {
        const pending = this.pending;
        this.pending = null;
        pending.reject(error);
      }
    });
    this.child = child;
  }

  async stop() {
    const child = this.child;
    if (!child) return;
    this.child = null;
    this.loadedEpoch = null;
    this.#resetResponseReader();
    const pending = this.pending;
    this.pending = null;
    pending?.reject(new Error('PIR worker stopped'));
    const exited = once(child, 'exit').then(() => true, () => true);
    child.stdin.end();
    const stopped = await Promise.race([
      exited,
      new Promise((resolve) => setTimeout(resolve, 2000)).then(() => false)
    ]);
    if (!stopped) {
      child.kill('SIGKILL');
      await Promise.race([
        exited,
        new Promise((resolve) => setTimeout(resolve, 2000))
      ]);
    }
  }

  async restart() {
    await this.stop();
    await this.start();
  }

  #fail(error, child = this.child) {
    if (!child || this.child !== child) return;
    this.child = null;
    this.loadedEpoch = null;
    this.#resetResponseReader();
    const pending = this.pending;
    this.pending = null;
    pending?.reject(error instanceof Error ? error : new Error(String(error)));
    try { child.kill('SIGKILL'); } catch { }
  }

  #resetResponseReader() {
    this.responseHeader.fill(0);
    this.responseHeaderBytes = 0;
    this.responseFrame?.fill(0);
    this.responseFrame = null;
    this.responseBytes = 0;
  }

  #consume(chunk) {
    try {
      let offset = 0;
      while (offset < chunk.length) {
        if (!this.responseFrame) {
          const headerBytes = Math.min(4 - this.responseHeaderBytes, chunk.length - offset);
          chunk.copy(this.responseHeader, this.responseHeaderBytes, offset, offset + headerBytes);
          this.responseHeaderBytes += headerBytes;
          offset += headerBytes;
          if (this.responseHeaderBytes < 4) return;

          const length = this.responseHeader.readUInt32LE(0);
          if (length === 0 || length > MAX_FRAME_BYTES) {
            this.#fail(new Error('PIR worker sent an invalid frame'));
            return;
          }
          this.responseFrame = Buffer.alloc(length);
        }
        const frame = this.responseFrame;
        const frameBytes = Math.min(frame.length - this.responseBytes, chunk.length - offset);
        chunk.copy(frame, this.responseBytes, offset, offset + frameBytes);
        this.responseBytes += frameBytes;
        offset += frameBytes;
        if (this.responseBytes < frame.length) return;

        const status = frame[0];
        frame[0] = 0;
        const payload = frame.subarray(1);
        this.responseFrame = null;
        this.#resetResponseReader();
        const pending = this.pending;
        this.pending = null;
        if (pending && status === STATUS_OK) {
          pending.resolve(payload);
        } else {
          const message = pending ? payload.toString('utf8') : null;
          payload.fill(0);
          pending?.reject(new Error(`PIR worker: ${message}`));
        }
      }
    } finally {
      chunk.fill(0);
    }
  }

  #request(op, payload, timeoutMs) {
    const child = this.child;
    const run = async () => {
      if (!child || this.child !== child) throw new Error('PIR worker is not running');
      if (!Buffer.isBuffer(payload) || payload.length + 1 > MAX_FRAME_BYTES) {
        throw new Error('PIR worker request is too large');
      }
      const frame = Buffer.allocUnsafe(5 + payload.length);
      frame.writeUInt32LE(payload.length + 1, 0);
      frame[4] = op;
      payload.copy(frame, 5);

      return await new Promise((resolve, reject) => {
        let pending;
        const timer = setTimeout(() => {
          if (this.pending === pending) {
            this.#fail(new Error('PIR worker timed out'), child);
          }
        }, timeoutMs);
        pending = {
          resolve: (value) => { clearTimeout(timer); resolve(value); },
          reject: (error) => { clearTimeout(timer); reject(error); }
        };
        this.pending = pending;
        try {
          child.stdin.write(frame, (error) => {
            frame.fill(0);
            if (error && this.pending === pending) this.#fail(error, child);
          });
        } catch (error) {
          frame.fill(0);
          this.#fail(error, child);
        }
      });
    };
    const result = this.queue.then(run, run);
    this.queue = result.then(() => { }, () => { });
    return result;
  }

  // Rebuilds the database for one epoch from records in spool order
  async build(epoch, records, entryBytes) {
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error(INVALID_PIR_EPOCH_MESSAGE);
    if (!Array.isArray(records) || records.length === 0) throw new Error('No PIR records');
    for (const record of records) {
      if (!Buffer.isBuffer(record) || record.length !== entryBytes) {
        throw new Error('PIR records must all be the fixed entry size');
      }
    }

    const file = await createPirBuildFile();
    try {
      for (let offset = 0; offset < records.length; offset += 32) {
        const batch = Buffer.concat(records.slice(offset, offset + 32));
        try {
          await file.output.writeFile(batch);
        } finally {
          batch.fill(0);
        }
      }
      await file.output.close();
      return await this.buildFromFile(epoch, records.length, entryBytes, file.filename);
    } finally {
      await file.remove();
    }
  }

  async buildFromFile(epoch, recordCount, entryBytes, filename) {
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error(INVALID_PIR_EPOCH_MESSAGE);
    if (!Number.isInteger(recordCount) || recordCount < 1 || recordCount > (1 << 20) ||
        !Number.isInteger(entryBytes) || entryBytes < 1 || entryBytes > (1 << 20)) {
      throw new Error('Invalid PIR build dimensions');
    }
    const header = Buffer.allocUnsafe(12);
    header.writeUInt32LE(epoch >>> 0, 0);
    header.writeUInt32LE(recordCount, 4);
    header.writeUInt32LE(entryBytes, 8);
    const payload = Buffer.concat([header, Buffer.from(filename, 'utf8')]);
    header.fill(0);
    const child = this.child;
    try {
      const response = await this.#request(OP_BUILD, payload, this.buildTimeoutMs);
      try {
        if (this.child !== child) throw new Error('PIR worker changed during snapshot build');
        this.loadedEpoch = response.readUInt32LE(0);
        return {
          epoch: this.loadedEpoch,
          rows: response.readUInt32LE(4),
          cols: response.readUInt32LE(8),
          entryBytes: response.readUInt32LE(12)
        };
      } finally {
        response.fill(0);
      }
    } finally {
      payload.fill(0);
    }
  }

  async exportSpoolRecords(epoch, positions) {
    if (epoch !== this.loadedEpoch || !Number.isInteger(epoch) || epoch < 0 ||
        !Array.isArray(positions) || positions.length === 0 || positions.length > MAX_EXPORTED_RECORDS ||
        positions.some(position => !Number.isInteger(position) || position < 0 || position >= SPOOL_INDEX_MAX_ENTRIES)) {
      throw new Error('Invalid PIR spool export');
    }
    const payload = Buffer.allocUnsafe(4 + positions.length * 4);
    payload.writeUInt32LE(epoch, 0);
    positions.forEach((position, index) => payload.writeUInt32LE(position, 4 + index * 4));
    try {
      const response = await this.#request(OP_EXPORT_SPOOL_RECORDS, payload, this.requestTimeoutMs);
      if (response.length !== positions.length * SPOOL_PIR_RECORD_BYTES) {
        response.fill(0);
        throw new Error('Invalid PIR spool export length');
      }
      return response;
    } finally {
      payload.fill(0);
    }
  }

  async answer(epoch, query, pubParams) {
    if (!Buffer.isBuffer(query) || !Buffer.isBuffer(pubParams)) {
      throw new Error('Invalid PIR query');
    }
    const header = Buffer.allocUnsafe(8);
    header.writeUInt32LE(epoch >>> 0, 0);
    header.writeUInt32LE(query.length, 4);
    const payload = Buffer.concat([header, query, pubParams]);
    header.fill(0);
    try {
      return await this.#request(OP_ANSWER, payload, this.requestTimeoutMs);
    } finally {
      payload.fill(0);
    }
  }

  async answerBatch(epoch, queryBatch, pubParams) {
    if (!Buffer.isBuffer(queryBatch) || !Buffer.isBuffer(pubParams)) {
      throw new Error('Invalid PIR batch query');
    }
    const header = Buffer.allocUnsafe(8);
    header.writeUInt32LE(epoch >>> 0, 0);
    header.writeUInt32LE(queryBatch.length, 4);
    const payload = Buffer.concat([header, queryBatch, pubParams]);
    header.fill(0);
    try {
      return await this.#request(OP_ANSWER_BATCH, payload, this.requestTimeoutMs);
    } finally {
      payload.fill(0);
    }
  }

  async info() {
    const response = await this.#request(OP_INFO, Buffer.alloc(0), this.requestTimeoutMs);
    try {
      const epoch = response.readUInt32LE(0);
      if (epoch === 0xFFFFFFFF) return { epoch: null };
      return {
        epoch,
        rows: response.readUInt32LE(4),
        cols: response.readUInt32LE(8),
        entryBytes: response.readUInt32LE(12)
      };
    } finally {
      response.fill(0);
    }
  }
}
