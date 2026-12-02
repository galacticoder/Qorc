/**
 * Automatic Load Balancer Manager
 */

import { withRedisClient } from '../session/redis-client.js';
import { HAProxyConfigGenerator, parseHAProxyPort } from './haproxy-config-generator.js';

import { HAProxyManager } from './haproxy-manager.js';
import { TorManager } from './tor-manager.js';
import { LBCommandListener } from './lb-command-listener.js';
import fs from 'fs/promises';
import { existsSync } from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { randomUUID } from 'node:crypto';
import {
  IS_ROOT,
  TEMP_DIRECTORY,
  haproxyStatsDashboardUrl,
  LOADBALANCER_ADDRESS_LEASE_MS,
} from '../config/infrastructure.js';
import { REDIS_KEYS } from '../config/redis-keys.js';
import { processMatchesExecutable, readProcessIdFileSnapshot } from '../utils/process-identity.js';
import { acquireProcessLock, releaseProcessLock } from '../utils/process-lock.js';
import { safeServiceEndpointForDisplay } from '../utils/safe-url.js';
import { ClusterServerRecordReader } from '../cluster/server-record.js';

const DEFAULT_HTTPS_PORT = parseHAProxyPort(
  process.env.HAPROXY_HTTPS_PORT,
  'HAPROXY_HTTPS_PORT'
);
const SERVER_ACTIVE_TIMEOUT_MS = Math.min(
  Math.max(parseInt(process.env.LB_SERVER_ACTIVE_TIMEOUT_MS || '45000', 10) || 45000, 10000),
  300000
);

const LOADBALANCER_LOCK_FILE = path.resolve(
  IS_ROOT ? '/var/run/auto-loadbalancer.pid' : path.join(TEMP_DIRECTORY, 'auto-loadbalancer.pid')
);
const LOADBALANCER_ENTRY_PATH = fileURLToPath(import.meta.url);
const MONITOR_INTERVAL_MS = 5000;
const ONION_ADDRESS_REFRESH_INTERVAL_MS = 15_000;
const MONITOR_INITIAL_RETRY_DELAY_MS = 1000;
const MONITOR_MAX_RETRY_DELAY_MS = 15_000;
class AutoLoadBalancer {
  constructor() {
    this.listenPort = DEFAULT_HTTPS_PORT;
    this.lastServerHash = null;
    this.serverRecords = new ClusterServerRecordReader();
    this.monitorTimer = null;
    this.monitorRetryDelay = MONITOR_INITIAL_RETRY_DELAY_MS;
    this.portPublished = false;
    this.publishedOnionAddress = undefined;
    this.onionAddressRefreshedAt = 0;
    this.monitorPromise = null;
    this.enableCommands = (process.env.NO_GUI || 'false').toLowerCase() !== 'true';
    this.stopPromise = null;
    this.signalHandlers = [];
    this.beforeExitHandler = null;
    this.isStopping = false;

    const here = fileURLToPath(import.meta.url);
    const clusterDir = path.dirname(here);
    this.serverDir = path.resolve(clusterDir, '..');
    this.repoRoot = path.resolve(this.serverDir, '..');

    this.haproxyManager = new HAProxyManager();
    this.torManager = new TorManager();
    this.commandListener = new LBCommandListener(this.repoRoot, this.handleCommand.bind(this));
  }

  // Handle commands from TUI
  async handleCommand(cmd) {
    if (cmd.cmd === 'reload') {
      console.log('\n[COMMAND] Reloading HAProxy (requested from TUI)...');
      await this.haproxyManager.reload();
      console.log('[COMMAND] HAProxy reloaded successfully\n');
    } else {
      console.log(`[COMMAND] Unknown command: ${cmd.cmd}`);
    }
  }

  // Get active servers from Redis
  async getActiveServers() {
    return await withRedisClient(async (client) => {
      const servers = await client.hgetall(REDIS_KEYS.CLUSTER_SERVERS);
      const now = Date.now();
      const activeServers = [];

      for (const [serverId, data] of Object.entries(servers)) {
        const serverInfo = await this.serverRecords.read(client, data, serverId, now);
        if (!serverInfo) {
          console.warn('[AUTO-LB] Ignoring invalid cluster server record', { serverId });
          continue;
        }
        const age = now - serverInfo.lastHeartbeat;
        if (age >= -30_000 && age < SERVER_ACTIVE_TIMEOUT_MS) {
          activeServers.push(serverInfo);
        }
      }

      return activeServers;
    });
  }

  // Generate HAProxy configuration
  async generateHAProxyConfig(servers) {
    const listenPort = this.listenPort;
    const statsPort = parseHAProxyPort(process.env.HAPROXY_STATS_PORT, 'HAPROXY_STATS_PORT');
    this.statsPort = statsPort;

    const generator = new HAProxyConfigGenerator({
      listenPort,
      statsPort: statsPort,
      tlsCertPath: path.join(this.serverDir, 'config', 'certs'),
      statsUsername: process.env.HAPROXY_STATS_USERNAME,
      statsPassword: process.env.HAPROXY_STATS_PASSWORD,
      statsBindAddress: process.env.HAPROXY_STATS_BIND_ADDRESS,
    });

    for (const server of servers) {
      generator.addBackend({
        name: server.serverId,
        host: server.host,
        port: server.port,
        weight: 100,
        maxconn: 10000,
      });
    }

    if (generator.backends.length === 0) {
      console.log(`\n[WARNING] No servers detected - HAProxy will return 503 until servers come online\n`);
    }

    const config = generator.generateConfig();
    const configPath = this.haproxyManager.configPath;
    const configDir = path.dirname(configPath);
    await fs.mkdir(configDir, { recursive: true, mode: 0o700 });
    const temporary = `${configPath}.${randomUUID()}.tmp`;
    try {
      await fs.writeFile(temporary, config, { mode: 0o600, flag: 'wx' });
      await fs.rename(temporary, configPath);
    } finally {
      await fs.rm(temporary, { force: true });
    }

    return config;
  }

  // Generate hash for change detection
  generateServerHash(servers) {
    const sorted = [...servers].sort((a, b) => a.serverId.localeCompare(b.serverId));
    return sorted.map(s => `${s.serverId}:${s.host}:${s.port}`).join('|');
  }

  // Monitor cluster and manage load balancer
  monitor() {
    if (this.isStopping) return Promise.resolve();
    if (this.monitorPromise) return this.monitorPromise;
    this.monitorPromise = this.monitorOnce().finally(() => {
      this.monitorPromise = null;
    });
    return this.monitorPromise;
  }

  async monitorOnce() {
    await this.haproxyManager.refreshRunningState();
    if (this.isStopping) return;

    let servers;
    try {
      servers = await this.getActiveServers();
    } catch (error) {
      if (this.isStopping) return;
      // Preserve the last configuration and keep supervising local services.
      if (!this.haproxyManager.isRunning && this.lastServerHash !== null) {
        await this.haproxyManager.start();
      }
      if (!this.isStopping && this.haproxyManager.isRunning) {
        await this.torManager.monitor(this.listenPort);
      }
      throw error;
    }
    if (this.isStopping) return;
    const serverCount = servers.length;
    const serverHash = this.generateServerHash(servers);
    const serversChanged = serverHash !== this.lastServerHash;

    if (serversChanged) {
      console.log(`\n[SERVER CHANGE] ${serverCount} server(s) detected`);
      servers.forEach(s => {
        console.log(`\t${s.serverId}`);
        console.log(`\t${s.host}:${s.port}`);
      });

      const onionAddr = await this.torManager.getOnionAddress();
      if (onionAddr) {
        console.log(`\tOnion URL:  https://${onionAddr}`);
      }
    }

    if (serversChanged || !this.haproxyManager.isRunning) {
      await this.generateHAProxyConfig(servers);
      if (this.isStopping) return;
      if (this.haproxyManager.isRunning) {
        await this.haproxyManager.reload();
      } else {
        await this.haproxyManager.start();
      }
      this.lastServerHash = serverHash;
    }

    if (this.isStopping) return;
    await this.torManager.monitor(this.listenPort);

    if (this.isStopping) return;
    await this.publishStatus(serverCount);
    if (!this.isStopping && this.enableCommands && !this.commandListener.commandSubscriber) {
      await this.commandListener.setup();
    }
  }

  async publishStatus(serverCount) {
    const onionAddr = await this.torManager.getOnionAddress();
    if (this.isStopping) return;
    const address = serverCount > 0 && this.haproxyManager.isRunning &&
      onionAddr && this.torManager.isPublished() ? `https://${onionAddr}` : null;
    const now = performance.now();
    const updateAddress = address !== this.publishedOnionAddress ||
      (address !== null && now - this.onionAddressRefreshedAt >= ONION_ADDRESS_REFRESH_INTERVAL_MS);
    if (this.portPublished && !updateAddress) return;

    await withRedisClient(async (client) => {
      if (this.isStopping) return;
      if (!this.portPublished) {
        await client.set(REDIS_KEYS.LB_HTTPS_PORT, String(this.listenPort));
        this.portPublished = true;
      }
      if (this.isStopping || !updateAddress) return;
      if (address !== null) {
        await client.set(REDIS_KEYS.LB_ONION_ADDRESS, address, 'PX', LOADBALANCER_ADDRESS_LEASE_MS);
      } else {
        await client.del(REDIS_KEYS.LB_ONION_ADDRESS);
      }
      this.publishedOnionAddress = address;
      this.onionAddressRefreshedAt = now;
    });
  }

  scheduleMonitor(delay) {
    if (this.isStopping) return;
    this.monitorTimer = setTimeout(async () => {
      this.monitorTimer = null;
      try {
        await this.monitor();
        if (this.monitorRetryDelay > MONITOR_INITIAL_RETRY_DELAY_MS && !this.isStopping) {
          console.info('[AUTO-LB] Monitor recovered');
        }
        this.monitorRetryDelay = MONITOR_INITIAL_RETRY_DELAY_MS;
        this.scheduleMonitor(MONITOR_INTERVAL_MS);
      } catch (error) {
        if (this.isStopping) return;
        this.portPublished = false;
        this.publishedOnionAddress = undefined;
        const retryDelay = this.monitorRetryDelay;
        this.monitorRetryDelay = Math.min(retryDelay * 2, MONITOR_MAX_RETRY_DELAY_MS);
        console.error('[AUTO-LB] Monitor cycle failed; retrying', { retryDelay }, error);
        this.scheduleMonitor(retryDelay);
      }
    }, delay);
  }

  async acquireLock() {
    try {
      const lock = await acquireProcessLock(LOADBALANCER_LOCK_FILE, LOADBALANCER_ENTRY_PATH);
      if (!lock.acquired) {
        const existingPid = lock.pid;
        console.log(`\n[INFO] Auto Load Balancer already running (PID: ${existingPid})`);

        if (this.haproxyManager.pidFile && existsSync(this.haproxyManager.pidFile)) {
          const snapshot = await readProcessIdFileSnapshot(this.haproxyManager.pidFile);
          const haproxyPid = snapshot?.pid && await processMatchesExecutable(
            snapshot.pid,
            this.haproxyManager.haproxyBin
          ) ? snapshot.pid : null;
          const servers = await this.getActiveServers();
          if (haproxyPid) await this.haproxyManager.displayStatus(haproxyPid, servers);
        } else {
          console.log(`\tStats Dashboard: ${haproxyStatsDashboardUrl()}`);
        }

        const onionAddr = await this.torManager.getOnionAddress();
        if (onionAddr) console.log(`\tOnion URL:  https://${onionAddr}`);
        console.log();
        console.log(`[INFO] To stop the load balancer, run: kill ${existingPid}\n`);
        process.exit(0);
      }
      console.log('[AUTO-LB] Acquired process lock', { pid: process.pid, lockFile: LOADBALANCER_LOCK_FILE });
      return true;
    } catch (error) {
      console.error('[AUTO-LB] Failed to acquire lock', error);
      return false;
    }
  }

  async releaseLock() {
    try {
      if (await releaseProcessLock(LOADBALANCER_LOCK_FILE)) {
        console.log('[AUTO-LB] Released process lock', { pid: process.pid });
      }
    } catch (error) {
      console.error('[AUTO-LB] Failed to release lock', error);
    }
  }

  async start() {
    if (!await this.acquireLock()) {
      process.exit(1);
    }

    console.log('[STARTING] Load balancer monitor');
    console.log(`\tPID: ${process.pid}`);
    console.log(`\tLock file: ${LOADBALANCER_LOCK_FILE}`);
    console.log(`\tRedis: ${safeServiceEndpointForDisplay(process.env.REDIS_URL)}`);

    const handleShutdown = (signal) => {
      if (this.isStopping) {
        return;
      }
      console.log(`\n[SIGNAL] Received ${signal}, shutting down...`);
      this.stop().catch((err) => {
        console.error('Error during shutdown:', err);
        process.exit(1);
      });
    };

    for (const signal of ['SIGINT', 'SIGTERM']) {
      const handler = () => handleShutdown(signal);
      this.signalHandlers.push([signal, handler]);
      process.on(signal, handler);
    }

    this.beforeExitHandler = async () => {
      await this.releaseLock();
    };
    process.on('beforeExit', this.beforeExitHandler);

    if (!this.enableCommands) {
      console.log('\t[INIT] Skipping command listener (NO_GUI mode)');
    }
    if (this.isStopping) return;

    this.scheduleMonitor(0);
  }

  stop(exitCode = 0) {
    if (this.stopPromise) return this.stopPromise;
    this.isStopping = true;
    this.stopPromise = this.shutdown(exitCode);
    return this.stopPromise;
  }

  async shutdown(exitCode) {
    console.log('\n[SHUTDOWN] Stopping load balancer monitor...');
    console.log(`\tMonitor PID: ${process.pid}`);

    if (this.monitorTimer) {
      clearTimeout(this.monitorTimer);
      this.monitorTimer = null;
      console.log('\t[OK] Stopped monitoring interval');
    }

    for (const [signal, handler] of this.signalHandlers) process.removeListener(signal, handler);
    this.signalHandlers = [];
    if (this.beforeExitHandler) process.removeListener('beforeExit', this.beforeExitHandler);
    this.beforeExitHandler = null;

    const stoppingTor = this.torManager.isRunningState || Boolean(this.torManager.startPromise);
    if (stoppingTor) console.log('\t[OK] Stopping Tor service...');
    const pending = await Promise.allSettled([
      this.torManager.stop(), this.monitorPromise,
    ]);
    if (stoppingTor && pending[0].status === 'fulfilled') console.log('\t[OK] Tor service terminated');

    const cleanup = await Promise.allSettled([
      this.commandListener.stop(),
      (async () => {
        if (this.haproxyManager.isRunning || (this.haproxyManager.pidFile && existsSync(this.haproxyManager.pidFile))) {
          console.log('\t[OK] Stopping HAProxy...');
          await this.haproxyManager.stop();
        }
      })(),
      withRedisClient(client => client.del(REDIS_KEYS.LB_ONION_ADDRESS)).catch(error => {
        console.warn('[AUTO-LB] Could not clear onion address; its Redis lease will expire', error);
      }),
    ]);

    await this.releaseLock();
    console.log('\t[OK] Released process lock\n');

    process.exit(exitCode || (pending.concat(cleanup).some(result => result.status === 'rejected') ? 1 : 0));
  }
}

// CLI mode
if (import.meta.url === `file://${process.argv[1]}`) {
  const manager = new AutoLoadBalancer();
  manager.start().catch(error => {
    console.error('Fatal error:', error);
    return manager.stop(1);
  }).catch(error => {
    console.error('[AUTO-LB] Fatal shutdown failed', error);
    process.exit(1);
  });
}

export { AutoLoadBalancer };
