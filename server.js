'use strict';

// Entry point kept at the repo root so `node server.js` and existing PM2
// setups keep working. All logic lives in src/.
//
// With `workers` > 1 (config.json or DASIIPROXY_WORKERS) this process
// becomes a cluster supervisor and forks the workers (src/cluster/).

const cluster = require('node:cluster');
const fs = require('fs');
const path = require('path');
const { createApp } = require('./src/app');
const { createSupervisor, workerCount } = require('./src/cluster/supervisor');
const { createLogger } = require('./src/logging/logger');

function listenOptions(env) {
    const listen = { proxyPort: Number(env.DASIIPROXY_PROXY_PORT || 80) };
    if (env.DASIIPROXY_PROXY_HOST) listen.proxyHost = env.DASIIPROXY_PROXY_HOST;
    if (env.DASIIPROXY_DASHBOARD_PORT) listen.dashboardPort = Number(env.DASIIPROXY_DASHBOARD_PORT);
    if (env.DASIIPROXY_DASHBOARD_HOST) listen.dashboardHost = env.DASIIPROXY_DASHBOARD_HOST;
    if (env.DASIIPROXY_HTTPS_PORT) listen.httpsPort = Number(env.DASIIPROXY_HTTPS_PORT);
    if (env.DASIIPROXY_HTTPS_HOST) listen.httpsHost = env.DASIIPROXY_HTTPS_HOST;
    return listen;
}

function readWorkers(env) {
    const dir = env.DASIIPROXY_DATA_DIR || __dirname;
    let config = null;
    try {
        config = JSON.parse(fs.readFileSync(path.join(dir, 'config.json'), 'utf8'));
    } catch {
        config = null; // missing or broken: the app reports it; one worker
    }
    return workerCount(env, config);
}

function runSupervisor(env, count) {
    const log = createLogger();
    const supervisor = createSupervisor({ cluster, count, env: {}, log });
    let stopping = false;
    async function shutdown(reason) {
        if (stopping) return;
        stopping = true;
        log.info('[STOP]', reason);
        setTimeout(() => process.exit(1), 15000).unref();
        await supervisor.stop();
        process.exit(0);
    }
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
    if (process.platform !== 'win32') {
        process.on('SIGHUP', () => supervisor.reload());
        process.on('SIGUSR2', () => supervisor.rollingRestart());
    }
    supervisor.start().catch((err) => {
        log.error('[START ERROR]', err.message);
        process.exit(1);
    });
}

function runApp(env) {
    const slot = Number(env.DASIIPROXY_WORKER_SLOT);
    const clusterRole = cluster.isWorker
        ? {
              role: env.DASIIPROXY_WORKER_ROLE === 'leader' ? 'leader' : 'follower',
              slot,
              send: (msg) => process.connected && process.send(msg),
              onMessage: (fn) => process.on('message', fn),
          }
        : undefined;
    const app = createApp({ dataDir: env.DASIIPROXY_DATA_DIR || undefined, cluster: clusterRole });

    let stopping = false;
    async function shutdown(reason, code = 0) {
        if (stopping) return;
        stopping = true;
        app.log.info('[STOP]', reason);
        // Hard deadline so a stuck connection cannot block a restart.
        setTimeout(() => process.exit(code || 1), 10000).unref();
        try {
            await app.close(); // stops listening, closes sockets, flushes state
        } catch (e) {
            app.log.error('[STOP ERROR]', e.message);
        }
        process.exit(code);
    }

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
    // A cluster worker is retired by its supervisor through disconnect.
    if (clusterRole) process.on('disconnect', () => shutdown('disconnect'));
    // systemctl reload / kill -HUP: re-read config files without a restart.
    else if (process.platform !== 'win32') process.on('SIGHUP', () => app.reload());
    process.on('uncaughtException', (err) => {
        app.log.error('[FATAL] uncaught exception:', err && err.stack ? err.stack : err);
        shutdown('uncaughtException', 1);
    });
    process.on('unhandledRejection', (err) => {
        app.log.error('[FATAL] unhandled rejection:', err && err.stack ? err.stack : err);
        shutdown('unhandledRejection', 1);
    });

    app.start(listenOptions(env))
        .then(() => {
            if (clusterRole) clusterRole.send({ type: 'ready', slot });
        })
        .catch((err) => {
            app.log.error('[START ERROR]', err.message);
            process.exit(1);
        });
}

function main() {
    const env = process.env;
    if (cluster.isPrimary) {
        const count = readWorkers(env);
        if (count > 1) return runSupervisor(env, count);
    }
    return runApp(env);
}

if (require.main === module) main();

module.exports = { createApp };
