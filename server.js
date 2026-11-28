'use strict';

// Entry point kept at the repo root so `node server.js` and existing PM2
// setups keep working. All logic lives in src/.

const { createApp } = require('./src/app');

function main() {
    const env = process.env;
    const app = createApp({ dataDir: env.DASIIPROXY_DATA_DIR || undefined });
    const listen = { proxyPort: Number(env.DASIIPROXY_PROXY_PORT || 80) };
    if (env.DASIIPROXY_PROXY_HOST) listen.proxyHost = env.DASIIPROXY_PROXY_HOST;
    if (env.DASIIPROXY_DASHBOARD_PORT) listen.dashboardPort = Number(env.DASIIPROXY_DASHBOARD_PORT);
    if (env.DASIIPROXY_DASHBOARD_HOST) listen.dashboardHost = env.DASIIPROXY_DASHBOARD_HOST;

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
    // systemctl reload / kill -HUP: re-read config files without a restart.
    if (process.platform !== 'win32') process.on('SIGHUP', () => app.reload());
    process.on('uncaughtException', (err) => {
        app.log.error('[FATAL] uncaught exception:', err && err.stack ? err.stack : err);
        shutdown('uncaughtException', 1);
    });
    process.on('unhandledRejection', (err) => {
        app.log.error('[FATAL] unhandled rejection:', err && err.stack ? err.stack : err);
        shutdown('unhandledRejection', 1);
    });

    app.start(listen).catch((err) => {
        app.log.error('[START ERROR]', err.message);
        process.exit(1);
    });
}

if (require.main === module) main();

module.exports = { createApp };
