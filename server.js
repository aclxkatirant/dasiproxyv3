'use strict';

// Entry point kept at the repo root so `node server.js` and existing PM2
// setups keep working. All logic lives in src/.

const { createApp } = require('./src/app');

if (require.main === module) {
    const env = process.env;
    const app = createApp({ dataDir: env.DASIIPROXY_DATA_DIR || undefined });
    const listen = { proxyPort: Number(env.DASIIPROXY_PROXY_PORT || 80) };
    if (env.DASIIPROXY_PROXY_HOST) listen.proxyHost = env.DASIIPROXY_PROXY_HOST;
    if (env.DASIIPROXY_DASHBOARD_PORT) listen.dashboardPort = Number(env.DASIIPROXY_DASHBOARD_PORT);
    if (env.DASIIPROXY_DASHBOARD_HOST) listen.dashboardHost = env.DASIIPROXY_DASHBOARD_HOST;
    app.start(listen).catch((err) => {
        app.log.error('[START ERROR]', err.message);
        process.exit(1);
    });
}

module.exports = { createApp };
