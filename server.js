'use strict';

// Entry point kept at the repo root so `node server.js` and existing PM2
// setups keep working. All logic lives in src/.

const { createApp } = require('./src/app');

if (require.main === module) {
    const app = createApp({ dataDir: process.env.DASIIPROXY_DATA_DIR || undefined });
    app.start({
        proxyPort: Number(process.env.DASIIPROXY_PROXY_PORT || 80),
        dashboardPort: Number(process.env.DASIIPROXY_DASHBOARD_PORT || 8081),
    }).catch((err) => {
        app.log.error('[START ERROR]', err.message);
        process.exit(1);
    });
}

module.exports = { createApp };
