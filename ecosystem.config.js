'use strict';

// PM2 process file (Windows installs and anyone who prefers PM2 to systemd).
// `pm2 start ecosystem.config.js` then `pm2 save`.
const path = require('path');

const dataDir =
    process.env.DASIIPROXY_DATA_DIR ||
    (process.platform === 'win32' ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'dasiiproxy') : '/var/lib/dasiiproxy');

module.exports = {
    apps: [
        {
            name: 'dasiiproxy',
            script: path.join(__dirname, 'server.js'),
            cwd: __dirname,
            instances: 1,
            exec_mode: 'fork',
            max_memory_restart: '512M',
            kill_timeout: 15000, // server.js drains connections on SIGINT/SIGTERM
            env: { NODE_ENV: 'production', DASIIPROXY_DATA_DIR: dataDir },
            out_file: path.join(dataDir, 'logs', 'pm2-out.log'),
            error_file: path.join(dataDir, 'logs', 'pm2-error.log'),
            merge_logs: true,
            time: true,
        },
    ],
};
