'use strict';

// Daily access log files (logs/access-YYYY-MM-DD.log) written through one
// buffered stream instead of one appendFile per request. Files older than
// the retention period are deleted.

const fs = require('fs');
const path = require('path');

const FILE_RE = /^access-(\d{4}-\d{2}-\d{2})\.log$/;
const DAY_MS = 24 * 60 * 60 * 1000;

function createAccessLog({ dir, log, getRetentionDays = () => 14, now = () => Date.now() }) {
    let day = null;
    let stream = null;

    function open(ymd) {
        if (stream) stream.end();
        day = ymd;
        stream = fs.createWriteStream(path.join(dir, `access-${ymd}.log`), { flags: 'a', mode: 0o640 });
        stream.on('error', (e) => log.error('[LOG ERROR]', e.message));
        prune();
    }

    function write(line) {
        const iso = new Date(now()).toISOString();
        const ymd = iso.slice(0, 10);
        if (ymd !== day) open(ymd);
        // One entry per line, whatever the request contained.
        stream.write(`[${ymd} ${iso.slice(11, 19)}] ${String(line).replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ')}\n`);
    }

    function prune() {
        const days = getRetentionDays();
        if (!(days > 0)) return; // 0 keeps everything
        const cutoff = new Date(now() - days * DAY_MS).toISOString().slice(0, 10);
        fs.readdir(dir, (err, names) => {
            if (err) return log.error('[LOG ERROR]', err.message);
            for (const name of names) {
                const m = FILE_RE.exec(name);
                if (m && m[1] < cutoff) fs.unlink(path.join(dir, name), () => {});
            }
        });
    }

    function flush() {
        if (!stream) return Promise.resolve();
        const s = stream;
        stream = null;
        day = null;
        return new Promise((resolve) => s.end(resolve));
    }

    return { write, prune, flush };
}

module.exports = { createAccessLog };
