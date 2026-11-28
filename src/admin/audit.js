'use strict';

// Audit log of admin actions: who (IP), what (event code), when, and a small
// detail object that never contains secrets. Appended as JSON lines to
// audit.log in the data directory; the last entries stay in memory for the
// dashboard.

const fs = require('fs');

const MEMORY = 500;
const MAX_DETAIL = 400;

function createAuditLog({ file, log, now = () => Date.now() }) {
    const recent = [];
    let stream = null;

    // Load the tail of an existing log so the dashboard shows history.
    try {
        const stat = fs.statSync(file);
        const size = Math.min(stat.size, 256 * 1024);
        const fd = fs.openSync(file, 'r');
        const buf = Buffer.alloc(size);
        fs.readSync(fd, buf, 0, size, stat.size - size);
        fs.closeSync(fd);
        for (const line of buf.toString('utf8').split('\n').slice(size < stat.size ? 1 : 0)) {
            if (!line) continue;
            try {
                recent.push(JSON.parse(line));
            } catch {
                // a torn last line from a crash; skip it
            }
        }
        recent.splice(0, Math.max(0, recent.length - MEMORY));
    } catch (e) {
        if (e.code !== 'ENOENT') log.error('[AUDIT] could not read audit.log:', e.message);
    }

    function writer() {
        if (!stream) {
            stream = fs.createWriteStream(file, { flags: 'a', mode: 0o600 });
            stream.on('error', (e) => log.error('[AUDIT] write failed:', e.message));
        }
        return stream;
    }

    // record('vhost.added', '127.0.0.1', { domain: 'a.test' })
    function record(event, ip, detail) {
        let d = detail || null;
        if (d && JSON.stringify(d).length > MAX_DETAIL) d = { truncated: true };
        const entry = { time: new Date(now()).toISOString(), event, ip: ip || null, detail: d };
        recent.push(entry);
        if (recent.length > MEMORY) recent.shift();
        writer().write(JSON.stringify(entry) + '\n');
        return entry;
    }

    return {
        record,
        recent: (limit = 100) => recent.slice(-limit).reverse(),
        flush: () => (stream ? new Promise((r) => stream.end(r)).then(() => (stream = null)) : Promise.resolve()),
    };
}

module.exports = { createAuditLog };
