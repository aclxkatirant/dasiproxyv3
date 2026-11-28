'use strict';

// Audit log of admin actions: who (IP), what (event code), when, and a small
// detail object that never contains secrets. Appended as JSON lines to
// audit.log in the data directory; the last entries stay in memory for the
// dashboard.

const fs = require('fs');

const MEMORY = 500;
const MAX_DETAIL = 400;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // then audit.log -> audit.log.1
const FAIL_WINDOW_MS = 10 * 60 * 1000;

function createAuditLog({ file, log, now = () => Date.now() }) {
    const recent = [];
    let stream = null;
    let written = 0;
    const failures = new Map(); // ip -> { count, since }: one entry per IP per window

    // Load the tail of an existing log so the dashboard shows history.
    try {
        // Open first, then stat the open descriptor: no check-then-use race.
        const fd = fs.openSync(file, 'r');
        const stat = fs.fstatSync(fd);
        const size = Math.min(stat.size, 256 * 1024);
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
        if (stream && written > MAX_FILE_BYTES) {
            stream.end();
            stream = null;
            try {
                fs.renameSync(file, `${file}.1`);
            } catch (e) {
                log.error('[AUDIT] rotate failed:', e.message);
            }
        }
        if (!stream) {
            try {
                written = fs.statSync(file).size;
            } catch {
                written = 0;
            }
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
        const line = JSON.stringify(entry) + '\n';
        writer().write(line);
        written += line.length;
        return entry;
    }

    // Failed logins are unauthenticated, so they are merged: the first one
    // per IP in a 10 minute window is written, later ones only counted and
    // reported with the next entry after the window.
    function recordFailure(ip, code) {
        const t = now();
        const f = failures.get(ip);
        if (f && t - f.since < FAIL_WINDOW_MS) {
            f.count++;
            return null;
        }
        const previous = f ? f.count - 1 : 0;
        failures.delete(ip);
        failures.set(ip, { count: 1, since: t });
        if (failures.size > 10000) failures.delete(failures.keys().next().value);
        return record('auth.login.failed', ip, previous > 0 ? { code, earlierFailures: previous } : { code });
    }

    return {
        record,
        recordFailure,
        recent: (limit = 100) => recent.slice(-limit).reverse(),
        flush: () => (stream ? new Promise((r) => stream.end(r)).then(() => (stream = null)) : Promise.resolve()),
    };
}

module.exports = { createAuditLog };
