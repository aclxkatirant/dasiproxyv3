'use strict';

// Certificate store for the HTTPS listener. Certificates live in
// <dataDir>/certs as <name>.crt + <name>.key (PEM). Each pair is checked
// (parseable, key matches, not expired) and indexed by the names it covers
// (subject alternative names, else the common name), wildcards included.
// SNI picks the most specific match: exact name, then *.parent, then the
// default certificate.
//
// The directory is re-read on demand (reload) and by a watcher with a
// short debounce, so a renewed certificate takes effect without a restart.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const { writeFileAtomicSync } = require('../util/atomic-write');

const NAME_RE = /^[a-z0-9_][a-z0-9_.-]{0,250}$/;
const MAX_PEM = 64 * 1024;

function namesOf(x509) {
    const out = [];
    if (x509.subjectAltName) {
        for (const part of x509.subjectAltName.split(',')) {
            const m = /^\s*DNS:(.+)$/.exec(part);
            if (m) out.push(m[1].trim().toLowerCase());
        }
    }
    if (!out.length) {
        const cn = /(?:^|\n)CN=([^\n]+)/.exec(x509.subject || '');
        if (cn) out.push(cn[1].trim().toLowerCase());
    }
    return out;
}

// Validates a PEM pair; returns { info } or { error: code }.
function inspect(certPem, keyPem, now = Date.now()) {
    if (typeof certPem !== 'string' || typeof keyPem !== 'string' || certPem.length > MAX_PEM || keyPem.length > MAX_PEM) return { error: 'certs.invalid' };
    let x509;
    let key;
    try {
        x509 = new crypto.X509Certificate(certPem);
    } catch {
        return { error: 'certs.badCert' };
    }
    try {
        key = crypto.createPrivateKey(keyPem);
    } catch {
        return { error: 'certs.badKey' };
    }
    if (!x509.checkPrivateKey(key)) return { error: 'certs.keyMismatch' };
    const validTo = Date.parse(x509.validTo);
    const validFrom = Date.parse(x509.validFrom);
    const names = namesOf(x509);
    if (!names.length) return { error: 'certs.noNames' };
    return {
        info: {
            names,
            issuer: (/(?:^|\n)(?:O|CN)=([^\n]+)/.exec(x509.issuer || '') || [])[1] || '',
            validFrom,
            validTo,
            expired: validTo <= now,
            fingerprint256: x509.fingerprint256,
            cloudflareOrigin: /CloudFlare Origin/i.test(x509.issuer || ''),
        },
    };
}

// contextExtras(): options added to every SNI context, e.g. { ca } for
// client-certificate checks (origin pulls), which use the SNI context.
function createCertStore({ dir, log, now = () => Date.now(), getDefaultName = () => null, contextExtras = () => ({}) }) {
    let entries = new Map(); // name -> { name, info, context }
    let byHost = new Map(); // host or *.parent -> entry

    function ensureDir() {
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    function load() {
        const next = new Map();
        let files = [];
        try {
            files = fs.readdirSync(dir);
        } catch (e) {
            if (e.code !== 'ENOENT') log.error('[TLS] certs directory could not be read:', e.message);
        }
        for (const f of files) {
            if (!f.endsWith('.crt')) continue;
            const name = f.slice(0, -4);
            if (!NAME_RE.test(name)) continue;
            let cert;
            let key;
            try {
                cert = fs.readFileSync(path.join(dir, f), 'utf8');
                key = fs.readFileSync(path.join(dir, `${name}.key`), 'utf8');
            } catch {
                log.error('[TLS] key missing for certificate', name);
                continue;
            }
            const r = inspect(cert, key, now());
            if (r.error) {
                log.error('[TLS] certificate skipped:', name, r.error);
                continue;
            }
            if (r.info.expired) log.warn('[TLS] certificate expired:', name);
            next.set(name, { name, info: r.info, context: tls.createSecureContext({ ...contextExtras(), cert, key }), cert, key });
        }
        const hosts = new Map();
        // Newest expiry wins when two certificates cover the same name.
        const sorted = [...next.values()].sort((a, b) => a.info.validTo - b.info.validTo);
        for (const e of sorted) if (!e.info.expired) for (const n of e.info.names) hosts.set(n, e);
        entries = next;
        byHost = hosts;
        return entries.size;
    }

    function match(servername) {
        const host = String(servername || '').toLowerCase();
        if (host) {
            const exact = byHost.get(host);
            if (exact) return exact;
            const dot = host.indexOf('.');
            if (dot > 0) {
                const wild = byHost.get(`*${host.slice(dot)}`);
                if (wild) return wild;
            }
        }
        return defaultEntry();
    }

    function defaultEntry() {
        const preferred = getDefaultName();
        if (preferred && entries.has(preferred) && !entries.get(preferred).info.expired) return entries.get(preferred);
        for (const e of entries.values()) if (!e.info.expired) return e;
        return null;
    }

    function sniCallback(servername, cb) {
        const e = match(servername);
        if (e) cb(null, e.context);
        else cb(new Error('no certificate'));
    }

    // Stores a pair (import). Throws { code } on invalid input.
    function put(name, certPem, keyPem) {
        if (!NAME_RE.test(String(name))) throw Object.assign(new Error('certs.name'), { code: 'certs.name' });
        const r = inspect(certPem, keyPem, now());
        if (r.error) throw Object.assign(new Error(r.error), { code: r.error });
        if (r.info.expired) throw Object.assign(new Error('certs.expired'), { code: 'certs.expired' });
        ensureDir();
        writeFileAtomicSync(path.join(dir, `${name}.key`), keyPem, { mode: 0o600 });
        writeFileAtomicSync(path.join(dir, `${name}.crt`), certPem, { mode: 0o644 });
        load();
        return r.info;
    }

    function remove(name) {
        if (!NAME_RE.test(String(name)) || !entries.has(name)) return false;
        for (const ext of ['.crt', '.key']) fs.rmSync(path.join(dir, name + ext), { force: true });
        load();
        return true;
    }

    // Public view: never includes the key.
    function list() {
        return [...entries.values()].map((e) => ({ name: e.name, ...e.info, daysLeft: Math.floor((e.info.validTo - now()) / 86400000) }));
    }

    let watcher = null;
    function watch() {
        ensureDir();
        let timer = null;
        try {
            watcher = fs.watch(dir, () => {
                clearTimeout(timer);
                timer = setTimeout(() => {
                    const n = load();
                    log.info('[TLS] certificates reloaded:', n);
                }, 300);
            });
            watcher.on('error', (e) => log.error('[TLS] watch error:', e.message));
        } catch (e) {
            log.error('[TLS] watch error:', e.message);
        }
        return { close: () => (clearTimeout(timer), watcher && watcher.close()) };
    }

    return { load, match, sniCallback, put, remove, list, watch, has: (name) => entries.has(name), size: () => entries.size, defaultEntry, get: (name) => entries.get(name) || null };
}

module.exports = { createCertStore, inspect, namesOf, NAME_RE };
