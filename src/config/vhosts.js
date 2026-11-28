'use strict';

// Virtual host table: domain -> local upstream port (or maintenance).
// Stored in a Map so hostile Host values like "__proto__" or "constructor"
// can never hit Object.prototype, and every entry is validated on load.

const fs = require('fs');
const { writeJsonAtomic } = require('../util/atomic-write');

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const MAINTENANCE = 'maintenance';

// Lower-cases, strips the port and a trailing dot. Returns null for anything
// that is not a syntactically valid DNS hostname (IP literals included).
function normalizeHost(raw) {
    if (typeof raw !== 'string') return null;
    let host = raw.trim().toLowerCase();
    if (host.startsWith('[')) return null; // IPv6 literal
    const colon = host.indexOf(':');
    if (colon !== -1) {
        const port = host.slice(colon + 1);
        if (!/^\d{1,5}$/.test(port)) return null;
        host = host.slice(0, colon);
    }
    if (host.endsWith('.')) host = host.slice(0, -1);
    if (!host || host.length > 253) return null;
    const labels = host.split('.');
    if (!labels.every((l) => LABEL.test(l))) return null;
    if (/^\d+$/.test(labels[labels.length - 1])) return null; // bare IPv4 or numeric TLD
    return host;
}

const METHOD = /^[A-Z]{3,10}$/;

// Per-route options (B2, B11, B15, B16). Unknown keys are rejected.
const OPTION_RULES = {
    methods: (v) => Array.isArray(v) && v.length > 0 && v.length <= 20 && v.every((m) => typeof m === 'string' && METHOD.test(m)),
    minUserAgentLength: (v) => Number.isInteger(v) && v >= 0 && v <= 64,
    errorPages: (v) => v === 'replace' || v === 'passthrough',
    frameOptions: (v) => v === 'DENY' || v === 'SAMEORIGIN' || v === 'off',
    timeoutMs: (v) => Number.isInteger(v) && v >= 1000 && v <= 3600000,
    wsIdleMs: (v) => Number.isInteger(v) && v >= 1000 && v <= 86400000,
    maxBodyBytes: (v) => Number.isInteger(v) && v >= 0 && v <= 10 * 1024 ** 3,
    honeypot: (v) => typeof v === 'boolean', // false for sites that really serve e.g. /wp-login.php
};

// Returns cleaned options or null if any key/value is invalid.
function parseOptions(raw) {
    if (raw === undefined) return {};
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const out = {};
    for (const [k, v] of Object.entries(raw)) {
        if (!Object.prototype.hasOwnProperty.call(OPTION_RULES, k) || !OPTION_RULES[k](v)) return null;
        out[k] = k === 'methods' ? Array.from(new Set(v)) : v;
    }
    return out;
}

// Integer 1-65535 (number or numeric string) or the literal "maintenance".
function parsePort(value) {
    if (value === MAINTENANCE) return MAINTENANCE;
    const str = typeof value === 'number' ? String(value) : value;
    if (typeof str !== 'string' || !/^\d{1,5}$/.test(str)) return null;
    const n = Number(str);
    return n >= 1 && n <= 65535 ? n : null;
}

function createVhostStore({ file, log }) {
    let routes = new Map();

    function toRoute(port, options = {}) {
        const methods = options.methods ? new Set(options.methods) : null;
        if (port === MAINTENANCE) return { maintenance: true, port: MAINTENANCE, options, methods };
        // Pre-built target so the hot path does no URL string building.
        return { maintenance: false, port, options, methods, target: { host: '127.0.0.1', port } };
    }

    // v2 format "3000" / "maintenance", or { "port": 3000, ...options }.
    function parseEntry(value) {
        if (value && typeof value === 'object' && !Array.isArray(value)) {
            const { port: rawPort, ...rest } = value;
            const port = parsePort(rawPort);
            const options = parseOptions(rest);
            return port === null || options === null ? null : { port, options };
        }
        const port = parsePort(value);
        return port === null ? null : { port, options: {} };
    }

    function load() {
        let raw;
        try {
            raw = JSON.parse(fs.readFileSync(file, 'utf8'));
        } catch (e) {
            if (e.code === 'ENOENT') {
                routes = new Map();
                save();
                return true;
            }
            log.error('[VHOSTS ERROR] vhosts.json could not be read:', e.message);
            return false;
        }
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            log.error('[VHOSTS ERROR] vhosts.json must be an object');
            return false;
        }
        const next = new Map();
        for (const [domain, value] of Object.entries(raw)) {
            const host = normalizeHost(domain);
            const entry = parseEntry(value);
            if (!host || !entry) {
                log.warn('[VHOSTS] skipping invalid entry:', JSON.stringify(domain), '->', JSON.stringify(value));
                continue;
            }
            next.set(host, toRoute(entry.port, entry.options));
        }
        routes = next;
        log.info('[VHOSTS] loaded', routes.size, 'domain(s)');
        return true;
    }

    // Same on-disk format as v2 ({ "site.com": "3000" }) unless a route has
    // options, then { "site.com": { "port": 3000, ... } }.
    function toJSON() {
        const out = {};
        for (const [host, r] of routes) {
            out[host] = Object.keys(r.options).length ? { port: r.port, ...r.options } : String(r.port);
        }
        return out;
    }

    function save() {
        return writeJsonAtomic(file, toJSON());
    }

    // Returns { ok: true, host } or { ok: false, error: 'domain' | 'port' | 'options' }.
    function set(domain, value, rawOptions) {
        const host = normalizeHost(domain);
        if (!host) return { ok: false, error: 'domain' };
        const port = parsePort(value);
        if (port === null) return { ok: false, error: 'port' };
        // No options given: keep the route's existing options.
        const existing = routes.get(host);
        const options = rawOptions === undefined && existing ? existing.options : parseOptions(rawOptions);
        if (options === null) return { ok: false, error: 'options' };
        routes.set(host, toRoute(port, options));
        return { ok: true, host };
    }

    function remove(domain) {
        const host = normalizeHost(domain);
        return Boolean(host) && routes.delete(host);
    }

    return {
        load,
        save,
        set,
        remove,
        toJSON,
        get: (host) => (host ? routes.get(host) : undefined),
        entries: () => [...routes],
        size: () => routes.size,
    };
}

module.exports = { normalizeHost, parsePort, parseOptions, createVhostStore, MAINTENANCE };
