'use strict';

// Virtual host table: domain -> local upstream port (or maintenance).
// Stored in a Map so hostile Host values like "__proto__" or "constructor"
// can never hit Object.prototype, and every entry is validated on load.

const fs = require('fs');
const { writeJsonAtomic } = require('../util/atomic-write');
const { validUpstreams, validCanary, routeUpstreams, routeCanary, BALANCE } = require('../proxy/upstreams');
const { validMicrocache } = require('../proxy/cache');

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
    // Several upstreams, load balancing and canary (src/proxy/upstreams.js).
    upstreams: validUpstreams,
    balance: (v) => BALANCE.includes(v),
    canary: validCanary,
    maxSocketsPerUpstream: (v) => Number.isInteger(v) && v >= 1 && v <= 4096,
    microcache: validMicrocache,
    compress: (v) => typeof v === 'boolean',
    // dasiiATR 2 (src/proxy/atr.js)
    priority: (v) => v === 'critical' || v === 'normal' || v === 'low',
    maxConcurrent: (v) => Number.isInteger(v) && v >= 1 && v <= 100000,
    // Maintenance page for the route while it keeps its target (the
    // workspace member's switch; port "maintenance" replaces the target).
    maintenance: (v) => typeof v === 'boolean',
    // Catch-all (v3.3): subdomains without a route of their own are served
    // by this route (see catchAllParent).
    catchAll: (v) => typeof v === 'boolean',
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

// v2 format "3000" / "maintenance", or { "port": 3000, ...options }.
function parseEntry(value) {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
        const { port: rawPort, ...rest } = value;
        const options = parseOptions(rest);
        if (options === null) return null;
        // With an upstream list the port is optional (it is the first upstream's).
        if (rawPort === undefined && options.upstreams) return { port: options.upstreams.find((u) => !u.backup).port || 0, options };
        const port = parsePort(rawPort);
        return port === null ? null : { port, options };
    }
    const port = parsePort(value);
    return port === null ? null : { port, options: {} };
}

// The route key for a host that has no route of its own: its nearest parent
// domain with a route, if that route has catchAll on. Like a DNS wildcard, a
// closer existing name stops the search, and a bare TLD never matches.
// getRoute(host) returns a route or undefined.
function catchAllParent(host, getRoute) {
    if (typeof host !== 'string') return null;
    for (let i = host.indexOf('.'); i !== -1; i = host.indexOf('.', i + 1)) {
        const parent = host.slice(i + 1);
        if (!parent.includes('.')) return null;
        const r = getRoute(parent);
        if (r) return r.options && r.options.catchAll === true ? parent : null;
    }
    return null;
}

function createVhostStore({ file, log }) {
    let routes = new Map();

    function toRoute(port, options = {}) {
        const methods = options.methods ? new Set(options.methods) : null;
        if (port === MAINTENANCE) return { maintenance: true, port: MAINTENANCE, options, methods };
        // Pre-built upstream objects so the hot path does no string building.
        const upstreams = routeUpstreams(port, options);
        const first = upstreams.find((u) => !u.backup) || upstreams[0];
        const effectivePort = first.port || port || 0;
        return { maintenance: options.maintenance === true, port: effectivePort, options, methods, upstreams, canary: routeCanary(options), target: { host: first.host || '127.0.0.1', port: effectivePort } };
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
            if (!Object.keys(r.options).length) out[host] = String(r.port);
            else if (r.options.upstreams) out[host] = { ...r.options };
            else out[host] = { port: r.port, ...r.options };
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

    // Replaces route options (keeps the port unless upstreams define it).
    function setOptions(domain, options) {
        const host = normalizeHost(domain);
        const existing = host && routes.get(host);
        if (!existing || existing.port === MAINTENANCE) return { ok: false, error: 'domain' };
        const clean = parseOptions(options);
        if (clean === null) return { ok: false, error: 'options' };
        const port = clean.upstreams ? clean.upstreams.find((u) => !u.backup).port || 0 : existing.port;
        routes.set(host, toRoute(port, clean));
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
        setOptions,
        remove,
        toJSON,
        get: (host) => (host ? routes.get(host) : undefined),
        entries: () => [...routes],
        size: () => routes.size,
    };
}

module.exports = { normalizeHost, parsePort, parseOptions, parseEntry, createVhostStore, catchAllParent, MAINTENANCE };
