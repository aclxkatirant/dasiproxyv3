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

    function toRoute(port) {
        if (port === MAINTENANCE) return { maintenance: true, port: MAINTENANCE };
        // Pre-built target so the hot path does no URL string building.
        return { maintenance: false, port, target: { protocol: 'http:', host: '127.0.0.1', port } };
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
            const port = parsePort(value);
            if (!host || port === null) {
                log.warn('[VHOSTS] skipping invalid entry:', JSON.stringify(domain), '->', JSON.stringify(value));
                continue;
            }
            next.set(host, toRoute(port));
        }
        routes = next;
        log.info('[VHOSTS] loaded', routes.size, 'domain(s)');
        return true;
    }

    // Same on-disk format as v2: { "site.com": "3000" }.
    function toJSON() {
        const out = {};
        for (const [host, r] of routes) out[host] = String(r.port);
        return out;
    }

    function save() {
        return writeJsonAtomic(file, toJSON());
    }

    // Returns { ok: true, host } or { ok: false, error: 'domain' | 'port' }.
    function set(domain, value) {
        const host = normalizeHost(domain);
        if (!host) return { ok: false, error: 'domain' };
        const port = parsePort(value);
        if (port === null) return { ok: false, error: 'port' };
        routes.set(host, toRoute(port));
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
        size: () => routes.size,
    };
}

module.exports = { normalizeHost, parsePort, createVhostStore, MAINTENANCE };
