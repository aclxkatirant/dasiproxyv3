'use strict';

// Microcache: per-route opt-in, 1-10 s cache of anonymous GET/HEAD answers,
// with request coalescing so a burst of identical requests reaches the
// upstream once. Memory only, bounded by entries and bytes (LRU).
//
// Never cached: requests with Authorization or cookies (unless every cookie
// name is listed in the route's ignoreCookies), answers with Set-Cookie,
// Cache-Control no-store/private/no-cache or max-age=0, Vary: *, a status
// outside the route's list (200, 301, 404 by default), or a body above the
// size cap (1 MB by default).
//
// Key: scheme + host + path + query (as sent; parameter order can matter to
// the backend) + the request headers named in the answer's Vary. Only GET
// fills the cache; HEAD is answered from a GET entry or bypasses it.
// Requests whose headers were changed by a rule bypass the cache.

const DEFAULTS = { ttl: 5, statuses: [200, 301, 404], maxBodyBytes: 1024 * 1024, staleWhileRevalidate: 0, ignoreCookies: [], header: true };
const COALESCE_WAIT_MS = 5000;

function routeSettings(raw) {
    if (!raw || raw.enabled !== true) return null;
    return {
        ttl: raw.ttl || DEFAULTS.ttl,
        statuses: raw.statuses || DEFAULTS.statuses,
        maxBodyBytes: raw.maxBodyBytes || DEFAULTS.maxBodyBytes,
        staleWhileRevalidate: raw.staleWhileRevalidate || 0,
        ignoreCookies: new Set(raw.ignoreCookies || []),
        header: raw.header !== false,
    };
}

function validMicrocache(v) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
    for (const k of Object.keys(v)) if (!['enabled', 'ttl', 'statuses', 'maxBodyBytes', 'staleWhileRevalidate', 'ignoreCookies', 'header'].includes(k)) return false;
    if (typeof v.enabled !== 'boolean') return false;
    if (v.ttl !== undefined && (!Number.isInteger(v.ttl) || v.ttl < 1 || v.ttl > 10)) return false;
    if (v.statuses !== undefined && !(Array.isArray(v.statuses) && v.statuses.length > 0 && v.statuses.length <= 10 && v.statuses.every((s) => [200, 203, 204, 301, 302, 404, 410].includes(s)))) return false;
    if (v.maxBodyBytes !== undefined && (!Number.isInteger(v.maxBodyBytes) || v.maxBodyBytes < 1 || v.maxBodyBytes > 10 * 1024 * 1024)) return false;
    if (v.staleWhileRevalidate !== undefined && (!Number.isInteger(v.staleWhileRevalidate) || v.staleWhileRevalidate < 0 || v.staleWhileRevalidate > 5)) return false;
    if (v.ignoreCookies !== undefined && !(Array.isArray(v.ignoreCookies) && v.ignoreCookies.length <= 20 && v.ignoreCookies.every((c) => typeof c === 'string' && /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/.test(c)))) return false;
    if (v.header !== undefined && typeof v.header !== 'boolean') return false;
    return true;
}

// Cache-Control directives of a header value, lower-cased.
function directives(v) {
    const out = new Map();
    for (const part of String(v || '').toLowerCase().split(',')) {
        const [k, val] = part.trim().split('=');
        if (k) out.set(k, val === undefined ? true : val.replace(/"/g, ''));
    }
    return out;
}

function splitQuery(url) {
    const q = url.indexOf('?');
    return q < 0 ? [url, ''] : [url.slice(0, q), url.slice(q + 1)];
}

function createMicrocache({ now = () => Date.now(), maxEntries = 10000, maxBytes = 64 * 1024 * 1024 } = {}) {
    const entries = new Map(); // full key -> { status, headers, body, storedAt, expires, staleUntil, bytes, host, path }
    const vary = new Map(); // base key -> [header names]
    const inflight = new Map(); // full key -> { waiters: [fn] }
    const stats = { hits: 0, misses: 0, bypass: 0, coalesced: 0, stale: 0, evictions: 0, stores: 0 };
    let bytes = 0;
    // Per-owner accounting (an owner is a workspace id): bytes held, for the
    // workspace byte budget, and the same counters as above.
    const owners = new Map(); // owner -> { bytes, entries, hits, misses, bypass, coalesced, stale, evictions, stores }
    function ownerRec(owner) {
        let o = owners.get(owner);
        if (!o) {
            o = { bytes: 0, entries: 0, hits: 0, misses: 0, bypass: 0, coalesced: 0, stale: 0, evictions: 0, stores: 0 };
            owners.set(owner, o);
        }
        return o;
    }
    const count = (owner, field) => {
        stats[field]++;
        if (owner) ownerRec(owner)[field]++;
    };

    function evict(key) {
        const e = entries.get(key);
        if (!e) return;
        bytes -= e.bytes;
        if (e.owner) {
            const o = ownerRec(e.owner);
            o.bytes -= e.bytes;
            o.entries--;
        }
        entries.delete(key);
    }
    // Keeps one owner within its byte budget by dropping that owner's oldest
    // entries (only walked when the owner is over its budget).
    function makeOwnerRoom(owner, need, budget) {
        const o = ownerRec(owner);
        if (o.bytes + need <= budget) return;
        for (const [key, e] of entries) {
            if (e.owner !== owner) continue;
            evict(key);
            stats.evictions++;
            o.evictions++;
            if (o.bytes + need <= budget) return;
        }
    }
    function makeRoom(need) {
        while (entries.size >= maxEntries || (bytes + need > maxBytes && entries.size)) {
            evict(entries.keys().next().value);
            stats.evictions++;
        }
    }

    function cookieOk(req, s) {
        const c = req.headers.cookie;
        if (!c) return true;
        if (!s.ignoreCookies.size) return false;
        return String(c)
            .split(';')
            .map((p) => p.split('=')[0].trim())
            .filter(Boolean)
            .every((name) => s.ignoreCookies.has(name));
    }

    function keys(host, req, scheme) {
        const [path, q] = splitQuery(req.url || '/');
        const base = `${scheme}\n${host}\n${path}\n${q}`;
        const names = vary.get(base) || [];
        const full = names.length ? `${base}\n${names.map((n) => `${n}=${req.headers[n] || ''}`).join('\n')}` : base;
        return { base, full, path };
    }

    // Decides what to do with a request:
    //   { type: 'bypass' } | { type: 'hit', entry, stale } |
    //   { type: 'miss', capture } (this request fetches and fills) |
    //   { type: 'wait', promise } (another identical request is fetching)
    // opts: { scheme: 'http' | 'https', rewritten: bool (rules changed headers),
    //         owner: workspace id or null, budget: that owner's byte budget (0: none) }
    function lookup(req, route, host, opts = {}) {
        const s = routeSettings(route.options && route.options.microcache);
        if (!s) return null;
        if ((req.method !== 'GET' && req.method !== 'HEAD') || req.headers.authorization || !cookieOk(req, s) || req.headers.range || opts.rewritten) {
            count(opts.owner, 'bypass');
            return { type: 'bypass', settings: s };
        }
        const owner = opts.owner || null;
        const k = keys(host, req, opts.scheme || 'http');
        const t = now();
        const e = entries.get(k.full);
        if (e && t < e.expires) {
            entries.delete(k.full);
            entries.set(k.full, e);
            count(owner, 'hits');
            return { type: 'hit', entry: e, stale: false, settings: s };
        }
        const pending = inflight.get(k.full);
        if (e && t < e.staleUntil) {
            count(owner, 'stale');
            // Serve stale and refresh once in the background.
            return { type: 'hit', entry: e, stale: true, settings: s, refresh: pending ? null : begin(k, host, s, req.headers, owner, opts.budget) };
        }
        if (e) evict(k.full);
        // A HEAD answer has no body: it must never fill the cache.
        if (req.method === 'HEAD') {
            count(owner, 'bypass');
            return { type: 'bypass', settings: s };
        }
        if (pending) {
            count(owner, 'coalesced');
            return {
                type: 'wait',
                settings: s,
                promise: new Promise((resolve) => {
                    const timer = setTimeout(() => resolve(null), COALESCE_WAIT_MS);
                    pending.waiters.push((entry) => {
                        clearTimeout(timer);
                        resolve(entry);
                    });
                }),
            };
        }
        count(owner, 'misses');
        return { type: 'miss', settings: s, capture: begin(k, host, s, req.headers, owner, opts.budget) };
    }

    // Capture of one upstream answer. begin(status, headers) says whether it
    // is worth buffering; data(chunk) buffers within the cap; end() stores
    // and wakes waiters; abort() wakes them empty-handed.
    function begin(k, host, s, reqHeaders, owner = null, budget = 0) {
        const slot = { waiters: [] };
        inflight.set(k.full, slot);
        let chunks = [];
        let size = 0;
        let keep = false;
        let ttlMs = s.ttl * 1000;
        let status = 0;
        let headers = null;
        let done = false;
        const finish = (entry) => {
            if (done) return;
            done = true;
            if (inflight.get(k.full) === slot) inflight.delete(k.full);
            for (const w of slot.waiters) w(entry);
        };
        return {
            begin(st, h) {
                status = st;
                headers = h;
                const cc = directives(h['cache-control']);
                const age = cc.has('s-maxage') ? Number(cc.get('s-maxage')) : cc.has('max-age') ? Number(cc.get('max-age')) : null;
                if (age !== null && Number.isFinite(age)) ttlMs = Math.min(ttlMs, age * 1000);
                const v = String(h.vary || '').toLowerCase();
                keep =
                    s.statuses.includes(st) &&
                    !h['set-cookie'] &&
                    !cc.has('no-store') &&
                    !cc.has('private') &&
                    !cc.has('no-cache') &&
                    ttlMs > 0 &&
                    !v.split(',').some((x) => x.trim() === '*') &&
                    !(h['content-length'] && Number(h['content-length']) > s.maxBodyBytes);
                if (!keep) finish(null);
                return keep;
            },
            data(chunk) {
                if (!keep) return;
                size += chunk.length;
                if (size > s.maxBodyBytes) {
                    keep = false;
                    chunks = null;
                    return finish(null);
                }
                chunks.push(chunk);
            },
            end() {
                if (!keep) return finish(null);
                const names = String(headers.vary || '')
                    .toLowerCase()
                    .split(',')
                    .map((x) => x.trim())
                    .filter((x) => /^[a-z0-9-]{1,64}$/.test(x))
                    .sort();
                // The Vary list of the answer decides the final key.
                if (names.length) vary.set(k.base, names);
                else vary.delete(k.base);
                const body = Buffer.concat(chunks);
                const t = now();
                const entry = {
                    status,
                    headers,
                    body,
                    storedAt: t,
                    expires: t + ttlMs,
                    staleUntil: t + ttlMs + s.staleWhileRevalidate * 1000,
                    bytes: body.length + 512,
                    host,
                    owner,
                    path: k.path,
                    varyNames: names,
                };
                // An answer larger than the workspace's whole budget is not kept.
                if (owner && budget > 0 && entry.bytes > budget) return finish(null);
                entry.varyValues = names.map((n) => String(reqHeaders[n] || ''));
                const fullKey = names.length ? `${k.base}\n${names.map((n, i) => `${n}=${entry.varyValues[i]}`).join('\n')}` : k.base;
                evict(fullKey);
                if (owner && budget > 0) makeOwnerRoom(owner, entry.bytes, budget);
                makeRoom(entry.bytes);
                entries.set(fullKey, entry);
                bytes += entry.bytes;
                if (owner) {
                    const o = ownerRec(owner);
                    o.bytes += entry.bytes;
                    o.entries++;
                }
                count(owner, 'stores');
                finish(entry);
            },
            abort: () => finish(null),
        };
    }

    // Removes entries of a host and of its subdomains (pages a catch-all route
    // served are stored under the visitor's host), optionally only paths with
    // a prefix.
    // owner: undefined purges whatever matches (platform); a workspace id or
    // null (the default workspace) confines the purge to that owner's entries.
    function purge(host, prefix, owner) {
        let n = 0;
        for (const [key, e] of entries) {
            if (owner !== undefined && e.owner !== owner) continue;
            if ((!host || e.host === host || e.host.endsWith(`.${host}`)) && (!prefix || e.path.startsWith(prefix))) {
                evict(key);
                n++;
            }
        }
        return n;
    }

    function prometheus() {
        const lines = [];
        const metric = (name, type, help, value) => lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`, `${name} ${value}`);
        metric('dasii_cache_hits_total', 'counter', 'Microcache hits (fresh and stale).', stats.hits + stats.stale);
        metric('dasii_cache_misses_total', 'counter', 'Microcache misses.', stats.misses);
        metric('dasii_cache_coalesced_total', 'counter', 'Requests that waited for an identical one.', stats.coalesced);
        metric('dasii_cache_bypass_total', 'counter', 'Requests not eligible for the cache.', stats.bypass);
        metric('dasii_cache_evictions_total', 'counter', 'Entries evicted for space.', stats.evictions);
        metric('dasii_cache_bytes', 'gauge', 'Bytes held.', bytes);
        metric('dasii_cache_entries', 'gauge', 'Entries held.', entries.size);
        return lines.join('\n') + '\n';
    }

    // A coalesced waiter may only take an entry whose Vary headers match its
    // own request (the Vary list is unknown until the first answer).
    const matches = (entry, req) => !entry.varyNames.length || entry.varyNames.every((n, i) => String(req.headers[n] || '') === entry.varyValues[i]);

    return {
        lookup,
        matches,
        purge,
        prometheus,
        stats: () => {
            const lookups = stats.hits + stats.stale + stats.misses + stats.coalesced;
            return { ...stats, entries: entries.size, bytes, hitRatio: lookups ? (stats.hits + stats.stale + stats.coalesced) / lookups : 0 };
        },
        // Numbers of one owner only (a workspace's cache card and metrics).
        statsFor(owner) {
            const o = owners.get(owner) || { bytes: 0, entries: 0, hits: 0, misses: 0, bypass: 0, coalesced: 0, stale: 0, evictions: 0, stores: 0 };
            const lookups = o.hits + o.stale + o.misses + o.coalesced;
            return { hits: o.hits, misses: o.misses, bypass: o.bypass, coalesced: o.coalesced, stale: o.stale, evictions: o.evictions, stores: o.stores, entries: o.entries, bytes: o.bytes, hitRatio: lookups ? (o.hits + o.stale + o.coalesced) / lookups : 0 };
        },
        forgetOwner(owner) {
            for (const [key, e] of entries) if (e.owner === owner) evict(key);
            owners.delete(owner);
        },
        size: () => entries.size,
    };
}

module.exports = { createMicrocache, validMicrocache, routeSettings, DEFAULTS };
