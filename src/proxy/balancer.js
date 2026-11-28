'use strict';

// Load balancing across a route's upstreams.
//   round-robin   in turn, weights ignored
//   weighted      smooth weighted round robin (nginx algorithm)
//   least-conn    fewest requests in flight
//   ip-hash       sticky by client (IPv6 per /64)
// Upstreams that are down (active check or passive failures), draining or
// already tried for this request are skipped; backups are used only when no
// primary is available. A canary upstream takes `percent` of the requests,
// sticky by client IP or session, and is never chosen otherwise.
//
// Passive health per upstream: FAILS_TO_DOWN consecutive connect failures
// mark it down for a cool-down; after that one request may try it again
// (half-open), and a success marks it up. Active checks (src/proxy/health.js)
// set the state directly. All state is in memory.

const { subnetKey } = require('../security/ip');

const FAILS_TO_DOWN = 3;
const COOL_DOWN_MS = 10000;
// Failures a visitor cannot cause: the connection never came up (refused,
// unreachable, name not found, missing socket file) or the upstream's
// certificate was rejected. Resets and errors after a connection was made
// never count: a request could provoke those.
const CONNECT_ERRORS = new Set(['ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'ENOENT']);
const TLS_ERRORS = new Set(['CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY']);

// FNV-1a 32-bit
function hash(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
        h ^= s.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h;
}

function createBalancer({ now = () => Date.now(), random = Math.random } = {}) {
    const ups = new Map(); // upstream key -> { inFlight, fails, downUntil, activeDown, ok }
    const rr = new Map(); // route host -> counter
    const swrr = new Map(); // route host -> Map(key -> current weight)

    function state(key) {
        let s = ups.get(key);
        if (!s) {
            s = { inFlight: 0, fails: 0, downUntil: 0, activeDown: false };
            ups.set(key, s);
        }
        return s;
    }
    // Available for a new request (half-open after the cool-down).
    function available(u) {
        if (u.drain) return false;
        const s = state(u.key);
        if (s.activeDown) return false;
        return s.downUntil === 0 || now() >= s.downUntil;
    }
    const isDown = (u) => {
        const s = state(u.key);
        return s.activeDown || (s.downUntil !== 0 && now() < s.downUntil);
    };

    function choose(host, route, list, clientKey) {
        if (list.length === 1) return list[0];
        const algo = route.options.balance || 'round-robin';
        if (algo === 'ip-hash') return list[hash(clientKey || '') % list.length];
        if (algo === 'least-conn') {
            let best = null;
            let bestN = Infinity;
            const start = (rr.get(host) || 0) % list.length;
            rr.set(host, start + 1);
            for (let i = 0; i < list.length; i++) {
                const u = list[(start + i) % list.length];
                const n = state(u.key).inFlight / u.weight;
                if (n < bestN) {
                    best = u;
                    bestN = n;
                }
            }
            return best;
        }
        if (algo === 'weighted') {
            let table = swrr.get(host);
            if (!table) {
                table = new Map();
                swrr.set(host, table);
            }
            let total = 0;
            let best = null;
            for (const u of list) {
                const cw = (table.get(u.key) || 0) + u.weight;
                table.set(u.key, cw);
                total += u.weight;
                if (!best || cw > table.get(best.key)) best = u;
            }
            table.set(best.key, table.get(best.key) - total);
            return best;
        }
        const i = rr.get(host) || 0;
        rr.set(host, i + 1);
        return list[i % list.length];
    }

    // pick(host, route, { ip, session, exclude: Set(keys) }) -> upstream or null
    function pick(host, route, opts = {}) {
        const exclude = opts.exclude;
        const ok = (u) => available(u) && !(exclude && exclude.has(u.key));
        const clientKey = opts.ip ? subnetKey(opts.ip) : '';
        const canary = route.canary;
        if (canary && canary.percent > 0 && ok(canary.upstream)) {
            const sticky = canary.stickyBy === 'session' && opts.session ? opts.session : clientKey;
            const bucket = sticky ? hash(`canary|${sticky}`) % 100 : Math.floor(random() * 100);
            if (bucket < canary.percent) return canary.upstream;
        }
        const primaries = route.upstreams.filter((u) => !u.backup && ok(u));
        if (primaries.length) return choose(host, route, primaries, clientKey);
        const backups = route.upstreams.filter((u) => u.backup && ok(u));
        if (backups.length) return choose(`${host}#backup`, route, backups, clientKey);
        return null;
    }

    return {
        pick,
        start(u) {
            state(u.key).inFlight++;
        },
        // done(upstream, { ok, code, connected, passive }): in-flight count and
        // passive health. passive is false for routes with one upstream: those
        // are only taken out by the active check.
        done(u, result) {
            const s = state(u.key);
            if (s.inFlight > 0) s.inFlight--;
            if (result.ok) {
                s.fails = 0;
                s.downUntil = 0;
            } else if (result.passive !== false && ((!result.connected && CONNECT_ERRORS.has(result.code)) || TLS_ERRORS.has(result.code))) {
                s.fails++;
                if (s.fails >= FAILS_TO_DOWN) s.downUntil = now() + COOL_DOWN_MS;
            }
        },
        setActive(u, up) {
            const s = state(u.key);
            s.activeDown = !up;
            if (up) {
                s.fails = 0;
                s.downUntil = 0;
            }
        },
        isDown,
        // A route is down when none of its upstreams (canary aside) can serve.
        routeDown: (route) => route.upstreams.every((u) => u.drain || isDown(u)),
        inFlight: (u) => state(u.key).inFlight,
        snapshot(route) {
            const all = route.canary ? [...route.upstreams, route.canary.upstream] : route.upstreams;
            return all.map((u) => ({ label: u.label, protocol: u.protocol, weight: u.weight, backup: Boolean(u.backup), drain: Boolean(u.drain), canary: Boolean(u.canary), down: isDown(u), inFlight: state(u.key).inFlight }));
        },
        forget(keep) {
            for (const k of ups.keys()) if (!keep.has(k)) ups.delete(k);
        },
    };
}

module.exports = { createBalancer, hash, FAILS_TO_DOWN, COOL_DOWN_MS, CONNECT_ERRORS, TLS_ERRORS };
