'use strict';

// Upstream health (v3 feature 7, P20).
//   - active: a TCP connect to every route's target every intervalMs
//     (faster while a target is down, so recovery is noticed quickly);
//   - passive: only connect-level errors (refused, host unreachable) count;
//     visitors cannot cause those, unlike timeouts or resets on a slow
//     endpoint. Reaching the threshold triggers an immediate active probe,
//     and only a failed probe opens the breaker;
//   - circuit breaker: a target marked down answers 502 at once instead of
//     making every visitor wait for a connect timeout. The next successful
//     active check closes the breaker again.
// onChange(host, status) fires on up <-> down transitions (for alerts).

const net = require('net');

const FAILS_TO_DOWN = 3;
const PASSIVE_CODES = new Set(['ECONNREFUSED', 'EHOSTUNREACH']);

// target: a port number (127.0.0.1), { host, port } or { socket }.
function probe(target, timeoutMs) {
    return new Promise((resolve) => {
        const opts = typeof target === 'number' ? { host: '127.0.0.1', port: target } : target.socket ? { path: target.socket } : { host: target.host, port: target.port };
        const socket = net.connect(opts);
        const done = (ok) => {
            socket.destroy();
            resolve(ok);
        };
        socket.setTimeout(timeoutMs, () => done(false));
        socket.once('connect', () => done(true));
        socket.once('error', () => done(false));
    });
}

function createHealth({ vhosts, intervalMs = 30000, downIntervalMs = 10000, timeoutMs = 2000, onChange, onUpstream, now = () => Date.now(), check = probe }) {
    const state = new Map(); // host -> { status, since, lastCheck, failures, latencyMs }
    let timer = null;
    let running = false;

    function entry(host) {
        let e = state.get(host);
        if (!e) {
            e = { status: 'unknown', since: now(), lastCheck: null, failures: 0, latencyMs: null };
            state.set(host, e);
        }
        return e;
    }

    function set(host, status) {
        const e = entry(host);
        if (e.status === status) return;
        const previous = e.status;
        e.status = status;
        e.since = now();
        // A target found up at startup is not news; everything else is.
        if (onChange && !(previous === 'unknown' && status === 'up')) onChange(host, status);
    }

    // Passive signal from the proxy. Returns without effect for errors a
    // client could provoke; at the threshold, confirms with a probe.
    function markFailure(host, code) {
        if (!PASSIVE_CODES.has(code)) return;
        const e = entry(host);
        e.failures++;
        if (e.failures < FAILS_TO_DOWN || e.status === 'down' || e.probing) return;
        const route = vhosts.entries().find(([h]) => h === host);
        if (!route || route[1].maintenance) return;
        e.probing = true;
        check(route[1].port, timeoutMs)
            .then((ok) => {
                e.lastCheck = now();
                if (ok) e.failures = 0;
                else set(host, 'down');
            })
            .finally(() => (e.probing = false));
    }

    function markSuccess(host) {
        const e = entry(host);
        e.failures = 0;
        if (e.status !== 'up') set(host, 'up');
    }

    async function checkAll() {
        if (running) return;
        running = true;
        try {
            const routes = vhosts.entries();
            const live = new Set();
            await Promise.all(
                routes.map(async ([host, route]) => {
                    if (route.maintenance) return;
                    live.add(host);
                    const e = entry(host);
                    const t0 = now();
                    let ok;
                    if (route.upstreams && route.upstreams.length) {
                        // Every upstream (and the canary) is probed; the route is
                        // up while at least one non-canary upstream answers.
                        const all = route.canary ? [...route.upstreams, route.canary.upstream] : route.upstreams;
                        const results = await Promise.all(all.map((u) => check(u.socket ? { socket: u.socket } : { host: u.host, port: u.port }, timeoutMs)));
                        all.forEach((u, i) => onUpstream && onUpstream(u, results[i]));
                        ok = route.upstreams.some((u, i) => results[i]);
                    } else ok = await check(route.port, timeoutMs);
                    e.lastCheck = now();
                    if (ok) {
                        e.latencyMs = now() - t0;
                        markSuccess(host);
                    } else {
                        e.latencyMs = null;
                        e.failures = FAILS_TO_DOWN;
                        set(host, 'down');
                    }
                })
            );
            for (const host of state.keys()) if (!live.has(host)) state.delete(host);
        } finally {
            running = false;
        }
    }

    function schedule() {
        const anyDown = [...state.values()].some((e) => e.status === 'down');
        timer = setTimeout(async () => {
            await checkAll();
            schedule();
        }, anyDown ? downIntervalMs : intervalMs);
        timer.unref();
    }

    return {
        start() {
            checkAll();
            schedule();
        },
        stop() {
            clearTimeout(timer);
        },
        checkAll,
        markFailure,
        markSuccess,
        isDown: (host) => (state.get(host) || {}).status === 'down',
        // 'up' | 'down' | null (never checked).
        statusOf: (host) => (state.get(host) || {}).status || null,
        snapshot: () => Object.fromEntries([...state].map(([h, e]) => [h, { status: e.status, since: e.since, lastCheck: e.lastCheck, failures: e.failures, latencyMs: e.latencyMs }])),
    };
}

module.exports = { createHealth, probe, FAILS_TO_DOWN, PASSIVE_CODES };
