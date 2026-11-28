'use strict';

// Upstream health (v3 feature 7, P20).
//   - active: a TCP connect to every route's target every intervalMs
//     (faster while a target is down, so recovery is noticed quickly);
//   - passive: connection errors seen while proxying count as failures;
//   - circuit breaker: a target marked down answers 502 at once instead of
//     making every visitor wait for a connect timeout. The next successful
//     active check closes the breaker again.
// onChange(host, status) fires on up <-> down transitions (for alerts).

const net = require('net');

const FAILS_TO_DOWN = 3;

function probe(port, timeoutMs) {
    return new Promise((resolve) => {
        const socket = net.connect({ host: '127.0.0.1', port });
        const done = (ok) => {
            socket.destroy();
            resolve(ok);
        };
        socket.setTimeout(timeoutMs, () => done(false));
        socket.once('connect', () => done(true));
        socket.once('error', () => done(false));
    });
}

function createHealth({ vhosts, intervalMs = 30000, downIntervalMs = 10000, timeoutMs = 2000, onChange, now = () => Date.now(), check = probe }) {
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

    function markFailure(host) {
        const e = entry(host);
        e.failures++;
        if (e.failures >= FAILS_TO_DOWN) set(host, 'down');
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
                    const ok = await check(route.port, timeoutMs);
                    e.lastCheck = now();
                    if (ok) {
                        e.latencyMs = now() - t0;
                        markSuccess(host);
                    } else {
                        e.latencyMs = null;
                        e.failures = Math.max(e.failures, FAILS_TO_DOWN - 1);
                        markFailure(host);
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
        snapshot: () => Object.fromEntries([...state].map(([h, e]) => [h, { ...e }])),
    };
}

module.exports = { createHealth, probe, FAILS_TO_DOWN };
