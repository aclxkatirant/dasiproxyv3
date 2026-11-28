'use strict';

// dasiiATR 2: capacity-aware admission. Every route has a priority class
// (critical, normal, low) and optionally a concurrency quota. A global
// capacity (in-flight requests) is shared; part of it is reserved for
// critical routes. When a request cannot start it waits in a bounded queue
// for at most maxWaitMs, then gets 503 with Retry-After. Under pressure
// (event-loop delay or capacity use above thresholds) low-priority requests
// are shed first, then normal ones; critical traffic is never shed.
//
// Off by default (atr.enabled). admit() is O(1); queues are FIFO per class
// and released critical first, then normal, then low.

const CLASSES = ['critical', 'normal', 'low'];
const DEFAULTS = {
    enabled: false,
    capacity: 512, // global in-flight requests
    reservedCritical: 64, // slots only critical routes may use
    queueSize: 256, // waiting requests in total
    maxWaitMs: 2000,
    shedLowAt: 0.85, // capacity use (0-1) at which low is shed
    shedNormalAt: 0.97,
    eventLoopShedMs: 150, // event-loop delay at which low is shed
    retryAfterSeconds: 5,
};

function merge(raw) {
    const r = raw && typeof raw === 'object' ? raw : {};
    const out = { ...DEFAULTS };
    for (const k of Object.keys(DEFAULTS)) if (r[k] !== undefined) out[k] = r[k];
    // Without an explicit reservation, reserve an eighth of the capacity
    // (at most the default), so a small capacity still admits normal traffic.
    if (r.reservedCritical === undefined) out.reservedCritical = Math.min(DEFAULTS.reservedCritical, Math.floor(out.capacity / 8));
    out.reservedCritical = Math.min(out.reservedCritical, out.capacity - 1);
    return out;
}

function createAtr({ getSettings, getLoopDelayMs = () => 0, now = () => Date.now() }) {
    let inFlight = 0;
    const byRoute = new Map(); // host -> in-flight
    const queues = { critical: [], normal: [], low: [] };
    let queued = 0;
    const counters = { admitted: 0, queued: 0, shed: 0, timedOut: 0, rejectedFull: 0 };
    let cacheRaw;
    let cache = merge(undefined);
    function settings() {
        const raw = getSettings().atr;
        if (raw !== cacheRaw) {
            cacheRaw = raw;
            cache = merge(raw);
        }
        return cache;
    }

    const classOf = (route) => (route.options && CLASSES.includes(route.options.priority) ? route.options.priority : 'normal');
    const quotaOf = (route) => (route.options && Number.isInteger(route.options.maxConcurrent) ? route.options.maxConcurrent : Infinity);

    // Whether a request of this class/route could start now.
    function fits(s, cls, host, quota) {
        if ((byRoute.get(host) || 0) >= quota) return false;
        const limit = cls === 'critical' ? s.capacity : s.capacity - s.reservedCritical;
        return inFlight < limit;
    }

    // Shed decision under pressure: low first, then normal.
    function shed(s, cls) {
        if (cls === 'critical') return false;
        const use = inFlight / s.capacity;
        const loop = getLoopDelayMs();
        if (cls === 'low') return use >= s.shedLowAt || loop >= s.eventLoopShedMs;
        return use >= s.shedNormalAt;
    }

    function start(host) {
        inFlight++;
        byRoute.set(host, (byRoute.get(host) || 0) + 1);
        counters.admitted++;
    }

    // Returns a release function that must be called exactly once.
    function releaser(host) {
        let done = false;
        return () => {
            if (done) return;
            done = true;
            inFlight--;
            const n = (byRoute.get(host) || 1) - 1;
            if (n <= 0) byRoute.delete(host);
            else byRoute.set(host, n);
            drain();
        };
    }

    // Starts queued requests that fit now, critical first.
    function drain() {
        const s = settings();
        for (const cls of CLASSES) {
            const q = queues[cls];
            for (let i = 0; i < q.length; ) {
                const w = q[i];
                if (fits(s, cls, w.host, w.quota)) {
                    q.splice(i, 1);
                    queued--;
                    clearTimeout(w.timer);
                    start(w.host);
                    w.resolve({ ok: true, release: releaser(w.host), waitedMs: now() - w.since });
                } else i++;
            }
        }
    }

    // admit(host, route) -> { ok: true, release } now, or a promise of it,
    // or { ok: false, reason: 'shed' | 'queueFull' | 'timeout', retryAfter }.
    function admit(host, route) {
        const s = settings();
        if (!s.enabled) return null;
        const cls = classOf(route);
        const quota = quotaOf(route);
        if (shed(s, cls)) {
            counters.shed++;
            return { ok: false, reason: 'shed', retryAfter: s.retryAfterSeconds };
        }
        if (fits(s, cls, host, quota) && queues[cls].length === 0) {
            start(host);
            return { ok: true, release: releaser(host), waitedMs: 0 };
        }
        if (queued >= s.queueSize) {
            counters.rejectedFull++;
            return { ok: false, reason: 'queueFull', retryAfter: s.retryAfterSeconds };
        }
        counters.queued++;
        queued++;
        return new Promise((resolve) => {
            const w = { host, quota, since: now(), resolve, timer: null };
            w.timer = setTimeout(() => {
                const q = queues[cls];
                const i = q.indexOf(w);
                if (i >= 0) {
                    q.splice(i, 1);
                    queued--;
                }
                counters.timedOut++;
                resolve({ ok: false, reason: 'timeout', retryAfter: s.retryAfterSeconds });
            }, s.maxWaitMs);
            // Not unref'd: a waiting request must get its answer (at most maxWaitMs).
            queues[cls].push(w);
        });
    }

    function status() {
        const s = settings();
        return {
            enabled: s.enabled,
            capacity: s.capacity,
            inFlight,
            queued: { critical: queues.critical.length, normal: queues.normal.length, low: queues.low.length },
            use: s.capacity ? inFlight / s.capacity : 0,
            loopDelayMs: getLoopDelayMs(),
            counters: { ...counters },
            routes: Object.fromEntries(byRoute),
        };
    }

    function prometheus() {
        const st = status();
        const lines = ['# HELP dasii_atr_in_flight Requests admitted and running.', '# TYPE dasii_atr_in_flight gauge', `dasii_atr_in_flight ${st.inFlight}`, '# HELP dasii_atr_queued Requests waiting, by priority class.', '# TYPE dasii_atr_queued gauge'];
        for (const cls of CLASSES) lines.push(`dasii_atr_queued{class="${cls}"} ${st.queued[cls]}`);
        lines.push('# HELP dasii_atr_rejected_total Requests answered 503, by reason.', '# TYPE dasii_atr_rejected_total counter');
        lines.push(`dasii_atr_rejected_total{reason="shed"} ${counters.shed}`, `dasii_atr_rejected_total{reason="queueFull"} ${counters.rejectedFull}`, `dasii_atr_rejected_total{reason="timeout"} ${counters.timedOut}`);
        return lines.join('\n') + '\n';
    }

    return { admit, status, prometheus, classOf };
}

module.exports = { createAtr, DEFAULTS, CLASSES };
