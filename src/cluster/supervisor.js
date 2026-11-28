'use strict';

// Cluster supervisor (primary process). Forks `count` workers through
// node:cluster; they share the proxy port. Slot 1 is the leader: it serves
// the dashboard and owns the data files. Other slots are followers.
//
// Messages (worker -> primary):
//   snapshot, ban, hello  forwarded to the leader
//   attack                from the leader, forwarded to followers (and
//                         replayed to every new worker)
//   rollingRestart        from the leader: restart all workers one by one
//   ready                 the worker is listening
//
// Crashed workers are forked again with a growing delay (1 s doubling up
// to 30 s; a worker that lived 60 s resets the delay).

const FORWARD_TO_LEADER = new Set(['snapshot', 'ban', 'hello']);

function createSupervisor({ cluster, count, env = {}, log = console, readyTimeoutMs = 15000, stopTimeoutMs = 10000, backoff = { baseMs: 1000, maxMs: 30000, resetAfterMs: 60000 }, now = () => Date.now(), setTimer = setTimeout }) {
    const slots = new Map(); // slot -> { worker, startedAt, delay }
    let lastAttack = null;
    // Bans of the last BAN_REPLAY_MS, replayed to a leader that says hello
    // (a new or replaced leader), so none is lost while the leader is down,
    // starting, or flushing during a restart. ban() never shortens a ban.
    const recentBans = [];
    const BAN_REPLAY_MS = 10 * 60 * 1000;
    const BAN_REPLAY_MAX = 5000;
    let stopping = false;
    let restarting = null;

    const roleOf = (slot) => (slot === 1 ? 'leader' : 'follower');
    const leader = () => slots.get(1) && slots.get(1).worker;

    function send(worker, msg) {
        try {
            if (worker && worker.isConnected()) worker.send(msg);
        } catch {
            // A worker that is going away cannot receive; nothing to do.
        }
    }

    function onMessage(slot, worker, msg) {
        if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') return;
        const current = slots.get(slot);
        // Messages from a replaced worker (still draining) are ignored.
        if (!current || current.worker !== worker) {
            if (msg.type !== 'ready') return;
        }
        if (msg.type === 'hello' && slot === 1) return replayBans(worker);
        if (FORWARD_TO_LEADER.has(msg.type)) {
            if (msg.type === 'hello' && lastAttack) send(worker, lastAttack);
            if (msg.type === 'ban') rememberBan(msg);
            return send(leader(), msg);
        }
        if (msg.type === 'unban' && slot === 1 && typeof msg.target === 'string') {
            for (let i = recentBans.length - 1; i >= 0; i--) if (recentBans[i].msg.target === msg.target) recentBans.splice(i, 1);
            for (const [s, e] of slots) if (s !== 1) send(e.worker, msg);
            return;
        }
        // ACME challenge answers: every worker may receive the CA's request.
        if (msg.type === 'acme' && slot === 1) {
            for (const [s, e] of slots) if (s !== 1) send(e.worker, msg);
            return;
        }
        if (msg.type === 'attack' && slot === 1) {
            lastAttack = msg;
            for (const [s, e] of slots) if (s !== 1) send(e.worker, msg);
            return;
        }
        if (msg.type === 'rollingRestart' && slot === 1) rollingRestart();
    }

    function rememberBan(msg) {
        const t = now();
        while (recentBans.length && (recentBans.length >= BAN_REPLAY_MAX || t - recentBans[0].at > BAN_REPLAY_MS)) recentBans.shift();
        recentBans.push({ at: t, msg });
    }
    function replayBans(worker) {
        const t = now();
        for (const b of recentBans) {
            if (t - b.at > BAN_REPLAY_MS) continue;
            const opts = { ...b.msg.opts };
            // Keep the original expiry: shorten the duration by the time passed.
            if (Number.isFinite(opts.durationMs)) opts.durationMs = Math.max(1000, opts.durationMs - (t - b.at));
            send(worker, { ...b.msg, opts });
        }
        send(worker, { type: 'hello' });
    }

    // Forks a worker for a slot; resolves when it reports ready.
    function fork(slot) {
        const worker = cluster.fork({ ...env, DASIIPROXY_WORKER_SLOT: String(slot), DASIIPROXY_WORKER_ROLE: roleOf(slot) });
        const prev = slots.get(slot);
        const entry = { worker, startedAt: now(), delay: prev ? prev.delay : 0 };
        const ready = new Promise((resolve) => {
            const timer = setTimer(() => resolve(false), readyTimeoutMs);
            worker.on('message', (msg) => {
                if (msg && msg.type === 'ready') {
                    clearTimeout(timer);
                    resolve(true);
                }
                onMessage(slot, worker, msg);
            });
            worker.on('exit', () => {
                clearTimeout(timer);
                resolve(false);
            });
        });
        worker.on('exit', (code, signal) => onExit(slot, worker, code, signal));
        return { entry, ready };
    }

    function place(slot) {
        const { entry, ready } = fork(slot);
        slots.set(slot, entry);
        return ready;
    }

    function onExit(slot, worker, code, signal) {
        const current = slots.get(slot);
        if (!current || current.worker !== worker) return; // replaced on purpose
        if (stopping) return slots.delete(slot);
        log.error('[CLUSTER] worker', slot, 'exited', code === null ? signal : code);
        const lived = now() - current.startedAt;
        const delay = lived >= backoff.resetAfterMs ? backoff.baseMs : Math.min(backoff.maxMs, current.delay ? current.delay * 2 : backoff.baseMs);
        current.delay = delay;
        current.worker = null;
        setTimer(() => {
            if (stopping || slots.get(slot) !== current) return;
            place(slot);
        }, delay);
    }

    async function start() {
        // The leader first: it may migrate files before followers read them.
        await place(1);
        await Promise.all(Array.from({ length: count - 1 }, (_, i) => place(i + 2)));
        log.info('[CLUSTER] workers started:', count);
    }

    // Stops a worker gracefully: disconnect closes its servers and lets open
    // requests finish; kill after stopTimeoutMs.
    function retire(worker) {
        return new Promise((resolve) => {
            if (!worker || worker.isDead()) return resolve();
            const timer = setTimer(() => {
                try {
                    worker.kill();
                } catch {
                    // already gone
                }
            }, stopTimeoutMs);
            worker.once('exit', () => {
                clearTimeout(timer);
                resolve();
            });
            try {
                worker.disconnect();
            } catch {
                worker.kill();
            }
        });
    }

    // One slot at a time: start the replacement, wait until it is ready,
    // then retire the old worker. Traffic is never without a listener.
    function rollingRestart() {
        if (restarting) return restarting;
        restarting = (async () => {
            log.info('[CLUSTER] rolling restart');
            for (const slot of [...slots.keys()].sort((a, b) => a - b)) {
                if (stopping) break;
                const old = slots.get(slot);
                const { entry, ready } = fork(slot);
                const ok = await ready;
                if (!ok) {
                    log.error('[CLUSTER] replacement for slot', slot, 'did not start; restart stopped');
                    await retire(entry.worker);
                    break;
                }
                entry.delay = 0;
                slots.set(slot, entry);
                // A new leader announces its attack state; a new follower gets the last one.
                if (slot === 1) replayBans(entry.worker);
                else if (lastAttack) send(entry.worker, lastAttack);
                await retire(old && old.worker);
            }
        })().finally(() => {
            restarting = null;
        });
        return restarting;
    }

    // SIGHUP: every worker re-reads its files.
    function reload() {
        for (const e of slots.values()) send(e.worker, { type: 'reload' });
    }

    async function stop() {
        stopping = true;
        await Promise.all([...slots.values()].map((e) => retire(e.worker)));
        slots.clear();
    }

    function status() {
        return [...slots.entries()].map(([slot, e]) => ({ slot, role: roleOf(slot), pid: e.worker && e.worker.process ? e.worker.process.pid : null, startedAt: e.startedAt }));
    }

    return { start, stop, rollingRestart, reload, status };
}

// Number of workers: DASIIPROXY_WORKERS wins over config.json `workers`.
function workerCount(env, config) {
    const raw = env.DASIIPROXY_WORKERS !== undefined && env.DASIIPROXY_WORKERS !== '' ? Number(env.DASIIPROXY_WORKERS) : config && config.workers;
    return Number.isInteger(raw) && raw >= 1 && raw <= 64 ? raw : 1;
}

module.exports = { createSupervisor, workerCount };
