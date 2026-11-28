'use strict';

// Cluster mode: supervisor routing, respawn backoff, rolling restart (with a
// fake node:cluster), leader/follower behaviour of the app, and one real
// two-worker run of server.js.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('events');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const { createSupervisor, workerCount } = require('../src/cluster/supervisor');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir, BASE_CONFIG } = require('./helpers');

function fakeCluster({ autoReady = true } = {}) {
    let pid = 1000;
    const forks = [];
    return {
        forks,
        fork(env) {
            const w = new EventEmitter();
            w.env = env;
            w.process = { pid: ++pid };
            w.sent = [];
            w.dead = false;
            w.isConnected = () => !w.dead;
            w.isDead = () => w.dead;
            w.send = (m) => w.sent.push(m);
            w.die = (code = 1) => {
                w.dead = true;
                w.emit('exit', code, null);
            };
            w.disconnect = () => setImmediate(() => w.die(0));
            w.kill = () => w.die(null);
            w.say = (m) => w.emit('message', m);
            forks.push(w);
            if (autoReady) setImmediate(() => w.say({ type: 'ready' }));
            return w;
        },
    };
}
const quiet = { info() {}, error() {} };

test('workerCount: env wins, then config, bounded 1-64', () => {
    assert.equal(workerCount({}, null), 1);
    assert.equal(workerCount({}, { workers: 4 }), 4);
    assert.equal(workerCount({ DASIIPROXY_WORKERS: '3' }, { workers: 4 }), 3);
    assert.equal(workerCount({ DASIIPROXY_WORKERS: '0' }, { workers: 4 }), 1);
    assert.equal(workerCount({}, { workers: 65 }), 1);
    assert.equal(workerCount({}, { workers: 'x' }), 1);
});

test('supervisor: leader first, message routing, attack replay', async () => {
    const c = fakeCluster();
    const sup = createSupervisor({ cluster: c, count: 3, log: quiet });
    await sup.start();
    assert.deepEqual(
        c.forks.map((w) => [w.env.DASIIPROXY_WORKER_SLOT, w.env.DASIIPROXY_WORKER_ROLE]),
        [['1', 'leader'], ['2', 'follower'], ['3', 'follower']]
    );
    const [lead, f2, f3] = c.forks;
    f2.say({ type: 'snapshot', slot: 2, requests: 5 });
    f3.say({ type: 'ban', target: '203.0.113.9', opts: { reason: 'x' } });
    assert.deepEqual(lead.sent.map((m) => m.type), ['snapshot', 'ban']);
    lead.say({ type: 'attack', state: 'attack', since: 1 });
    assert.equal(f2.sent.at(-1).state, 'attack');
    assert.equal(f3.sent.at(-1).state, 'attack');
    // Followers cannot broadcast attack state or trigger restarts.
    f2.say({ type: 'attack', state: 'normal' });
    assert.equal(f3.sent.at(-1).state, 'attack');
    // A worker saying hello gets the last attack state; the leader is told too.
    f3.say({ type: 'hello', slot: 3 });
    assert.equal(f3.sent.at(-1).type, 'attack');
    assert.equal(lead.sent.at(-1).type, 'hello');
    sup.reload();
    assert.ok(c.forks.every((w) => w.sent.at(-1).type === 'reload'));
    await sup.stop();
    assert.ok(c.forks.every((w) => w.dead));
});

test('supervisor: crashed workers come back with a growing delay', async () => {
    const c = fakeCluster();
    const timers = [];
    let t = 0;
    const sup = createSupervisor({ cluster: c, count: 2, log: quiet, now: () => t, setTimer: (fn, ms) => (timers.push({ fn, ms }), { unref() {} }) });
    const started = sup.start();
    await started;
    timers.length = 0; // ready timeouts
    c.forks[1].die(1);
    assert.equal(timers.at(-1).ms, 1000);
    timers.at(-1).fn();
    assert.equal(c.forks.length, 3);
    assert.equal(c.forks[2].env.DASIIPROXY_WORKER_SLOT, '2');
    c.forks[2].die(1);
    assert.equal(timers.at(-1).ms, 2000);
    timers.at(-1).fn();
    t += 60000; // lived long enough: the delay resets
    c.forks[3].die(1);
    assert.equal(timers.at(-1).ms, 1000);
    await sup.stop();
});

test('supervisor: rolling restart replaces every slot after its replacement is ready', async () => {
    const c = fakeCluster();
    const sup = createSupervisor({ cluster: c, count: 2, log: quiet });
    await sup.start();
    const [oldLead, oldF] = c.forks;
    oldLead.say({ type: 'attack', state: 'attack', since: 1 });
    oldLead.say({ type: 'rollingRestart' });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(c.forks.length, 4);
    assert.equal(oldLead.dead && oldF.dead, true);
    const [, , newLead, newF] = c.forks;
    assert.equal(newLead.env.DASIIPROXY_WORKER_ROLE, 'leader');
    assert.equal(newLead.sent[0].type, 'hello');
    assert.equal(newF.sent[0].state, 'attack');
    assert.deepEqual(sup.status().map((s) => s.pid), [newLead.process.pid, newF.process.pid]);
    // Messages from a retired worker are ignored.
    oldF.say({ type: 'snapshot', slot: 2 });
    assert.equal(newLead.sent.filter((m) => m.type === 'snapshot').length, 0);
    await sup.stop();
});

test('supervisor: bans sent while the leader is away are replayed to the new leader with their expiry kept', async () => {
    const c = fakeCluster();
    let t = 0;
    const timers = [];
    const sup = createSupervisor({ cluster: c, count: 2, log: quiet, now: () => t, setTimer: (fn, ms) => (timers.push({ fn, ms }), { unref() {} }) });
    await sup.start();
    const [lead, f2] = c.forks;
    lead.die(1); // leader crashed
    f2.say({ type: 'ban', target: '203.0.113.5', opts: { source: 'honeypot', durationMs: 60000 } });
    t += 5000;
    timers.at(-1).fn(); // respawn slot 1
    const newLead = c.forks[2];
    assert.equal(newLead.env.DASIIPROXY_WORKER_ROLE, 'leader');
    newLead.say({ type: 'hello', slot: 1 });
    const replay = newLead.sent.find((m) => m.type === 'ban');
    assert.equal(replay.target, '203.0.113.5');
    assert.equal(replay.opts.durationMs, 55000);
    assert.equal(newLead.sent.at(-1).type, 'hello'); // then it announces its attack state
    // An unban from the leader removes it from the replay list and reaches followers.
    f2.say({ type: 'ban', target: '203.0.113.6', opts: { durationMs: 60000 } });
    newLead.say({ type: 'unban', target: '203.0.113.6' });
    assert.deepEqual(f2.sent.at(-1), { type: 'unban', target: '203.0.113.6' });
    newLead.sent.length = 0;
    newLead.say({ type: 'hello', slot: 1 });
    assert.deepEqual(newLead.sent.filter((m) => m.type === 'ban').map((m) => m.target), ['203.0.113.5']);
    t += 11 * 60 * 1000; // older than the replay window
    newLead.say({ type: 'hello', slot: 1 });
    assert.equal(newLead.sent.filter((m) => m.type === 'ban').length, 1);
    await sup.stop();
});

test('follower: a reload of blacklist.json does not drop bans the leader has not stored yet', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const role = fakeRole('follower', 2);
    const ctx = await startApp({ config: { honeypotBanMinutes: 30 }, vhosts: { 'a.test': String(up.port) }, appOptions: { healthChecks: false, cluster: role } });
    try {
        assert.equal((await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('a.test') })).status, 403);
        fs.writeFileSync(path.join(ctx.dataDir, 'blacklist.json'), '[]'); // the leader's older file
        ctx.app.reload();
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 403);
        // Once the leader's file had it, a later disappearance (an unban) is respected.
        fs.writeFileSync(path.join(ctx.dataDir, 'blacklist.json'), JSON.stringify([{ target: '198.51.100.20', source: 'honeypot', reason: 'honeypot', createdAt: Date.now(), expiresAt: Date.now() + 31 * 60000 }]));
        ctx.app.reload();
        fs.writeFileSync(path.join(ctx.dataDir, 'blacklist.json'), '[]');
        ctx.app.reload();
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 200);
        // An explicit unban from the leader clears a pending ban too.
        assert.equal((await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('a.test') })).status, 403);
        role.deliver({ type: 'unban', target: '198.51.100.20' });
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 200);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('supervisor: a replacement that never gets ready stops the rolling restart', async () => {
    const c = fakeCluster({ autoReady: false });
    const sup = createSupervisor({ cluster: c, count: 2, log: quiet, readyTimeoutMs: 30 });
    await sup.start(); // times out as not ready but keeps the workers
    await sup.rollingRestart();
    assert.equal(c.forks[0].dead, false); // the old leader keeps serving
    assert.equal(c.forks[2].dead, true); // the failed replacement is gone
    assert.equal(c.forks.length, 3);
    await sup.stop();
});

function fakeRole(role, slot) {
    const sent = [];
    let handler = null;
    return { role, slot, sent, send: (m) => sent.push(m), onMessage: (fn) => (handler = fn), deliver: (m) => handler(m) };
}

test('follower: no dashboard, bans go to the leader and are not written, attack state is mirrored', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const role = fakeRole('follower', 2);
    const ctx = await startApp({ config: { honeypotBanMinutes: 30, attackMode: { enabled: false, effects: { rateLimitFactor: 0.5 } } }, vhosts: { 'a.test': String(up.port) }, appOptions: { healthChecks: false, cluster: role, snapshotIntervalMs: 20 } });
    try {
        assert.equal(ctx.ports.dashboard, null);
        assert.equal((await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('a.test') })).status, 403);
        const ban = role.sent.find((m) => m.type === 'ban');
        assert.equal(ban.target, '198.51.100.20');
        assert.equal(ban.opts.source, 'honeypot');
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 403); // applied locally at once
        await new Promise((r) => setTimeout(r, 80));
        const snap = role.sent.find((m) => m.type === 'snapshot' && m.window && m.window.requests > 0);
        assert.ok(snap, 'snapshot with the attack window');
        assert.equal(snap.slot, 2);
        role.deliver({ type: 'attack', state: 'attack', since: Date.now() });
        assert.equal(ctx.app.attack.state(), 'attack');
        role.deliver({ type: 'attack', state: 'bogus' });
        assert.equal(ctx.app.attack.state(), 'attack');
        await ctx.app.close();
        assert.equal(fs.existsSync(path.join(ctx.dataDir, 'blacklist.json')) && JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'blacklist.json'), 'utf8')).length, 0);
        assert.equal(role.sent.some((m) => m.type === 'hello'), true);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('leader: stores follower bans, merges snapshots, lists workers, broadcasts attack state, restart API', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const role = fakeRole('leader', 1);
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) }, appOptions: { healthChecks: false, cluster: role, attackSampling: false } });
    try {
        role.deliver({ type: 'ban', target: '203.0.113.7', opts: { source: 'honeypot', reason: 'honeypot', durationMs: 60000 } });
        role.deliver({ type: 'ban', target: 7, opts: {} }); // ignored
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-connecting-ip': '203.0.113.7' }) })).status, 403);
        role.deliver({ type: 'snapshot', slot: 2, role: 'follower', pid: 42, time: Date.now(), requests: 9, rssBytes: 1, inFlight: 0, window: { requests: 50, blocked: 5, proxied: 45, s5xx: 0, newSessions: 3, ips: 7 } });
        const w = await admin(ctx, 'GET', '/api/v1/workers');
        assert.equal(w.json.cluster, true);
        assert.deepEqual(w.json.workers.map((x) => [x.slot, x.role]), [[1, 'leader'], [2, 'follower']]);
        const m = ctx.app.attackTick();
        assert.ok(m.rps > 0);
        assert.ok(m.uniqueIps > 0);
        await admin(ctx, 'POST', '/api/v1/attack', { mode: 'on' });
        assert.equal(role.sent.filter((x) => x.type === 'attack').at(-1).state, 'attack');
        role.deliver({ type: 'hello', slot: 3 });
        assert.equal(role.sent.at(-1).type, 'attack');
        const r = await admin(ctx, 'POST', '/api/v1/workers/restart', {});
        assert.equal(r.status, 200);
        assert.equal(role.sent.at(-1).type, 'rollingRestart');
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('single process: workers API says so and restart is refused', async () => {
    const ctx = await startApp({ appOptions: { healthChecks: false } });
    try {
        assert.deepEqual((await admin(ctx, 'GET', '/api/v1/workers')).json, { cluster: false, workers: [] });
        assert.equal((await admin(ctx, 'POST', '/api/v1/workers/restart', {})).status, 409);
    } finally {
        await ctx.close();
    }
});

function freePort() {
    return new Promise((resolve) => {
        const s = net.createServer().listen(0, '127.0.0.1', () => {
            const { port } = s.address();
            s.close(() => resolve(port));
        });
    });
}

test('server.js with two workers: both serve the proxy port, the dashboard answers, SIGTERM stops all', { timeout: 30000 }, async () => {
    const up = await startUpstream((req, res) => res.end(String(process.pid)));
    const dir = makeDataDir({ config: { ...BASE_CONFIG, workers: 2 }, vhosts: { 'a.test': String(up.port) } });
    const [proxyPort, dashPort] = [await freePort(), await freePort()];
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
        env: { ...process.env, DASIIPROXY_DATA_DIR: dir, DASIIPROXY_PROXY_PORT: String(proxyPort), DASIIPROXY_PROXY_HOST: '127.0.0.1', DASIIPROXY_DASHBOARD_PORT: String(dashPort), DASIIPROXY_DASHBOARD_HOST: '127.0.0.1' },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    try {
        const deadline = Date.now() + 20000;
        while ((out.match(/\[START\]/g) || []).length < 2) {
            if (Date.now() > deadline) throw new Error(`workers did not start:\n${out}`);
            await new Promise((r) => setTimeout(r, 100));
        }
        for (let i = 0; i < 4; i++) assert.equal((await request(proxyPort, { headers: cfHeaders('a.test') })).status, 200);
        const health = await request(dashPort, { path: '/healthz' });
        assert.ok(health.status === 200 || health.status === 404, String(health.status));
        const exited = new Promise((r) => child.once('exit', r));
        child.kill('SIGTERM');
        await exited;
    } finally {
        if (child.exitCode === null) child.kill('SIGKILL');
        fs.rmSync(dir, { recursive: true, force: true });
        await up.close();
    }
});
