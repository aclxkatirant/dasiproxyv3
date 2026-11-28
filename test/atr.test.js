'use strict';

// dasiiATR 2: reservation, quotas, queues, shedding order, timeouts, release,
// the live 503 + Retry-After path, settings validation and v2 migration.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { createAtr } = require('../src/proxy/atr');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');
const { createSettings } = require('../src/config/settings');

const route = (priority, maxConcurrent) => ({ options: { ...(priority ? { priority } : {}), ...(maxConcurrent ? { maxConcurrent } : {}) } });

function make(atr, loop = { ms: 0 }) {
    const settings = { atr: { enabled: true, ...atr } };
    return { settings, a: createAtr({ getSettings: () => settings, getLoopDelayMs: () => loop.ms }), loop };
}

test('disabled by default: admit returns null and never counts', () => {
    const a = createAtr({ getSettings: () => ({}) });
    assert.equal(a.admit('x.test', route()), null);
    assert.equal(a.status().enabled, false);
    assert.equal(a.status().inFlight, 0);
});

test('reserved capacity is only for critical routes', () => {
    const { a } = make({ capacity: 4, reservedCritical: 2, queueSize: 0, shedLowAt: 1, shedNormalAt: 1 });
    const n1 = a.admit('n.test', route('normal'));
    const n2 = a.admit('n.test', route('normal'));
    assert.equal(n1.ok && n2.ok, true);
    // Normal is now at capacity - reserved; with no queue it is rejected.
    assert.deepEqual(a.admit('n.test', route('normal')), { ok: false, reason: 'queueFull', retryAfter: 5 });
    const c1 = a.admit('c.test', route('critical'));
    const c2 = a.admit('c.test', route('critical'));
    assert.equal(c1.ok && c2.ok, true);
    assert.equal(a.admit('c.test', route('critical')).ok, false);
    c1.release();
    c1.release(); // idempotent
    assert.equal(a.status().inFlight, 3);
    assert.equal(a.admit('n.test', route('normal')).ok, false); // still at the normal limit
    assert.equal(a.admit('c.test', route('critical')).ok, true);
});

test('per-route quota and FIFO queue; release starts the next waiter, critical first', async () => {
    const { a } = make({ capacity: 10, reservedCritical: 0, queueSize: 10, maxWaitMs: 5000, shedLowAt: 1, shedNormalAt: 1 });
    const r = route('normal', 1);
    const first = a.admit('q.test', r);
    assert.equal(first.ok, true);
    const order = [];
    const p1 = a.admit('q.test', r).then((x) => (order.push('n1'), x));
    const p2 = a.admit('q.test', r).then((x) => (order.push('n2'), x));
    assert.deepEqual(a.status().queued, { critical: 0, normal: 2, low: 0 });
    first.release();
    const x1 = await p1;
    assert.equal(x1.ok, true);
    x1.release();
    const x2 = await p2;
    x2.release();
    assert.deepEqual(order, ['n1', 'n2']);
    assert.equal(a.status().inFlight, 0);

    // Global capacity full: a queued critical request starts before a queued low one.
    const { a: b } = make({ capacity: 1, reservedCritical: 0, queueSize: 10, maxWaitMs: 5000, shedLowAt: 2, shedNormalAt: 2 });
    const hold = b.admit('h.test', route('normal'));
    const got = [];
    const low = b.admit('l.test', route('low')).then((x) => (got.push('low'), x));
    const crit = b.admit('c.test', route('critical')).then((x) => (got.push('critical'), x));
    hold.release();
    (await crit).release();
    (await low).release();
    assert.deepEqual(got, ['critical', 'low']);
});

test('queue limit and wait timeout answer with a reason and Retry-After', async () => {
    const { a } = make({ capacity: 1, reservedCritical: 0, queueSize: 1, maxWaitMs: 20, retryAfterSeconds: 7, shedLowAt: 2, shedNormalAt: 2 });
    const hold = a.admit('t.test', route());
    const waiting = a.admit('t.test', route());
    assert.deepEqual(a.admit('t.test', route()), { ok: false, reason: 'queueFull', retryAfter: 7 });
    assert.deepEqual(await waiting, { ok: false, reason: 'timeout', retryAfter: 7 });
    assert.equal(a.status().queued.normal, 0);
    hold.release();
    const c = a.status().counters;
    assert.equal(c.rejectedFull, 1);
    assert.equal(c.timedOut, 1);
    assert.match(a.prometheus(), /dasii_atr_rejected_total\{reason="timeout"\} 1/);
});

test('shedding order: low first (use or event loop), then normal; critical never', () => {
    const { a, loop } = make({ capacity: 10, reservedCritical: 0, queueSize: 0, shedLowAt: 0.5, shedNormalAt: 0.8 });
    const held = [];
    for (let i = 0; i < 5; i++) held.push(a.admit('s.test', route('normal')));
    assert.equal(a.admit('l.test', route('low')).reason, 'shed');
    assert.equal(a.admit('n.test', route('normal')).ok, true);
    held.push(a.admit('n.test', route('normal')), a.admit('n.test', route('normal')));
    assert.equal(a.admit('n.test', route('normal')).reason, 'shed');
    assert.equal(a.admit('c.test', route('critical')).ok, true);
    for (const h of held) h.release();
    // Calm capacity, busy event loop: only low is shed.
    const { a: b, loop: l2 } = make({ capacity: 10, eventLoopShedMs: 100 });
    l2.ms = 150;
    assert.equal(b.admit('l.test', route('low')).reason, 'shed');
    assert.equal(b.admit('n.test', route('normal')).ok, true);
    l2.ms = 0;
    assert.equal(b.admit('l.test', route('low')).ok, true);
    assert.equal(loop.ms, 0);
});

test('fairness: one busy route with a quota does not starve another route', () => {
    const { a } = make({ capacity: 4, reservedCritical: 0, queueSize: 0, shedLowAt: 1, shedNormalAt: 1 });
    const busy = route('normal', 2);
    assert.equal(a.admit('busy.test', busy).ok, true);
    assert.equal(a.admit('busy.test', busy).ok, true);
    assert.equal(a.admit('busy.test', busy).ok, false);
    assert.equal(a.admit('calm.test', route()).ok, true);
    assert.deepEqual(a.status().routes, { 'busy.test': 2, 'calm.test': 1 });
});

test('live: over capacity a low-priority route gets 503 with Retry-After; the slot frees on close', async () => {
    let releaseUp;
    const gate = new Promise((r) => (releaseUp = r));
    const up = await startUpstream(async (req, res) => {
        if (req.url === '/slow') await gate;
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ok');
    });
    const ctx = await startApp({
        config: { atr: { enabled: true, capacity: 2, reservedCritical: 1, queueSize: 0, retryAfterSeconds: 9, eventLoopShedMs: 60000 } }, // a busy runner must not shed by event-loop delay here
        vhosts: { 'low.test': { port: up.port, priority: 'low' }, 'vip.test': { port: up.port, priority: 'critical' } },
        appOptions: { healthChecks: false },
    });
    try {
        const slow = request(ctx.ports.proxy, { path: '/slow', headers: cfHeaders('low.test') });
        await new Promise((r) => setTimeout(r, 100));
        const st = await admin(ctx, 'GET', '/api/v1/atr');
        assert.equal(st.json.inFlight, 1);
        const rejected = await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('low.test') });
        assert.equal(rejected.status, 503);
        assert.equal(rejected.headers['retry-after'], '9');
        const vip = await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('vip.test') });
        assert.equal(vip.status, 200);
        releaseUp();
        assert.equal((await slow).status, 200);
        await new Promise((r) => setTimeout(r, 50));
        assert.equal((await admin(ctx, 'GET', '/api/v1/atr')).json.inFlight, 0);
        assert.equal((await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('low.test') })).status, 200);
        const metrics = await admin(ctx, 'GET', '/metrics');
        assert.match(metrics.text, /dasii_atr_rejected_total\{reason="queueFull"\} 1/);
    } finally {
        releaseUp();
        await ctx.close();
        await up.close();
    }
});

test('settings: atr validation', () => {
    const dir = makeDataDir();
    try {
        const s = createSettings({ dataDir: dir });
        assert.doesNotThrow(() => s.update({ atr: { enabled: true, capacity: 100, reservedCritical: 10, shedLowAt: 0.8 } }));
        for (const bad of [{ capacity: 0 }, { capacity: 10, reservedCritical: 10 }, { shedLowAt: 1.5 }, { maxWaitMs: -1 }, { foo: 1 }, { enabled: 'yes' }]) {
            assert.throws(() => s.update({ atr: bad }), JSON.stringify(bad));
        }
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('migrate turns v2 priority_sites.json into critical routes', () => {
    const v2 = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-v2-'));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-v3-'));
    try {
        fs.writeFileSync(path.join(v2, 'config.json'), JSON.stringify({ version: '2.0.0' }));
        fs.writeFileSync(path.join(v2, 'vhosts.json'), JSON.stringify({ 'shop.test': '3000', 'blog.test': '3001', 'old.test': 'maintenance' }));
        fs.writeFileSync(path.join(v2, 'priority_sites.json'), JSON.stringify(['Shop.Test', 'old.test', 'missing.test']));
        const cli = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
        const r = spawnSync(process.execPath, [cli, 'migrate', '--from', v2], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
        assert.equal(r.status, 0, r.stdout + r.stderr);
        const vh = JSON.parse(fs.readFileSync(path.join(dir, 'vhosts.json'), 'utf8'));
        assert.deepEqual(vh['shop.test'], { port: 3000, priority: 'critical' });
        assert.equal(vh['blog.test'], '3001');
        assert.equal(vh['old.test'], 'maintenance');
        assert.equal(vh['missing.test'], undefined);
    } finally {
        fs.rmSync(v2, { recursive: true, force: true });
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('dashboard: route priority/quota card, load line, global panel; strings exist', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    for (const s of ['function atrCard(', 'function atrSettings(', 'live.atr', "panel('ui.atr.globalTitle'"]) assert.ok(js.includes(s), s);
    for (const k of ['title', 'priority', 'priorityHint', 'quota', 'quotaHint', 'load', 'loadLine', 'globalTitle', 'globalEnable', 'globalHint', 'capacity', 'reserved', 'maxWait']) assert.equal(typeof dict.ui.atr[k], 'string', k);
    for (const c of ['critical', 'normal', 'low']) assert.equal(typeof dict.ui.atr.classes[c], 'string', c);
    for (const r of ['atr_shed', 'atr_queueFull', 'atr_timeout']) assert.equal(typeof dict.ui.reasonsShort[r], 'string', r);
});
