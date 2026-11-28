'use strict';

// Attack mode: state machine with a fake clock and synthetic metric
// streams, Cloudflare security level restore (mock API), manual override,
// effects in the live proxy, API, CLI.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { spawnSync } = require('child_process');
const { createAttackMode } = require('../src/security/attack');
const { createCloudflareClient } = require('../src/integrations/cloudflare');
const { createLogger } = require('../src/logging/logger');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');

const calm = { rps: 20, uniqueIps: 5, newSessions: 1, blockRatio: 0.01, upstream5xxRatio: 0, eventLoopDelayMs: 5 };
const flood = { rps: 2000, uniqueIps: 800, newSessions: 300, blockRatio: 0.7, upstream5xxRatio: 0.1, eventLoopDelayMs: 40 };

function machine(settings = {}) {
    let t = 1_000_000_000;
    const transitions = [];
    const cfg = { attackMode: { enabled: true, sampleSeconds: 5, minStateSeconds: 30, calmSeconds: 60, hotSamplesToElevate: 2, hotSamplesToAttack: 2, ...settings } };
    const m = createAttackMode({ getSettings: () => cfg, now: () => t, onTransition: (from, to, info) => transitions.push(`${from}>${to}${info.manual ? ':manual' : ''}`) });
    const feed = (sample, n = 1) => {
        for (let i = 0; i < n; i++) {
            t += 5000;
            m.sample(sample);
        }
        return m.state();
    };
    return { m, feed, transitions, cfg, advance: (ms) => (t += ms) };
}

test('baseline, escalation normal > elevated > attack, recovery and back to normal', () => {
    const { m, feed, transitions } = machine();
    feed(calm, 20); // learn the baseline
    assert.equal(m.state(), 'normal');
    assert.ok(m.status().baseline.rps > 15 && m.status().baseline.rps < 25);
    feed(flood, 1);
    assert.equal(m.state(), 'normal'); // one hot sample is not enough
    feed(flood, 1);
    assert.equal(m.state(), 'elevated');
    feed(flood, 2);
    assert.equal(m.state(), 'attack');
    assert.equal(m.active(), true);
    assert.deepEqual(m.status().reasons.sort(), ['blockRatio', 'newSessions', 'rps', 'uniqueIps']);
    feed(calm, 6); // 30 s calm: half the calm period, attack held for its minimum
    assert.equal(m.state(), 'recovering');
    assert.equal(m.active(), true); // effects stay on while recovering
    feed(calm, 12);
    assert.equal(m.state(), 'normal');
    assert.deepEqual(transitions, ['normal>elevated', 'elevated>attack', 'attack>recovering', 'recovering>normal']);
    assert.equal(m.status().history.length, 4);
});

test('no flapping: alternating samples never escalate; short spikes fall back after the hold time', () => {
    const { m, feed, transitions } = machine();
    feed(calm, 20);
    for (let i = 0; i < 30; i++) feed(i % 2 ? flood : calm);
    assert.equal(m.state(), 'normal');
    assert.deepEqual(transitions, []);
    feed(flood, 2);
    assert.equal(m.state(), 'elevated');
    feed(calm, 5); // 25 s: still inside minStateSeconds
    assert.equal(m.state(), 'elevated');
    feed(calm, 10);
    assert.equal(m.state(), 'normal');
    assert.deepEqual(transitions, ['normal>elevated', 'elevated>normal']);
});

test('recovering goes back to attack when the flood returns', () => {
    const { feed, transitions } = machine();
    feed(calm, 20);
    feed(flood, 4);
    feed(calm, 6);
    assert.equal(feed(flood, 2), 'attack');
    assert.deepEqual(transitions.slice(-2), ['attack>recovering', 'recovering>attack']);
});

test('absolute signals: event-loop delay and upstream errors count even without a baseline', () => {
    const { feed } = machine();
    assert.equal(feed({ ...calm, eventLoopDelayMs: 900 }, 2), 'elevated');
    const b = machine();
    assert.equal(b.feed({ ...calm, upstream5xxRatio: 0.9 }, 2), 'elevated');
    const quiet = machine();
    assert.equal(quiet.feed({ rps: 1, uniqueIps: 1, newSessions: 0, blockRatio: 1, upstream5xxRatio: 1, eventLoopDelayMs: 1 }, 10), 'normal'); // too little traffic for ratios
});

test('manual override wins over the automatic logic until released', () => {
    const { m, feed, transitions, cfg } = machine();
    feed(calm, 10);
    m.setOverride('on', 'admin');
    assert.equal(m.state(), 'attack');
    feed(calm, 100);
    assert.equal(m.state(), 'attack'); // calm traffic does not end a manual attack
    m.setOverride('off', 'admin');
    feed(flood, 20);
    assert.equal(m.state(), 'normal'); // floods do not start one while forced off
    m.setOverride(null, 'admin');
    feed(flood, 4);
    assert.equal(m.state(), 'attack');
    assert.deepEqual(transitions.slice(0, 2), ['normal>attack:manual', 'attack>normal:manual']);
    assert.throws(() => m.setOverride('maybe'));
    // Automatic detection off: only manual control works, and an automatic
    // state is cleared.
    cfg.attackMode = { ...cfg.attackMode, enabled: false };
    feed(calm, 1);
    assert.equal(m.state(), 'normal');
    feed(flood, 20);
    assert.equal(m.state(), 'normal');
});

// ---- Cloudflare security level against a mock API ----
async function mockZone(initial = 'medium', { failPatch = false } = {}) {
    const st = { level: initial, patches: [] };
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            if (req.method === 'PATCH') {
                st.patches.push(JSON.parse(body).value);
                if (st.failPatch) {
                    res.statusCode = 500;
                    return res.end(JSON.stringify({ success: false }));
                }
                st.level = JSON.parse(body).value;
            }
            res.end(JSON.stringify({ success: true, result: { id: 'security_level', value: st.level } }));
        });
    });
    st.failPatch = failPatch;
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return { st, baseUrl: `http://127.0.0.1:${server.address().port}/client/v4`, close: () => new Promise((r) => server.close(r)) };
}
const cfConfig = { cfApiToken: 'tok-0123456789abcdefghij', cfZoneId: 'a'.repeat(32) };

test('cloudflare adapter reads and sets the security level; bad values are refused', async () => {
    const z = await mockZone('high');
    const cf = createCloudflareClient({ getConfig: () => cfConfig, log: createLogger({ silent: true }), baseUrl: z.baseUrl });
    try {
        assert.equal(await cf.getSecurityLevel(), 'high');
        assert.equal(await cf.setSecurityLevel('under_attack'), true);
        assert.equal(z.st.level, 'under_attack');
        assert.equal(await cf.setSecurityLevel('panic'), false);
        z.st.failPatch = true;
        assert.equal(await cf.setSecurityLevel('high'), false);
        const none = createCloudflareClient({ getConfig: () => ({}), log: createLogger({ silent: true }), baseUrl: z.baseUrl });
        assert.equal(await none.getSecurityLevel(), null);
    } finally {
        await z.close();
    }
});

test('app: Under Attack is set on activation and the previous level always restored, also after a failed restore', async () => {
    const z = await mockZone('medium');
    const ctx = await startApp({
        config: { ...cfConfig, attackMode: { enabled: false, effects: { cloudflareUnderAttack: true } } },
        appOptions: { cloudflareBaseUrl: z.baseUrl, attackSampling: false },
    });
    const settle = () => new Promise((r) => setTimeout(r, 150));
    // Polls until the condition holds (slow CI runners), at most 5 s.
    const until = async (fn) => {
        for (let i = 0; i < 100 && !fn(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    const restoreSaved = () => JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'attack-state.json'), 'utf8')).cloudflareRestore;
    try {
        await admin(ctx, 'POST', '/api/v1/attack', { mode: 'on' });
        await until(() => z.st.level === 'under_attack');
        assert.equal(z.st.level, 'under_attack');
        await until(() => restoreSaved() === 'medium');
        const saved = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'attack-state.json'), 'utf8'));
        assert.equal(saved.cloudflareRestore, 'medium');
        // The restore fails once: the level to restore is kept.
        z.st.failPatch = true;
        await admin(ctx, 'POST', '/api/v1/attack', { mode: 'off' });
        await settle();
        assert.equal(z.st.level, 'under_attack');
        assert.equal(JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'attack-state.json'), 'utf8')).cloudflareRestore, 'medium');
        // A new attack does not overwrite the remembered level...
        z.st.failPatch = false;
        await admin(ctx, 'POST', '/api/v1/attack', { mode: 'on' });
        await settle();
        await admin(ctx, 'POST', '/api/v1/attack', { mode: 'off' });
        await until(() => z.st.level === 'medium' && restoreSaved() === null);
        // ...and ending it restores the original one.
        assert.equal(z.st.level, 'medium');
        assert.equal(JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'attack-state.json'), 'utf8')).cloudflareRestore, null);
    } finally {
        await ctx.close();
        await z.close();
    }
});

test('app: effects while active (stricter limit, strict bots, drop banned) and none after', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { rateLimit: { limit: 4, window: 60000 }, rateLimitBanMultiplier: 0, attackMode: { enabled: false, effects: { rateLimitFactor: 0.5 } } },
        blacklist: ['203.0.113.66'],
        vhosts: { 'a.test': String(up.port) },
        appOptions: { attackSampling: false },
    });
    const go = (ip, ua) => request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-connecting-ip': ip, ...(ua ? { 'user-agent': ua } : {}) }) });
    try {
        assert.equal((await go('198.51.100.1', 'Mozilla/5.0 (compatible; AhrefsBot/7.0)')).status, 200);
        assert.equal((await go('203.0.113.66')).status, 403);
        const on = await admin(ctx, 'POST', '/api/v1/attack', { mode: 'on' });
        assert.equal(on.json.state, 'attack');
        assert.equal(on.json.override, 'on');
        assert.equal((await go('198.51.100.2', 'Mozilla/5.0 (compatible; AhrefsBot/7.0)')).status, 403); // strict bots
        await assert.rejects(go('203.0.113.66')); // banned: socket dropped, no answer
        const codes = [];
        for (let i = 0; i < 4; i++) codes.push((await go('198.51.100.3')).status);
        assert.deepEqual(codes, [200, 200, 429, 429]); // limit 4 x 0.5
        const live = (await admin(ctx, 'GET', '/api/summary')).json.live;
        assert.equal(live.attack.active, true);
        await admin(ctx, 'POST', '/api/v1/attack', { mode: 'off' });
        assert.equal((await go('198.51.100.4', 'Mozilla/5.0 (compatible; AhrefsBot/7.0)')).status, 200);
        assert.equal((await go('203.0.113.66')).status, 403);
        assert.equal((await admin(ctx, 'POST', '/api/v1/attack', { mode: 'panic' })).status, 400);
        const events = (await admin(ctx, 'GET', '/api/audit')).json.map((e) => e.event);
        assert.ok(events.includes('attack.override'));
        assert.ok(events.includes('attack.transition'));
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('app: sampling a real burst moves the machine; Discord gets start and end with stats', async () => {
    const posted = [];
    const hook = http.createServer((req, res) => {
        let b = '';
        req.on('data', (c) => (b += c));
        req.on('end', () => {
            posted.push(JSON.parse(b));
            res.end('{}');
        });
    });
    await new Promise((r) => hook.listen(0, '127.0.0.1', r));
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { attackMode: { enabled: true, hotSamplesToElevate: 1, hotSamplesToAttack: 1, minStateSeconds: 5, calmSeconds: 10, thresholds: { rpsMin: 5, rpsFactor: 2, uniqueIpMin: 1000, newSessionMin: 1000 } } },
        vhosts: { 'a.test': String(up.port) },
        appOptions: { attackSampling: false },
    });
    try {
        const sample = ctx.app.attackTick(); // empty window
        assert.equal(sample.rps, 0);
        for (let i = 0; i < 40; i++) await request(ctx.ports.proxy, { headers: cfHeaders('a.test') });
        const m = ctx.app.attackTick();
        assert.ok(m.rps > 5);
        assert.equal(ctx.app.attack.state(), 'elevated');
        for (let i = 0; i < 40; i++) await request(ctx.ports.proxy, { headers: cfHeaders('a.test') });
        ctx.app.attackTick();
        assert.equal(ctx.app.attack.state(), 'attack');
    } finally {
        await ctx.close();
        await up.close();
        await new Promise((r) => hook.close(r));
    }
    // Notification payloads (built by the notifier) carry the stats fields.
    const { createNotifier } = require('../src/integrations/notifier');
    const sent = [];
    const n = createNotifier({ getConfig: () => ({ discordWebhook: 'https://discord.com/api/webhooks/1/x' }), log: { error() {} }, post: (u, body) => sent.push(body) });
    assert.equal(n.notify('attack.ended', 'global', {}), false); // no start was sent
    assert.equal(n.notify('attack.started', 'global', { from: 'Normal', to: 'Saldırı', peakRps: 2000, peakBlockRatio: '70%' }), true);
    assert.equal(n.notify('attack.ended', 'global', { peakRps: 2000 }), true);
    assert.equal(sent[0].content, '@here');
    assert.match(sent[0].embeds[0].title, /Saldırı Modu başladı/);
    assert.ok(sent[0].embeds[0].fields.some((f) => f.name === 'En yüksek istek/sn' && f.value.includes('2000')));
    assert.equal(sent[1].content, undefined);
    assert.equal(posted.length, 0);
});

test('CLI: attack on/off/auto writes a request the server applies; status reads the server state', async () => {
    const dir = makeDataDir();
    const CLI = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
    const run = (args) => spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
    try {
        assert.match(run(['attack', 'status']).stdout, /bilinmiyor/);
        assert.equal(run(['attack', 'maybe']).status, 1);
        assert.equal(run(['attack', 'on']).status, 0);
        assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'attack-control.json'), 'utf8')).mode, 'on');
        // A server started on this data dir applies the request.
        const { createApp } = require('../src/app');
        const app = createApp({ dataDir: dir, silent: true, detectPublicIp: false, refreshCloudflareRanges: false, attackSampling: false });
        assert.equal(app.attack.state(), 'attack');
        await new Promise((r) => setTimeout(r, 100));
        assert.match(run(['attack', 'status']).stdout, /Saldırı Modu: aktif \(elle: on\)/);
        run(['attack', 'auto']);
        app.reload();
        assert.equal(app.attack.status().override, null);
        await app.close();
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('attackMode settings validation', async () => {
    const ctx = await startApp({ appOptions: { attackSampling: false } });
    try {
        assert.equal((await admin(ctx, 'POST', '/api/config', { attackMode: { enabled: true, calmSeconds: 120, thresholds: { blockRatio: 0.6 }, effects: { rateLimitFactor: 0.3, cloudflareUnderAttack: true } } })).status, 200);
        for (const bad of [{ attackMode: { thresholds: { blockRatio: 2 } } }, { attackMode: { effects: { nuke: true } } }, { attackMode: { calmSeconds: 1 } }, { attackMode: { x: 1 } }, { attackMode: { effects: { rateLimitFactor: 0 } } }]) {
            assert.equal((await admin(ctx, 'POST', '/api/config', bad)).status, 400, JSON.stringify(bad));
        }
    } finally {
        await ctx.close();
    }
});
