'use strict';

// Threat scoring with an injected clock: accumulation, decay, caps,
// thresholds, LRU eviction, explanations, policy, metrics and the API.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createThreatScore, SIGNALS } = require('../src/security/score');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

function scorer(settings = {}, maxKeys) {
    let t = 1_000_000_000;
    const cfg = { threatScore: { enabled: true, ...settings } };
    const s = createThreatScore({ getSettings: () => cfg, now: () => t, maxKeys });
    return { s, cfg, advance: (ms) => (t += ms) };
}

test('disabled by default: no state, score 0', () => {
    const s = createThreatScore({ getSettings: () => ({}) });
    s.signal('198.51.100.1', 'honeypot');
    assert.equal(s.get('198.51.100.1'), 0);
    assert.equal(s.size(), 0);
    assert.equal(s.policy('198.51.100.1', null, true), null);
    assert.deepEqual(s.explain('198.51.100.1').signals, []);
});

test('signals accumulate with their weights; each signal and the total are capped', () => {
    const { s } = scorer({ weights: { honeypot: 40, wafBlock: 20 }, signalCap: 60, maxScore: 100 });
    s.signal('198.51.100.1', 'wafBlock');
    assert.equal(s.get('198.51.100.1'), 20);
    s.signal('198.51.100.1', 'honeypot');
    assert.equal(s.get('198.51.100.1'), 60);
    for (let i = 0; i < 10; i++) s.signal('198.51.100.1', 'honeypot');
    assert.equal(s.get('198.51.100.1'), 80); // honeypot capped at 60 + waf 20
    for (let i = 0; i < 10; i++) s.signal('198.51.100.1', 'wafBlock');
    assert.equal(s.get('198.51.100.1'), 100); // total capped
    s.signal('198.51.100.1', 'not-a-signal');
    assert.equal(s.get('203.0.113.9'), 0);
});

test('scores decay exponentially with the half-life', () => {
    const { s, advance } = scorer({ halfLifeMinutes: 10, weights: { honeypot: 40 } });
    s.signal('198.51.100.1', 'honeypot');
    advance(10 * 60000);
    assert.equal(Math.round(s.get('198.51.100.1')), 20);
    advance(10 * 60000);
    assert.equal(Math.round(s.get('198.51.100.1')), 10);
    advance(200 * 60000);
    assert.equal(s.get('198.51.100.1'), 0);
    assert.deepEqual(s.explain('198.51.100.1').signals, []);
});

test('IPv6 clients share a score per /64; sessions have their own and the higher wins', () => {
    const { s } = scorer({ weights: { wafBlock: 20, honeypot: 40 } });
    s.signal('2001:db8:1:2::1', 'wafBlock');
    assert.equal(s.get('2001:db8:1:2::ffff'), 20);
    assert.equal(s.get('2001:db8:1:3::1'), 0);
    const sid = '11111111-2222-3333-4444-555555555555';
    s.signal('198.51.100.7', 'honeypot', { session: sid });
    s.reset('198.51.100.7');
    assert.equal(s.get('198.51.100.7'), 0);
    assert.equal(s.get('198.51.100.7', sid), 40); // the session remembers
});

test('explanations list the top signals with decayed values and counts', () => {
    const { s, advance } = scorer({ halfLifeMinutes: 30, weights: { honeypot: 40, wafBlock: 20, uaAnomaly: 5 } });
    s.signal('198.51.100.1', 'uaAnomaly');
    s.signal('198.51.100.1', 'wafBlock');
    s.signal('198.51.100.1', 'wafBlock');
    s.signal('198.51.100.1', 'honeypot');
    const e = s.explain('198.51.100.1');
    assert.equal(e.score, 85);
    assert.deepEqual(e.signals, [
        { name: 'honeypot', value: 40, count: 1 },
        { name: 'wafBlock', value: 40, count: 2 },
        { name: 'uaAnomaly', value: 5, count: 1 },
    ]);
    advance(30 * 60000);
    assert.equal(s.explain('198.51.100.1').score, 42.5);
    assert.equal(s.explain('198.51.100.1', null, 1).signals.length, 1);
});

test('observe: rate spikes and missing browser headers become signals', () => {
    const { s, advance } = scorer({ spikePer10s: 5, weights: { rateSpike: 10, missingHeaders: 3 } });
    const browser = { headers: { 'user-agent': 'Mozilla/5.0 x', accept: 'text/html', 'accept-language': 'tr', 'accept-encoding': 'gzip' } };
    for (let i = 0; i < 5; i++) s.observe('198.51.100.1', browser);
    assert.equal(s.get('198.51.100.1'), 0);
    for (let i = 0; i < 20; i++) s.observe('198.51.100.1', browser);
    assert.equal(s.get('198.51.100.1'), 10); // one spike signal per 10 s window
    advance(10000);
    s.observe('198.51.100.1', browser);
    assert.equal(Math.round(s.get('198.51.100.1')), 10);
    s.observe('203.0.113.2', { headers: { 'user-agent': 'Mozilla/5.0 x' } });
    assert.equal(s.get('203.0.113.2'), 3);
    s.observe('203.0.113.3', { headers: { 'user-agent': 'curl/8' } });
    assert.equal(s.get('203.0.113.3'), 0);
});

test('policy thresholds: warn, harder rate limit, escalating temporary bans; dry runs change nothing', () => {
    const { s, advance } = scorer({ halfLifeMinutes: 60, weights: { honeypot: 40, wafBlock: 20 }, signalCap: 100, policy: { enabled: true, warn: 30, rateLimit: 50, rateLimitPerMinute: 2, ban: 80 } });
    const ip = '198.51.100.1';
    assert.equal(s.policy(ip, null, true), null);
    s.signal(ip, 'honeypot');
    assert.equal(s.policy(ip, null, true).level, 'warn');
    s.signal(ip, 'wafBlock');
    const r = [s.policy(ip, null, true), s.policy(ip, null, true), s.policy(ip, null, true)];
    assert.deepEqual(r.map((x) => [x.level, x.limited]), [['rateLimit', false], ['rateLimit', false], ['rateLimit', true]]);
    assert.equal(s.policy(ip, null, false).limited, false); // dry run never counts
    s.signal(ip, 'honeypot');
    const b1 = s.policy(ip, null, true);
    assert.deepEqual([b1.level, b1.durationMs], ['ban', 10 * 60000]);
    assert.equal(s.policy(ip, null, true).durationMs, 60 * 60000);
    assert.equal(s.policy(ip, null, true).durationMs, 24 * 60 * 60000);
    assert.equal(s.policy(ip, null, false).durationMs, 24 * 60 * 60000);
    advance(25 * 60 * 60000);
    s.signal(ip, 'honeypot');
    s.signal(ip, 'honeypot');
    s.signal(ip, 'wafBlock');
    assert.equal(s.policy(ip, null, true).durationMs, 10 * 60000); // strikes forgotten after 24 h
});

test('the table is bounded: least recently used keys are evicted', () => {
    const { s } = scorer({ weights: { wafBlock: 20 } }, 100);
    s.signal('198.51.100.1', 'wafBlock');
    for (let i = 0; i < 99; i++) s.signal(`10.0.0.${i}`, 'wafBlock');
    s.get('198.51.100.1');
    s.signal('198.51.100.1', 'wafBlock'); // touched: most recent
    for (let i = 0; i < 50; i++) s.signal(`10.1.0.${i}`, 'wafBlock');
    assert.ok(s.size() <= 100);
    assert.equal(s.get('198.51.100.1'), 40);
    assert.equal(s.get('10.0.0.0'), 0);
});

test('buckets and Prometheus output have bounded labels, never IPs', () => {
    const { s } = scorer({ weights: { honeypot: 40, wafBlock: 20, uaAnomaly: 5 } });
    s.signal('198.51.100.1', 'uaAnomaly');
    s.signal('198.51.100.2', 'wafBlock');
    s.signal('198.51.100.3', 'honeypot');
    s.signal('198.51.100.3', 'honeypot');
    assert.deepEqual(s.buckets(), [
        { label: '0-10', count: 1 },
        { label: '10-25', count: 1 },
        { label: '25-50', count: 0 },
        { label: '50-75', count: 1 }, // honeypot x2 = 80, capped per signal at 60
        { label: '75+', count: 0 },
    ]);
    const prom = s.prometheus();
    assert.match(prom, /dasii_threat_score_clients\{bucket="50-75"\} 1/);
    assert.doesNotMatch(prom, /198\.51/);
    assert.deepEqual(s.top(1), [{ client: '198.51.100.3', score: 60 }]);
});

test('settings validation for threatScore', async () => {
    const ctx = await startApp();
    try {
        const ok = await admin(ctx, 'POST', '/api/config', { threatScore: { enabled: true, halfLifeMinutes: 15, weights: { honeypot: 30 }, policy: { enabled: false, warn: 20, rateLimit: 40, ban: 70 } } });
        assert.equal(ok.status, 200);
        for (const bad of [
            { threatScore: { enabled: 'yes' } },
            { threatScore: { weights: { nope: 1 } } },
            { threatScore: { weights: { honeypot: 500 } } },
            { threatScore: { policy: { warn: 90, rateLimit: 40, ban: 70 } } },
            { threatScore: { halfLifeMinutes: 0 } },
            { threatScore: { extra: 1 } },
        ]) {
            assert.equal((await admin(ctx, 'POST', '/api/config', bad)).status, 400, JSON.stringify(bad));
        }
        assert.equal(SIGNALS.length, 12);
    } finally {
        await ctx.close();
    }
});

test('end to end: block signals raise the score, the policy bans, the API explains and resets', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { threatScore: { enabled: true, weights: { wafBlock: 30, honeypot: 40 }, policy: { enabled: true, warn: 20, rateLimit: 50, rateLimitPerMinute: 1000, ban: 80 } }, honeypotBanMinutes: 0 },
        vhosts: { 'a.test': String(up.port) },
    });
    const ip = '203.0.113.77';
    const get = (p) => request(ctx.ports.proxy, { path: p, headers: cfHeaders('a.test', { 'cf-connecting-ip': ip }) });
    try {
        assert.equal((await get('/x/../../etc/passwd')).status, 403); // WAF: 30
        const warn = await get('/');
        assert.equal(warn.status, 200);
        const d = await admin(ctx, 'GET', `/api/decision?id=${warn.headers['x-request-id']}`);
        assert.deepEqual(d.json.trace.at(-1), { check: 'score', result: 'monitor', detail: 'warn:30' });
        assert.equal((await get('/wp-login.php')).status, 403); // honeypot: +40 = 70
        assert.equal((await get('/x/../../etc/passwd')).status, 403); // +30 = 100 (capped)
        const banned = await get('/');
        assert.equal(banned.status, 403);
        const bd = await admin(ctx, 'GET', `/api/decision?id=${banned.headers['x-request-id']}`);
        assert.equal(bd.json.reason, 'score.ban');
        const bans = (await admin(ctx, 'GET', '/api/bans')).json;
        const ban = bans.find((b) => b.target === ip);
        assert.equal(ban.source, 'score');
        assert.ok(ban.expiresAt - Date.now() <= 10 * 60000 + 1000);

        const e = (await admin(ctx, 'GET', `/api/v1/score?ip=${ip}`)).json;
        assert.ok(e.score >= 80);
        for (const name of ['honeypot', 'wafBlock']) assert.ok(e.signals.some((x) => x.name === name), name);
        assert.ok(e.signals.some((x) => x.name === 'wafBlock' && x.count === 2));
        const top = (await admin(ctx, 'GET', '/api/v1/score/top')).json;
        assert.equal(top.top[0].client, ip);
        assert.equal((await admin(ctx, 'POST', '/api/v1/score/reset', { ip })).json.removed, true);
        assert.equal((await admin(ctx, 'GET', `/api/v1/score?ip=${ip}`)).json.score, 0);
        assert.equal((await admin(ctx, 'GET', '/api/v1/score?ip=bad')).status, 400);
        const prom = await request(ctx.ports.dashboard, { path: '/metrics' });
        assert.match(prom.text, /dasii_threat_score_clients\{bucket="0-10"\}/);
        assert.ok((await admin(ctx, 'GET', '/api/audit')).json.some((x) => x.event === 'score.reset'));
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('rules can use the score field; whitelisted clients skip the score policy', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { threatScore: { enabled: true, weights: { wafBlock: 30 }, policy: { enabled: true, warn: 10, rateLimit: 20, rateLimitPerMinute: 1, ban: 900 } }, ipWhitelist: ['192.0.2.0/24'] },
        vhosts: { 'a.test': String(up.port) },
    });
    try {
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'risky', name: 'Riskli', mode: 'enforce', when: { all: [{ field: 'score', op: 'gt', value: 25 }, { field: 'path', op: 'startsWith', value: '/checkout' }] }, action: { type: 'block', status: 403 } });
        const go = (ip, p) => request(ctx.ports.proxy, { path: p, headers: cfHeaders('a.test', { 'cf-connecting-ip': ip }) });
        assert.equal((await go('198.51.100.5', '/checkout')).status, 200);
        await go('198.51.100.5', '/x/../../etc/passwd');
        assert.equal((await go('198.51.100.5', '/checkout')).status, 403);
        // Whitelisted: WAF still blocks attacks, but the score policy never limits.
        await go('192.0.2.9', '/x/../../etc/passwd');
        const codes = [];
        for (let i = 0; i < 3; i++) codes.push((await go('192.0.2.9', '/')).status);
        assert.deepEqual(codes, [200, 200, 200]);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('dashboard: score drawer on Oturumlar and Yasaklar, settings on Güvenlik, strings exist', () => {
    const fs = require('fs');
    const path = require('path');
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    assert.match(js, /scoreButton\(s\.ip, s\.sid\)/);
    assert.match(js, /scoreButton\(b\.target\)/);
    assert.match(js, /'\/api\/v1\/score\/reset'/);
    assert.match(js, /threatScore: \{ \.\.\.\(state\.config\.threatScore/);
    for (const name of SIGNALS) assert.equal(typeof dict.ui.score.signals[name], 'string', name);
    for (const r of ['score_ban', 'score_rateLimit']) assert.equal(typeof dict.ui.reasons[r], 'string', r);
});
