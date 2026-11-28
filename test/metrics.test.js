'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createMetrics, quantile, BOUNDS } = require('../src/stats/metrics');
const { startApp, startUpstream, request, cfHeaders, login, admin } = require('./helpers');

test('quantiles come from the histogram buckets', () => {
    const hist = new Array(BOUNDS.length).fill(0);
    hist[2] = 90; // <= 5 ms
    hist[6] = 10; // <= 100 ms
    assert.equal(quantile(hist, 0.5), 5);
    assert.equal(quantile(hist, 0.95), 100);
});

test('rolling window, history and bounded host labels', () => {
    let t = 1_000_000;
    const m = createMetrics({ now: () => t, isKnownHost: (h) => h === 'a.test' });
    for (let i = 0; i < 30; i++) {
        m.requestStarted();
        m.requestFinished(200, 3, i % 2 ? 'a.test' : 'evil-' + i, true);
    }
    m.requestStarted();
    m.requestBlocked('waf.blocked', '203.0.113.1');
    m.requestFinished(403, 1, null, false);
    t += 1500;
    const s = m.snapshot();
    assert.equal(s.totals.requests, 31);
    assert.equal(s.totals.blocked, 1);
    assert.equal(s.blockReasons['waf.blocked'], 1);
    assert.equal(s.window.latencyMs.p50, 5);
    assert.deepEqual(s.hosts.map((h) => h.host), ['a.test']);
    assert.equal(s.topBlockedIps[0].ip, '203.0.113.1');
    assert.equal(m.history('1h').reduce((a, p) => a + p.requests, 0), 31);
    assert.equal(m.history('bogus'), null);
    assert.match(m.prometheus(), /dasiiproxy_blocked_total\{reason="waf.blocked"\} 1/);
    assert.doesNotMatch(m.prometheus(), /evil-/);
    m.close();
});

test('healthz, readyz, metrics and the metrics API', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        await request(ctx.ports.proxy, { headers: cfHeaders('a.test') });
        await request(ctx.ports.proxy, { path: '/app/.env', headers: cfHeaders('a.test') });
        const health = await request(ctx.ports.dashboard, { path: '/healthz' });
        assert.equal(health.status, 200);
        assert.equal((await request(ctx.ports.dashboard, { path: '/readyz' })).status, 200);
        const prom = await request(ctx.ports.dashboard, { path: '/metrics' }); // loopback is allowed
        assert.equal(prom.status, 200);
        assert.match(prom.text, /dasiiproxy_requests_total 2/);
        assert.match(prom.text, /reason="waf.blocked"/);
        await login(ctx);
        const snap = await admin(ctx, 'GET', '/api/metrics');
        assert.equal(snap.status, 200);
        assert.equal(snap.json.totals.proxied, 1);
        assert.equal((await admin(ctx, 'GET', '/api/metrics/history?range=24h')).json.length, 1440);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('/metrics through a vhost that points at the dashboard needs auth', async () => {
    const ctx = await startApp({ vhosts: {} });
    try {
        const direct = await request(ctx.ports.dashboard, { path: '/metrics', headers: { 'x-forwarded-for': '203.0.113.9' } });
        assert.equal(direct.status, 401);
    } finally {
        await ctx.close();
    }
});
