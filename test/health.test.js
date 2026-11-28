'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('net');
const { createHealth } = require('../src/proxy/health');
const { createNotifier } = require('../src/integrations/notifier');
const { startApp, startUpstream, request, cfHeaders } = require('./helpers');

const fakeVhosts = (routes) => ({ entries: () => Object.entries(routes).map(([h, port]) => [h, { port, maintenance: port === 'maintenance' }]) });

test('health: active checks mark down and up; transitions are reported once', async () => {
    let alive = false;
    const changes = [];
    const hc = createHealth({ vhosts: fakeVhosts({ 'a.test': 1, 'm.test': 'maintenance' }), check: async () => alive, onChange: (h, s) => changes.push(`${h}:${s}`) });
    await hc.checkAll();
    assert.equal(hc.isDown('a.test'), true);
    assert.equal(hc.snapshot()['m.test'], undefined);
    alive = true;
    await hc.checkAll();
    await hc.checkAll();
    assert.equal(hc.isDown('a.test'), false);
    assert.deepEqual(changes, ['a.test:down', 'a.test:up']);
});

test('health: only refused connects count, and a probe must confirm before the breaker opens', async () => {
    let alive = true;
    const hc = createHealth({ vhosts: fakeVhosts({ 'x.test': 1 }), check: async () => alive });
    for (let i = 0; i < 10; i++) hc.markFailure('x.test', 'ETIMEDOUT'); // client-provokable: ignored
    for (let i = 0; i < 3; i++) hc.markFailure('x.test', 'ECONNRESET');
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(hc.isDown('x.test'), false);
    for (let i = 0; i < 3; i++) hc.markFailure('x.test', 'ECONNREFUSED'); // probe says alive
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(hc.isDown('x.test'), false);
    alive = false;
    for (let i = 0; i < 3; i++) hc.markFailure('x.test', 'ECONNREFUSED');
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(hc.isDown('x.test'), true);
    hc.markSuccess('x.test');
    assert.equal(hc.isDown('x.test'), false);
});

test('notifier: down alerts mention, up only after a down, cooldown applies', () => {
    const sent = [];
    const n = createNotifier({ getConfig: () => ({ discordWebhook: 'https://discord.com/api/webhooks/1/x' }), log: { error() {} }, post: (url, body) => sent.push(body) });
    assert.equal(n.notify('upstream.up', 'a.test'), false); // no open incident
    assert.equal(n.notify('upstream.down', 'a.test', 'refused'), true);
    assert.equal(n.notify('upstream.down', 'a.test', 'refused'), false); // cooldown
    assert.equal(n.notify('upstream.up', 'a.test'), true);
    assert.equal(sent[0].content, '@here');
    assert.match(sent[0].embeds[0].title, /erişilemiyor/);
    assert.equal(sent[1].content, undefined);
    assert.deepEqual(sent[1].allowed_mentions, { parse: [] });
});

test('a dead upstream trips the breaker: later requests fail fast with 502', async () => {
    const s = net.createServer();
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    const deadPort = s.address().port;
    await new Promise((r) => s.close(r));
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'dead.test': String(deadPort), 'ok.test': String(up.port) }, appOptions: { healthChecks: false } });
    try {
        for (let i = 0; i < 3; i++) assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('dead.test') })).status, 502);
        await new Promise((r) => setTimeout(r, 100)); // confirming probe
        const t0 = Date.now();
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('dead.test') })).status, 502);
        assert.ok(Date.now() - t0 < 500);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('ok.test') })).status, 200);
    } finally {
        await ctx.close();
        await up.close();
    }
});
