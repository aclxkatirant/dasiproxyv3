'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { startApp, startUpstream, request, BROWSER_UA } = require('./helpers');

let upstream;
let ctx;

before(async () => {
    upstream = await startUpstream();
    ctx = await startApp({ vhosts: { 'site.test': String(upstream.port) } });
});

after(async () => {
    await ctx.close();
    await upstream.close();
});

test('proxies a known host to its upstream', async () => {
    const res = await request(ctx.ports.proxy, {
        path: '/hello',
        headers: { host: 'site.test', 'cf-ray': 'x', 'user-agent': BROWSER_UA },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.url, '/hello');
});

test('unknown host returns 404', async () => {
    const res = await request(ctx.ports.proxy, {
        headers: { host: 'nope.test', 'cf-ray': 'x', 'user-agent': BROWSER_UA },
    });
    assert.equal(res.status, 404);
});

test('dashboard API requires auth', async () => {
    const res = await request(ctx.ports.dashboard, { path: '/api/status' });
    assert.equal(res.status, 401);
});
