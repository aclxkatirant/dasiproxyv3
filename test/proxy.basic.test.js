'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { startApp, startUpstream, request, cfHeaders } = require('./helpers');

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
        headers: cfHeaders('site.test'),
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.url, '/hello');
});

test('unknown host returns 404', async () => {
    const res = await request(ctx.ports.proxy, {
        headers: cfHeaders('nope.test'),
    });
    assert.equal(res.status, 404);
});

test('dashboard API requires auth', async () => {
    const res = await request(ctx.ports.dashboard, { path: '/api/status' });
    assert.equal(res.status, 401);
});
