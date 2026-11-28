'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { generateApiKey, isStrongKey, safeEqual } = require('../src/sessions/api');
const { startApp, startUpstream, request, cfHeaders } = require('./helpers');

const SID = '11111111-2222-4333-8444-555555555555';
const KEY = generateApiKey();

describe('helpers', () => {
    test('generated keys are strong; short keys are not', () => {
        assert.equal(isStrongKey(KEY), true);
        assert.equal(isStrongKey(''), false);
        assert.equal(isStrongKey('short-key'), false);
        assert.equal(safeEqual('abc', 'abc'), true);
        assert.equal(safeEqual('abc', 'abcd'), false);
    });
});

async function appWith(config, sessions = {}) {
    return startApp({
        config: { enableDpSessionApi: true, dpSessionApiDomain: 'api.test', ...config },
        files: { 'dpsessions.json': sessions },
    });
}

const apiReq = (port, query, headers = {}) =>
    request(port, { path: `/dpsession/api/?${query}`, headers: cfHeaders('api.test', headers) });

describe('dpsession API', () => {
    let ctx;
    before(async () => {
        ctx = await appWith({ dpSessionApiKey: KEY }, { [`198.51.100.77|UA|tr`]: SID });
    });
    after(async () => ctx.close());

    test('the key in the query string is not accepted', async () => {
        const res = await apiReq(ctx.ports.proxy, `ban=${SID}&auth=${KEY}`);
        assert.equal(res.status, 401);
    });
    test('a wrong Bearer key is rejected', async () => {
        const res = await apiReq(ctx.ports.proxy, `ban=${SID}`, { authorization: 'Bearer nope' });
        assert.equal(res.status, 401);
    });
    test('a valid Bearer key bans every IP of the session', async () => {
        const res = await apiReq(ctx.ports.proxy, `ban=${SID}`, { authorization: `Bearer ${KEY}` });
        assert.equal(res.status, 200);
        assert.match(res.text, /198\.51\.100\.77/);
        await ctx.app.close();
        const saved = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'blacklist.json'), 'utf8'));
        assert.deepEqual(saved, ['198.51.100.77']);
    });
});

describe('dpsession API guards', () => {
    test('an empty key keeps the API off, even with an empty ?auth=', async () => {
        const ctx = await appWith({ dpSessionApiKey: '' });
        try {
            const res = await apiReq(ctx.ports.proxy, `ban=${SID}&auth=`, { authorization: 'Bearer ' });
            assert.equal(res.status, 404); // not a vhost, API disabled
        } finally {
            await ctx.close();
        }
    });
    test('an empty domain keeps the API off even when Host is missing', async () => {
        const ctx = await appWith({ dpSessionApiKey: KEY, dpSessionApiDomain: '' });
        try {
            const res = await request(ctx.ports.proxy, {
                path: `/dpsession/api/?ban=${SID}`,
                headers: { ...cfHeaders(''), authorization: `Bearer ${KEY}` },
            });
            assert.notEqual(res.status, 200);
        } finally {
            await ctx.close();
        }
    });
    test('blacklisted clients cannot reach the API', async () => {
        const ctx = await startApp({
            config: { enableDpSessionApi: true, dpSessionApiDomain: 'api.test', dpSessionApiKey: KEY },
            blacklist: ['198.51.100.20'],
        });
        try {
            const res = await apiReq(ctx.ports.proxy, `ban=${SID}`, { authorization: `Bearer ${KEY}` });
            assert.equal(res.status, 403);
        } finally {
            await ctx.close();
        }
    });
    test('the endpoint is rate limited per IP', async () => {
        const ctx = await appWith({ dpSessionApiKey: KEY });
        try {
            let last;
            for (let i = 0; i < 31; i++) last = await apiReq(ctx.ports.proxy, `ban=${SID}`, { authorization: 'Bearer x' });
            assert.equal(last.status, 429);
        } finally {
            await ctx.close();
        }
    });
    test('the dashboard can rotate the key and gets it back once', async () => {
        const ctx = await appWith({ dpSessionApiKey: KEY });
        try {
            const res = await request(ctx.ports.dashboard, {
                method: 'POST',
                path: '/api/dpsession/key',
                headers: { 'x-dashboard-password': 'test-password-123' },
            });
            assert.equal(res.status, 200);
            assert.equal(isStrongKey(res.json.key), true);
            assert.notEqual(res.json.key, KEY);
        } finally {
            await ctx.close();
        }
    });
});
