'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { normalizeHost, parsePort, createVhostStore } = require('../src/config/vhosts');
const { createLogger } = require('../src/logging/logger');
const { startApp, startUpstream, request, cfHeaders, makeDataDir } = require('./helpers');

describe('normalizeHost', () => {
    test('lower-cases, strips port and trailing dot', () => {
        assert.equal(normalizeHost('Site.Test'), 'site.test');
        assert.equal(normalizeHost('site.test:8080'), 'site.test');
        assert.equal(normalizeHost('site.test.'), 'site.test');
    });
    test('rejects IP literals, prototype keys and malformed names', () => {
        for (const bad of ['1.2.3.4', '[::1]:80', '', 'a..b', '-a.test', 'a_b.test', 'site.test:abc', 'x'.repeat(254), undefined]) {
            assert.equal(normalizeHost(bad), null, String(bad));
        }
        // Valid DNS labels, but they must never resolve through Object.prototype.
        assert.equal(normalizeHost('__proto__'), null);
        assert.equal(normalizeHost('constructor'), 'constructor');
    });
});

describe('parsePort', () => {
    test('accepts 1-65535 and maintenance only', () => {
        assert.equal(parsePort('3000'), 3000);
        assert.equal(parsePort(65535), 65535);
        assert.equal(parsePort('maintenance'), 'maintenance');
        for (const bad of ['0', '65536', '80@evil.com', '80/../x', ' 80', '3000.5', -1, null, {}, 'MAINTENANCE']) {
            assert.equal(parsePort(bad), null, String(bad));
        }
    });
});

describe('store', () => {
    test('drops invalid entries on load and never reads Object.prototype', () => {
        const dir = makeDataDir();
        const file = path.join(dir, 'vhosts.json');
        fs.writeFileSync(file, JSON.stringify({ 'ok.test': '3000', 'bad.test': '80@evil.com', '1.2.3.4': '80' }));
        const store = createVhostStore({ file, log: createLogger({ silent: true }) });
        store.load();
        assert.deepEqual(store.toJSON(), { 'ok.test': '3000' });
        assert.equal(store.get('constructor'), undefined);
        assert.equal(store.get('toString'), undefined);
        fs.rmSync(dir, { recursive: true, force: true });
    });
});

describe('proxy routing', () => {
    let upstream;
    let ctx;
    before(async () => {
        upstream = await startUpstream();
        ctx = await startApp({ vhosts: { 'site.test': String(upstream.port), 'down.test': 'maintenance' } });
    });
    after(async () => {
        await ctx.close();
        await upstream.close();
    });

    test('Host matching is case-insensitive and ignores a trailing dot', async () => {
        const res = await request(ctx.ports.proxy, { headers: cfHeaders('SITE.test.') });
        assert.equal(res.status, 200);
    });
    test('prototype-ish Host values get 404, not a crash', async () => {
        for (const host of ['constructor', 'tostring', 'hasownproperty']) {
            const res = await request(ctx.ports.proxy, { headers: cfHeaders(host) });
            assert.equal(res.status, 404, host);
        }
    });
    test('a maintenance route returns 503 with Retry-After and no-store', async () => {
        const res = await request(ctx.ports.proxy, { headers: cfHeaders('down.test') });
        assert.equal(res.status, 503);
        assert.equal(res.headers['retry-after'], '300');
        assert.equal(res.headers['cache-control'], 'no-store');
    });

    const login = { 'x-dashboard-password': 'test-password-123' };
    test('the API rejects an SSRF-style port and an invalid domain', async () => {
        for (const body of [
            { domain: 'evil.test', port: '80@evil.com' },
            { domain: 'evil.test', port: '99999' },
            { domain: '__proto__', port: '3000' },
            { domain: '127.0.0.1', port: '3000' },
        ]) {
            const res = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/vhosts/add', headers: login, body });
            assert.equal(res.status, 400, JSON.stringify(body));
        }
    });
    test('the API stores a valid route normalized and it is routable at once', async () => {
        const res = await request(ctx.ports.dashboard, {
            method: 'POST',
            path: '/api/vhosts/add',
            headers: login,
            body: { domain: 'New.Test', port: upstream.port },
        });
        assert.equal(res.status, 200);
        assert.equal(res.json.vhosts['new.test'], String(upstream.port));
        const proxied = await request(ctx.ports.proxy, { headers: cfHeaders('new.test') });
        assert.equal(proxied.status, 200);
        const saved = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'vhosts.json'), 'utf8'));
        assert.equal(saved['new.test'], String(upstream.port));
    });
});
