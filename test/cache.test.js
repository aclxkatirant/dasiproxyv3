'use strict';

// Microcache correctness matrix, coalescing, purge, eviction, stale serving,
// and compression rules, against local fake upstreams.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const zlib = require('zlib');
const { createMicrocache, validMicrocache } = require('../src/proxy/cache');
const { pickEncoding } = require('../src/proxy/forward');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

const MC = { enabled: true, ttl: 5 };

async function cachedApp(upstream, routeOptions = {}, config = {}) {
    const ctx = await startApp({ config, vhosts: { 'c.test': { port: upstream.port, microcache: MC, ...routeOptions } }, appOptions: { healthChecks: false } });
    const get = (p = '/', extra = {}, method = 'GET') => request(ctx.ports.proxy, { method, path: p, headers: cfHeaders('c.test', extra) });
    return { ctx, get };
}

test('microcache option validation', () => {
    assert.equal(validMicrocache({ enabled: true, ttl: 3, statuses: [200, 404], ignoreCookies: ['_ga'], staleWhileRevalidate: 2 }), true);
    for (const bad of [{ ttl: 3 }, { enabled: true, ttl: 11 }, { enabled: true, statuses: [500] }, { enabled: true, ignoreCookies: ['bad cookie'] }, { enabled: true, x: 1 }, { enabled: true, staleWhileRevalidate: 9 }]) {
        assert.equal(validMicrocache(bad), false, JSON.stringify(bad));
    }
});

test('hits, misses and bypasses: auth, cookies, methods, statuses, Set-Cookie, no-store, Vary *, size cap', async () => {
    let n = 0;
    const up = await startUpstream((req, res) => {
        n++;
        const u = new URL(req.url, 'http://x');
        const h = { 'Content-Type': 'text/plain' };
        if (u.pathname === '/cookie') h['Set-Cookie'] = 'a=1';
        if (u.pathname === '/nostore') h['Cache-Control'] = 'no-store';
        if (u.pathname === '/private') h['Cache-Control'] = 'private, max-age=60';
        if (u.pathname === '/maxage0') h['Cache-Control'] = 'max-age=0';
        if (u.pathname === '/varystar') h.Vary = '*';
        const status = u.pathname === '/err' ? 500 : u.pathname === '/missing' ? 404 : 200;
        // JSON errors pass through unchanged (replaced error pages are never cached).
        if (status !== 200) h['Content-Type'] = 'application/json';
        res.writeHead(status, h);
        res.end(u.pathname === '/big' ? 'x'.repeat(2048) : `n=${n}`);
    });
    const { ctx, get } = await cachedApp(up, { microcache: { ...MC, maxBodyBytes: 1024, ignoreCookies: ['_ga'] } });
    try {
        const a = await get('/page?a=1&b=2');
        assert.equal(a.headers['x-dasii-cache'], 'MISS');
        const b = await get('/page?a=1&b=2');
        assert.equal(b.headers['x-dasii-cache'], 'HIT');
        assert.equal((await get('/page?b=2&a=1')).headers['x-dasii-cache'], 'MISS'); // order kept: another key
        assert.equal((await get('/page?a=1&b=2', { 'cf-visitor': '{"scheme":"http"}' })).headers['x-dasii-cache'], 'MISS'); // scheme is keyed
        assert.equal(b.text, a.text);
        assert.ok(Number(b.headers.age) >= 0);
        const head = await get('/page?a=1&b=2', {}, 'HEAD');
        assert.equal(head.headers['x-dasii-cache'], 'HIT');
        assert.equal(head.text, '');
        assert.equal((await get('/page?a=1&b=2', { authorization: 'Bearer x' })).headers['x-dasii-cache'], 'BYPASS');
        assert.equal((await get('/page?a=1&b=2', { cookie: 'session=abc' })).headers['x-dasii-cache'], 'BYPASS');
        assert.equal((await get('/page?a=1&b=2', { cookie: '_ga=GA1.2.3' })).headers['x-dasii-cache'], 'HIT'); // ignored cookie
        assert.equal((await get('/page', {}, 'POST')).headers['x-dasii-cache'], 'BYPASS');
        const before = n;
        for (const p of ['/cookie', '/nostore', '/private', '/maxage0', '/varystar', '/big', '/err']) {
            await get(p);
            await get(p);
        }
        assert.equal(n - before, 14); // none of them was cached
        const miss1 = await get('/missing');
        assert.equal(miss1.status, 404);
        assert.equal((await get('/missing')).headers['x-dasii-cache'], 'HIT'); // 404 is cacheable by default
        const stats = (await admin(ctx, 'GET', '/api/v1/cache')).json;
        assert.ok(stats.hits >= 4 && stats.bypass >= 3);
        assert.ok(stats.hitRatio > 0);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('expiry follows the TTL and a shorter upstream max-age', async () => {
    let t = 1_000_000;
    const mc = createMicrocache({ now: () => t });
    const route = { options: { microcache: { enabled: true, ttl: 5 } } };
    const req = (url = '/x') => ({ method: 'GET', url, headers: {} });
    const fill = (url, headers = {}) => {
        const r = mc.lookup(req(url), route, 'h.test');
        assert.equal(r.type, 'miss');
        r.capture.begin(200, headers);
        r.capture.data(Buffer.from('body'));
        r.capture.end();
    };
    fill('/x');
    assert.equal(mc.lookup(req('/x'), route, 'h.test').type, 'hit');
    t += 5001;
    assert.equal(mc.lookup(req('/x'), route, 'h.test').type, 'miss');
    fill('/y', { 'cache-control': 'max-age=2' });
    t += 2001;
    assert.equal(mc.lookup(req('/y'), route, 'h.test').type, 'miss');
});

test('Vary: entries are kept per varied header value; a waiter with another value is not served the wrong variant', async () => {
    const mc = createMicrocache();
    const route = { options: { microcache: { enabled: true, ttl: 5 } } };
    const r1 = mc.lookup({ method: 'GET', url: '/v', headers: { 'accept-language': 'tr' } }, route, 'h.test');
    const w = mc.lookup({ method: 'GET', url: '/v', headers: { 'accept-language': 'de' } }, route, 'h.test');
    assert.equal(w.type, 'wait');
    r1.capture.begin(200, { vary: 'Accept-Language' });
    r1.capture.data(Buffer.from('merhaba'));
    r1.capture.end();
    const entry = await w.promise;
    assert.equal(mc.matches(entry, { headers: { 'accept-language': 'de' } }), false);
    assert.equal(mc.matches(entry, { headers: { 'accept-language': 'tr' } }), true);
    assert.equal(mc.lookup({ method: 'GET', url: '/v', headers: { 'accept-language': 'tr' } }, route, 'h.test').type, 'hit');
    assert.equal(mc.lookup({ method: 'GET', url: '/v', headers: { 'accept-language': 'de' } }, route, 'h.test').type, 'miss');
});

test('coalescing: a burst of identical requests reaches the upstream once', async () => {
    let n = 0;
    const waiters = [];
    const up = await startUpstream((req, res) => {
        n++;
        waiters.push(() => res.end(`once-${n}`));
    });
    const { ctx, get } = await cachedApp(up);
    try {
        const burst = Array.from({ length: 10 }, () => get('/slow'));
        while (waiters.length === 0) await new Promise((r) => setImmediate(r));
        await new Promise((r) => setTimeout(r, 30));
        waiters.forEach((f) => f());
        const all = await Promise.all(burst);
        assert.equal(n, 1);
        assert.ok(all.every((r) => r.status === 200 && r.text === 'once-1'));
        const labels = all.map((r) => r.headers['x-dasii-cache']).sort();
        assert.equal(labels.filter((l) => l === 'MISS').length, 1);
        assert.equal(labels.filter((l) => l === 'COALESCED').length, 9);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('a non-cacheable leader releases waiters to the upstream', async () => {
    let n = 0;
    const waiters = [];
    const up = await startUpstream((req, res) => {
        n++;
        if (n === 1) waiters.push(() => res.writeHead(200, { 'Set-Cookie': 'x=1' }).end('private'));
        else res.end('own');
    });
    const { ctx, get } = await cachedApp(up);
    try {
        const burst = [get('/p'), get('/p'), get('/p')];
        while (waiters.length === 0) await new Promise((r) => setImmediate(r));
        await new Promise((r) => setTimeout(r, 30));
        waiters[0]();
        const all = await Promise.all(burst);
        assert.equal(n, 3);
        assert.equal(all.filter((r) => r.text === 'own').length, 2);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('purge by route and prefix; LRU eviction keeps memory bounded', async () => {
    const mc = createMicrocache({ maxEntries: 3 });
    const route = { options: { microcache: { enabled: true, ttl: 5 } } };
    const fill = (host, url) => {
        const r = mc.lookup({ method: 'GET', url, headers: {} }, route, host);
        r.capture.begin(200, {});
        r.capture.data(Buffer.from('b'));
        r.capture.end();
    };
    fill('a.test', '/blog/1');
    fill('a.test', '/blog/2');
    fill('a.test', '/shop');
    fill('b.test', '/x'); // evicts the oldest
    assert.equal(mc.size(), 3);
    assert.equal(mc.stats().evictions, 1);
    assert.equal(mc.purge('a.test', '/blog'), 1);
    assert.equal(mc.purge(null, null), 2);
    assert.equal(mc.size(), 0);
});

test('stale-while-revalidate serves the old entry once and refreshes it in the background', async () => {
    let n = 0;
    const up = await startUpstream((req, res) => res.end(`v${++n}`));
    const { ctx, get } = await cachedApp(up, { microcache: { enabled: true, ttl: 1, staleWhileRevalidate: 5 } });
    try {
        assert.equal((await get('/s')).text, 'v1');
        await new Promise((r) => setTimeout(r, 1100));
        const stale = await get('/s');
        assert.equal(stale.text, 'v1');
        assert.equal(stale.headers['x-dasii-cache'], 'HIT');
        await new Promise((r) => setTimeout(r, 100));
        assert.equal((await get('/s')).text, 'v2'); // refreshed
        assert.equal(n, 2);
        const purge = await admin(ctx, 'POST', '/api/v1/cache/purge', { domain: 'c.test', prefix: '/s' });
        assert.equal(purge.json.removed, 1);
        assert.equal((await admin(ctx, 'POST', '/api/v1/cache/purge', { prefix: 'nope' })).status, 400);
        const prom = await request(ctx.ports.dashboard, { path: '/metrics' });
        assert.match(prom.text, /dasii_cache_hits_total \d+/);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('the cache header can be turned off; routes without microcache are untouched', async () => {
    const up = await startUpstream((req, res) => res.end('x'));
    const ctx = await startApp({ vhosts: { 'q.test': { port: up.port, microcache: { enabled: true, header: false } }, 'n.test': String(up.port) }, appOptions: { healthChecks: false } });
    try {
        await request(ctx.ports.proxy, { headers: cfHeaders('q.test') });
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('q.test') })).headers['x-dasii-cache'], undefined);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('n.test') })).headers['x-dasii-cache'], undefined);
    } finally {
        await ctx.close();
        await up.close();
    }
});

function rawGet(port, host, headers) {
    return new Promise((resolve, reject) => {
        const req = http.get({ host: '127.0.0.1', port, path: '/', headers: { host, 'user-agent': 'Mozilla/5.0 test', ...headers } }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        });
        req.on('error', reject);
    });
}

test('compression: br/gzip for direct clients, never via Cloudflare, encoded, small, non-text or opted-out answers', async () => {
    assert.equal(pickEncoding('gzip, deflate, br'), 'br');
    assert.equal(pickEncoding('br;q=0, gzip'), 'gzip');
    assert.equal(pickEncoding('identity'), null);
    const text = 'merhaba dunya '.repeat(500);
    const up = await startUpstream((req, res) => {
        if (req.url === '/') {
            const kind = req.headers['x-kind'];
            if (kind === 'small') return res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': '5' }).end('small');
            if (kind === 'png') return res.writeHead(200, { 'Content-Type': 'image/png' }).end(Buffer.alloc(4000));
            if (kind === 'encoded') return res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Encoding': 'gzip' }).end(zlib.gzipSync(text));
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(text);
        }
    });
    const ctx = await startApp({
        config: { requireCloudflare: false, cloudflareTunnelProxies: [], compression: { enabled: true, minBytes: 1024 } },
        vhosts: { 'z.test': String(up.port), 'off.test': { port: up.port, compress: false } },
        appOptions: { healthChecks: false },
    });
    try {
        const br = await rawGet(ctx.ports.proxy, 'z.test', { 'accept-encoding': 'br, gzip' });
        assert.equal(br.headers['content-encoding'], 'br');
        assert.match(br.headers.vary, /Accept-Encoding/);
        assert.equal(zlib.brotliDecompressSync(br.body).toString(), text);
        const gz = await rawGet(ctx.ports.proxy, 'z.test', { 'accept-encoding': 'gzip' });
        assert.equal(gz.headers['content-encoding'], 'gzip');
        assert.equal(zlib.gunzipSync(gz.body).toString(), text);
        assert.equal((await rawGet(ctx.ports.proxy, 'z.test', {})).headers['content-encoding'], undefined);
        assert.equal((await rawGet(ctx.ports.proxy, 'z.test', { 'accept-encoding': 'gzip', 'x-kind': 'small' })).headers['content-encoding'], undefined);
        assert.equal((await rawGet(ctx.ports.proxy, 'z.test', { 'accept-encoding': 'gzip', 'x-kind': 'png' })).headers['content-encoding'], undefined);
        const enc = await rawGet(ctx.ports.proxy, 'z.test', { 'accept-encoding': 'br', 'x-kind': 'encoded' });
        assert.equal(enc.headers['content-encoding'], 'gzip'); // already encoded: passed through as is
        assert.equal((await rawGet(ctx.ports.proxy, 'off.test', { 'accept-encoding': 'gzip' })).headers['content-encoding'], undefined);
    } finally {
        await ctx.close();
    }
    // Through Cloudflare (the test default): never compressed.
    const ctx2 = await startApp({ config: { compression: { enabled: true } }, vhosts: { 'z.test': String(up.port) }, appOptions: { healthChecks: false } });
    try {
        const r = await request(ctx2.ports.proxy, { headers: cfHeaders('z.test', { 'accept-encoding': 'gzip' }) });
        assert.equal(r.headers['content-encoding'], undefined);
    } finally {
        await ctx2.close();
        await up.close();
    }
});

test('dashboard: cache card per route and the global compression switch; strings exist', () => {
    const fs = require('fs');
    const path = require('path');
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    assert.ok(js.includes('function cacheCard('));
    assert.ok(js.includes("'/api/v1/cache/purge'"));
    assert.ok(js.includes("compression: { ...(state.config.compression || {}), enabled: v }"));
    for (const k of ['title', 'enable', 'ttl', 'purge', 'purged', 'compress', 'globalTitle', 'globalEnable']) assert.equal(typeof dict.ui.cache[k], 'string', k);
});

test('HEAD never fills the cache; rules that rewrite requests bypass it; rule response headers apply to hits', async () => {
    let n = 0;
    const up = await startUpstream((req, res) => {
        n++;
        res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Up': 'yes' });
        res.end(req.method === 'HEAD' ? undefined : `body-${n}`);
    });
    const { ctx, get } = await cachedApp(up);
    try {
        const head = await get('/h', {}, 'HEAD');
        assert.equal(head.headers['x-dasii-cache'], 'BYPASS');
        const g = await get('/h');
        assert.equal(g.headers['x-dasii-cache'], 'MISS');
        assert.equal(g.text, 'body-2'); // not an empty body stored by the HEAD
        assert.equal((await get('/h', {}, 'HEAD')).headers['x-dasii-cache'], 'HIT');
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'req-hdr', name: 'Istek', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/h' }] }, action: { type: 'set_header', target: 'request', name: 'x-variant', value: 'b' } });
        assert.equal((await get('/h')).headers['x-dasii-cache'], 'BYPASS');
        await admin(ctx, 'POST', '/api/v1/rules/delete', { id: 'req-hdr' });
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'res-hdr', name: 'Yanit', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/h' }] }, action: { type: 'set_header', target: 'response', name: 'x-frame-options', value: 'SAMEORIGIN' } });
        const hit = await get('/h');
        assert.equal(hit.headers['x-dasii-cache'], 'HIT');
        assert.equal(hit.headers['x-frame-options'], 'SAMEORIGIN');
    } finally {
        await ctx.close();
        await up.close();
    }
});
