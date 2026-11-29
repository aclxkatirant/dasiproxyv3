'use strict';

// v3.3 domains and subdomains: a domain's route can catch every subdomain
// that has no route of its own (catchAll). Off by default; then an unknown
// subdomain gets dasiiproxy's own 404 page, as before.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { catchAllParent, parseOptions } = require('../src/config/vhosts');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

const routes = (map) => (h) => map[h];

test('catchAllParent: nearest existing parent decides, bare TLDs never match', () => {
    const on = { options: { catchAll: true } };
    const off = { options: {} };
    assert.equal(catchAllParent('blog.site.test', routes({ 'site.test': on })), 'site.test');
    assert.equal(catchAllParent('a.b.site.test', routes({ 'site.test': on })), 'site.test');
    assert.equal(catchAllParent('blog.site.test', routes({ 'site.test': off })), null);
    // api.site.test exists without catch-all: it stops the search like a DNS wildcard.
    assert.equal(catchAllParent('x.api.site.test', routes({ 'site.test': on, 'api.site.test': off })), null);
    assert.equal(catchAllParent('site.test', routes({ test: on })), null);
    assert.equal(catchAllParent(undefined, routes({})), null);
});

test('catchAll is a boolean route option', () => {
    assert.deepEqual(parseOptions({ catchAll: true }), { catchAll: true });
    assert.equal(parseOptions({ catchAll: 'yes' }), null);
});

async function setup() {
    const upstream = await startUpstream();
    const other = await startUpstream();
    const ctx = await startApp({
        vhosts: {
            'site.test': { port: upstream.port, catchAll: true },
            'api.site.test': String(other.port),
            'plain.test': String(upstream.port),
        },
    });
    return { ctx, upstream, other, close: async () => { await ctx.close(); await upstream.close(); await other.close(); } };
}

test('proxy: a catch-all domain serves its unknown subdomains, keeps the visitor host, exact routes win', async () => {
    const s = await setup();
    try {
        const blog = await request(s.ctx.ports.proxy, { path: '/p', headers: cfHeaders('blog.site.test') });
        assert.equal(blog.status, 200);
        assert.equal(blog.json.headers.host, 'blog.site.test', 'the upstream sees the visitor host');
        const api = await request(s.ctx.ports.proxy, { path: '/', headers: cfHeaders('api.site.test') });
        assert.equal(api.status, 200);
        assert.equal(api.json.url, '/');
        // A name below api.site.test: api has no catch-all, so 404.
        assert.equal((await request(s.ctx.ports.proxy, { headers: cfHeaders('x.api.site.test') })).status, 404);
        // Without catch-all an unknown subdomain gets dasiiproxy's own 404 page.
        const miss = await request(s.ctx.ports.proxy, { headers: cfHeaders('blog.plain.test') });
        assert.equal(miss.status, 404);
        assert.match(miss.text, /<html/i);
    } finally {
        await s.close();
    }
});

test('api: catchAll is switched through the upstreams endpoint and needs a dotted domain', async () => {
    const s = await setup();
    try {
        assert.equal((await request(s.ctx.ports.proxy, { headers: cfHeaders('www.plain.test') })).status, 404);
        const on = await admin(s.ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'plain.test', catchAll: true });
        assert.equal(on.status, 200);
        assert.equal(on.json.vhosts['plain.test'].catchAll, true);
        assert.equal((await request(s.ctx.ports.proxy, { headers: cfHeaders('www.plain.test') })).status, 200);
        const off = await admin(s.ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'plain.test', catchAll: null });
        assert.equal(off.status, 200);
        assert.equal((await request(s.ctx.ports.proxy, { headers: cfHeaders('www.plain.test') })).status, 404);
        assert.equal((await admin(s.ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'plain.test', catchAll: 'x' })).status, 400);
    } finally {
        await s.close();
    }
});

test('workspaces: a catch-all never takes a host another workspace routes', async () => {
    const s = await setup();
    try {
        const ws = s.ctx.app.registry.createWorkspace({ name: 'B' });
        s.ctx.app.workspaces.sync();
        const rt = s.ctx.app.workspaces.get(ws.id);
        assert.deepEqual(s.ctx.app.workspaces.setRoute(rt, 'shop.site.test', String(s.other.port)), { ok: true, host: 'shop.site.test' });
        assert.equal(s.ctx.app.workspaces.matchHost('shop.site.test'), 'shop.site.test');
        assert.equal(s.ctx.app.workspaces.matchHost('blog.site.test'), 'site.test');
        const shop = await request(s.ctx.ports.proxy, { path: '/s', headers: cfHeaders('shop.site.test') });
        assert.equal(shop.status, 200);
        await new Promise((r) => setTimeout(r, 30));
        assert.equal(rt.metrics.snapshot().totals.requests, 1, 'the request went to workspace B');
        // A catch-all of workspace B covers only names below its own route.
        assert.equal(s.ctx.app.workspaces.matchHost('x.shop.site.test'), null);
    } finally {
        await s.close();
    }
});

// A catch-all route serves many subdomains whose pages differ: the microcache
// must keep them apart (keyed by the visitor's host) and a purge of the
// domain must clear them too.
test('microcache: subdomains behind a catch-all never share a cached page', async () => {
    const up = await startUpstream((req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'public, max-age=60' });
        res.end(`page of ${req.headers.host}`);
    });
    const ctx = await startApp({ vhosts: { 'shop.test': { port: up.port, catchAll: true, microcache: { enabled: true, ttl: 5 } } } });
    const get = (host) => request(ctx.ports.proxy, { headers: cfHeaders(host) });
    try {
        const a = await get('alice.shop.test');
        assert.deepEqual([a.text, a.headers['x-dasii-cache']], ['page of alice.shop.test', 'MISS']);
        const b = await get('bob.shop.test');
        assert.deepEqual([b.text, b.headers['x-dasii-cache']], ['page of bob.shop.test', 'MISS']);
        const again = await get('alice.shop.test');
        assert.deepEqual([again.text, again.headers['x-dasii-cache']], ['page of alice.shop.test', 'HIT']);
        const purged = await admin(ctx, 'POST', '/api/v1/cache/purge', { domain: 'shop.test' });
        assert.equal(purged.status, 200, purged.text);
        assert.equal((await get('alice.shop.test')).headers['x-dasii-cache'], 'MISS');
    } finally {
        await ctx.close();
        await up.close();
    }
});
