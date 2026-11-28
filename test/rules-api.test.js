'use strict';

// Rule engine through the admin API and the live proxy.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

const blockAdmin = { id: 'no-admin', name: 'Admin kapali', mode: 'enforce', when: { all: [{ field: 'path', op: 'startsWith', value: '/admin' }] }, action: { type: 'block', status: 403 } };

test('rules API: create, validate, live effect, toggle, update, delete, audit', async () => {
    const up = await startUpstream((req, res) => res.end(JSON.stringify(req.headers)));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    const get = (p, extra) => request(ctx.ports.proxy, { path: p, headers: cfHeaders('a.test', extra) });
    try {
        const empty = await admin(ctx, 'GET', '/api/v1/rules');
        assert.equal(empty.json.version, 0);
        assert.deepEqual(empty.json.builtins.map((b) => b.id), ['builtin:honeypot', 'builtin:waf', 'builtin:method', 'builtin:user-agent', 'builtin:bots', 'builtin:country']);

        const bad = await admin(ctx, 'POST', '/api/v1/rules', { ...blockAdmin, when: { all: [{ field: 'path', op: 'regex', value: '.*' }] } });
        assert.equal(bad.status, 400);
        assert.equal(bad.json.code, 'rule.op');
        assert.equal(bad.json.path, 'when.all[0].op');
        assert.match(bad.json.error, /Kural geçersiz/);

        assert.equal((await get('/admin/x')).status, 200);
        const created = await admin(ctx, 'POST', '/api/v1/rules', blockAdmin);
        assert.equal(created.status, 200);
        assert.equal(created.json.version, 1);
        const blocked = await get('/admin/x');
        assert.equal(blocked.status, 403);
        assert.equal((await get('//admin/x')).status, 403); // canonical path
        assert.equal((await get('/public')).status, 200);
        const d = await admin(ctx, 'GET', `/api/decision?id=${blocked.headers['x-request-id']}`);
        assert.equal(d.json.reason, 'rule.blocked');
        assert.equal(d.json.rule, 'no-admin');
        assert.deepEqual(d.json.trace.at(-1), { check: 'rule', result: 'match', detail: 'no-admin' });
        assert.ok((await admin(ctx, 'GET', '/api/v1/rules')).json.rules[0].hits.h1 >= 2);

        // monitor: recorded, not enforced
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/toggle', { id: 'no-admin', mode: 'monitor' })).status, 200);
        const seen = await get('/admin/x');
        assert.equal(seen.status, 200);
        const trace = (await admin(ctx, 'GET', `/api/decision?id=${seen.headers['x-request-id']}`)).json.trace;
        assert.ok(trace.some((s) => s.check === 'rule' && s.result === 'monitor'));

        // disabled
        await admin(ctx, 'POST', '/api/v1/rules/toggle', { id: 'no-admin', enabled: false, mode: 'enforce' });
        assert.equal((await get('/admin/x')).status, 200);

        // redirect and header actions through the real forwarder
        await admin(ctx, 'POST', '/api/v1/rules/update', { id: 'no-admin', name: 'Yonlendir', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/old' }] }, action: { type: 'redirect', status: 301, location: '/new' } });
        const moved = await get('/old');
        assert.equal(moved.status, 301);
        assert.equal(moved.headers.location, '/new');
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'hdr-req', name: 'Istek basligi', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/h' }] }, action: { type: 'set_header', target: 'request', name: 'x-team', value: 'blue' } });
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'hdr-res', name: 'Yanit basligi', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/h' }] }, action: { type: 'set_header', target: 'response', name: 'x-served', value: 'dasii' } });
        const h = await get('/h');
        assert.equal(JSON.parse(h.text)['x-team'], 'blue');
        assert.equal(h.headers['x-served'], 'dasii');

        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/delete', { id: 'nope' })).status, 404);
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/delete', { id: 'hdr-req' })).status, 200);

        // CSRF and auth still apply
        const noCsrf = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/v1/rules', headers: { cookie: ctx.authHeaders.cookie }, body: blockAdmin });
        assert.equal(noCsrf.status, 403);
        assert.equal((await request(ctx.ports.dashboard, { path: '/api/v1/rules' })).status, 401);

        const events = (await admin(ctx, 'GET', '/api/audit')).json.map((e) => e.event);
        for (const ev of ['rule.created', 'rule.updated', 'rule.toggled', 'rule.deleted']) assert.ok(events.includes(ev), ev);

        // persisted with mode 0600 semantics and reloaded after a restart
        await ctx.app.close();
        const saved = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'rules.json'), 'utf8'));
        assert.deepEqual(saved.rules.map((r) => r.id).sort(), ['hdr-res', 'no-admin']);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('rules API: drop closes the socket; rule rate limit answers 429', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'drop-it', name: 'Dusur', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/drop' }] }, action: { type: 'drop' } });
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'slow', name: 'Yavaslat', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/login' }] }, action: { type: 'rate_limit', key: 'ip', limit: 2, window: 60 } });
        await assert.rejects(request(ctx.ports.proxy, { path: '/drop', headers: cfHeaders('a.test') }));
        const codes = [];
        for (let i = 0; i < 4; i++) codes.push((await request(ctx.ports.proxy, { path: '/login', headers: cfHeaders('a.test') })).status);
        assert.deepEqual(codes, [200, 200, 429, 429]);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('rules API: built-in packs follow their settings; locked packs cannot be switched', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    const waf = () => request(ctx.ports.proxy, { path: '/x/../../etc/passwd', headers: cfHeaders('a.test') });
    try {
        assert.equal((await waf()).status, 403);
        const mon = await admin(ctx, 'POST', '/api/v1/rules/toggle', { id: 'builtin:waf', mode: 'monitor' });
        assert.equal(mon.json.builtins.find((b) => b.id === 'builtin:waf').mode, 'monitor');
        assert.equal((await waf()).status, 200);
        await admin(ctx, 'POST', '/api/v1/rules/toggle', { id: 'builtin:waf', enabled: false });
        assert.equal((await admin(ctx, 'GET', '/api/config')).json.wafMode, 'off');
        await admin(ctx, 'POST', '/api/v1/rules/toggle', { id: 'builtin:waf', enabled: true });
        assert.equal((await waf()).status, 403);
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/toggle', { id: 'builtin:method', enabled: false })).status, 409);

        // A user rule placed before the WAF lets a trusted path through.
        await admin(ctx, 'POST', '/api/v1/rules', { id: 'trust', name: 'Guvenilir', mode: 'enforce', priority: 5, when: { all: [{ field: 'header.x-internal', op: 'eq', value: 'yes' }] }, action: { type: 'allow' } });
        assert.equal((await request(ctx.ports.proxy, { path: '/x/../../etc/passwd', headers: cfHeaders('a.test', { 'x-internal': 'yes' }) })).status, 200);
        // Reordering moves it behind the WAF again.
        const order = ['builtin:honeypot', 'builtin:waf', 'trust', 'builtin:method', 'builtin:user-agent', 'builtin:bots', 'builtin:country'];
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/reorder', { order })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { path: '/x/../../etc/passwd', headers: cfHeaders('a.test', { 'x-internal': 'yes' }) })).status, 403);
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/reorder', { order: ['trust'] })).status, 400);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('rules API: versions and rollback', async () => {
    const ctx = await startApp({ vhosts: { 'a.test': '3000' } });
    try {
        await admin(ctx, 'POST', '/api/v1/rules', blockAdmin);
        await admin(ctx, 'POST', '/api/v1/rules', { ...blockAdmin, id: 'second' });
        await admin(ctx, 'POST', '/api/v1/rules/delete', { id: 'no-admin' });
        const versions = (await admin(ctx, 'GET', '/api/v1/rules/versions')).json;
        assert.deepEqual(versions.map((v) => v.version), [3, 2, 1]);
        assert.deepEqual(versions[0].summary.removed, ['no-admin']);
        assert.match(versions[0].author, /^admin@/);
        assert.equal((await admin(ctx, 'GET', '/api/v1/rules/version?version=2')).json.rules.length, 2);
        const back = await admin(ctx, 'POST', '/api/v1/rules/rollback', { version: 1 });
        assert.equal(back.json.version, 4);
        assert.deepEqual(back.json.rules.map((r) => r.id), ['no-admin']);
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/rollback', { version: 99 })).status, 404);
    } finally {
        await ctx.close();
    }
});

test('rules API: test a synthetic request and dry-run recent traffic against a candidate set', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        for (let i = 0; i < 6; i++) await request(ctx.ports.proxy, { path: '/shop', headers: cfHeaders('a.test') });
        for (let i = 0; i < 4; i++) await request(ctx.ports.proxy, { path: '/admin/users', headers: cfHeaders('a.test', { 'cf-ipcountry': 'DE' }) });
        const candidate = [blockAdmin, { id: 'de-watch', name: 'DE izle', mode: 'monitor', when: { all: [{ field: 'country', op: 'eq', value: 'DE' }] }, action: { type: 'block' } }];

        const dry = await admin(ctx, 'POST', '/api/v1/rules/dry-run', { rules: candidate });
        assert.equal(dry.status, 200);
        assert.equal(dry.json.samples, 10);
        assert.deepEqual(dry.json.baseline, { proxy: 10, reject: 0, drop: 0, redirect: 0 });
        assert.deepEqual(dry.json.final, { proxy: 6, reject: 4, drop: 0, redirect: 0 });
        assert.equal(dry.json.changed, 4);
        assert.deepEqual(dry.json.rules.find((r) => r.id === 'no-admin'), { id: 'no-admin', mode: 'enforce', action: 'block', matches: 4 });
        // The dry run changed nothing: no rule stored, traffic still passes.
        assert.equal((await admin(ctx, 'GET', '/api/v1/rules')).json.rules.length, 0);
        assert.equal((await request(ctx.ports.proxy, { path: '/admin/users', headers: cfHeaders('a.test') })).status, 200);
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/dry-run', { rules: [{ id: 'x' }] })).status, 400);

        const t1 = await admin(ctx, 'POST', '/api/v1/rules/test', { request: { ip: '203.0.113.9', host: 'a.test', url: '/admin', headers: { 'user-agent': 'Mozilla/5.0 test', 'X-Trace': '1' } }, rules: candidate });
        assert.equal(t1.json.action, 'reject');
        assert.equal(t1.json.rule, 'no-admin');
        assert.deepEqual(t1.json.matched, [{ id: 'no-admin', mode: 'enforce', action: 'block' }]);
        const t2 = await admin(ctx, 'POST', '/api/v1/rules/test', { request: { ip: '203.0.113.9', host: 'a.test', url: '/ok', headers: { 'user-agent': 'Mozilla/5.0 test' } } });
        assert.equal(t2.json.action, 'proxy');
        assert.equal((await admin(ctx, 'POST', '/api/v1/rules/test', { request: { ip: 'bad', host: 'a.test' } })).status, 400);
    } finally {
        await ctx.close();
        await up.close();
    }
});
