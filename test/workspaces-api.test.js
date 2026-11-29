'use strict';

// W2: accounts, roles and the workspace-scoped API. The role matrix walks
// the route table: every workspace route, every role, own and foreign
// workspace. test/leak.test.js (W5) adds the data-level checks.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { TABLE, resolve } = require('../src/admin/routes');
const { roleAtLeast } = require('../src/workspaces/registry');
const { startApp, startUpstream, request, cfHeaders, admin, login } = require('./helpers');

const PW = (name) => `Initial-${name}-password-1`;
let ctx;
let upstream;
let dash;
let A; // workspace A: { id, rt, owner, editor, viewer } (auth headers per role)
let B;
let outsider; // a user with no membership at all
const secretsSeen = [];

async function signIn(username, password) {
    const res = await request(dash, { method: 'POST', path: '/api/login', body: { username, password } });
    assert.equal(res.status, 200, `login ${username}: ${res.text}`);
    return { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
}
async function makeUser(username, workspaceId, role) {
    const password = PW(username);
    secretsSeen.push(password);
    const r = await admin(ctx, 'POST', '/api/v1/users', { username, password, ...(workspaceId ? { workspaceId, role } : {}) });
    assert.equal(r.status, 200, r.text);
    return signIn(username, password);
}
async function makeWorkspace(name, host) {
    const r = await admin(ctx, 'POST', '/api/v1/workspaces', { name });
    assert.equal(r.status, 200, r.text);
    const id = r.json.workspace.id;
    const add = await admin(ctx, 'POST', `/api/v1/workspaces/${id}/vhosts/add`, { domain: host, port: upstream.port });
    assert.equal(add.status, 200, add.text);
    const low = name.toLowerCase();
    return { id, host, rt: ctx.app.workspaces.get(id), owner: await makeUser(`${low}.owner`, id, 'owner'), editor: await makeUser(`${low}.editor`, id, 'editor'), viewer: await makeUser(`${low}.viewer`, id, 'viewer') };
}
const call = (headers, method, p, body) => request(dash, { method, path: p, headers: headers || {}, body: method === 'POST' ? body || {} : undefined });

before(async () => {
    upstream = await startUpstream();
    ctx = await startApp({ vhosts: () => ({ 'default.test': String(upstream.port) }), config: { multiUser: { enabled: true, forcePasswordChange: false }, enableAccessLogs: true } });
    dash = ctx.ports.dashboard;
    A = await makeWorkspace('Alfa', 'a.test');
    B = await makeWorkspace('Beta', 'b.test');
    outsider = await makeUser('nobody.here', null, null);
    // Distinct data in each workspace.
    for (const w of [A, B]) {
        const tag = w === A ? 'alfa' : 'beta';
        assert.equal((await call(w.owner, 'POST', `/api/v1/workspaces/${w.id}/bans/add`, { target: w === A ? '203.0.113.11' : '203.0.113.22', reason: `${tag}-ban-reason` })).status, 200);
        assert.equal((await call(w.owner, 'POST', `/api/v1/workspaces/${w.id}/rules`, { id: `${tag}-rule`, name: `${tag} rule`, when: { all: [{ field: 'path', op: 'eq', value: `/${tag}-secret-path` }] }, action: { type: 'log' } })).status, 200);
        await request(ctx.ports.proxy, { path: `/${tag}-visit`, headers: cfHeaders(w.host) });
    }
});
after(async () => {
    await ctx.close();
    await upstream.close();
});

test('route table: every route resolves, workspace paths are unique, handlers exist for each', async () => {
    assert.ok(TABLE.length > 100);
    for (const e of TABLE) {
        assert.ok(['public', 'account', 'workspace', 'platform', 'manage'].includes(e.level), e.key);
        if (e.level === 'workspace') {
            assert.ok(['viewer', 'editor', 'owner', 'platform'].includes(e.role), e.key);
            assert.equal(resolve(e.method, `/api/v1/workspaces/default${e.wsPath}`).entry, e);
            assert.equal(resolve(e.method, e.path).entry, e);
        }
        if (e.level === 'platform') assert.equal(resolve(e.method, `/api/v1/workspaces/default${e.path.replace(/^\/api(\/v1)?/, '')}`), null, `${e.key} must not be reachable under a workspace`);
    }
    assert.equal(resolve('GET', '/api/nope'), null);
    // The owner gets an answer (not "no such route") from every workspace route in a workspace.
    for (const e of TABLE.filter((x) => x.level === 'workspace' && x.key !== 'GET /api/events')) {
        const r = await admin(ctx, e.method, `/api/v1/workspaces/${A.id}${e.wsPath}`, e.method === 'POST' ? {} : undefined);
        assert.notEqual(r.json && r.json.code, 'notFound', `${e.key} has no handler`);
        assert.ok(r.status < 500, `${e.key} -> ${r.status} ${r.text.slice(0, 200)}`);
    }
});

test('role matrix: every workspace route x role x own/foreign workspace', async () => {
    const roles = ['viewer', 'editor', 'owner'];
    let checked = 0;
    for (const e of TABLE.filter((x) => x.level === 'workspace' && x.key !== 'GET /api/events')) {
        for (const role of roles) {
            const headers = A[role];
            // Own workspace: allowed at or above the route's role, 403 below it.
            const own = await call(headers, e.method, `/api/v1/workspaces/${A.id}${e.wsPath}`);
            if (roleAtLeast(role, e.role)) {
                assert.ok(![401, 403].includes(own.status) || (own.json && own.json.code !== 'forbidden' && own.status !== 401), `${role} must reach ${e.key}: ${own.status} ${own.text.slice(0, 120)}`);
                assert.notEqual(own.json && own.json.code, 'workspace.notFound', e.key);
            } else {
                assert.deepEqual([own.status, own.json.code], [403, 'forbidden'], `${role} must not reach ${e.key}`);
            }
            // Foreign workspace: always "no such workspace", never data.
            const foreign = await call(headers, e.method, `/api/v1/workspaces/${B.id}${e.wsPath}`);
            assert.deepEqual([foreign.status, foreign.json.code], [404, 'workspace.notFound'], `${role} of A on B: ${e.key}`);
            assert.equal(/beta|b\.test|203\.0\.113\.22/.test(foreign.text), false, `${e.key} leaked B's data`);
            // The legacy path (default workspace) is the platform owner's.
            const legacy = await call(headers, e.method, e.path);
            assert.equal(legacy.status, 403, `${role} on legacy ${e.key}`);
            checked += 3;
        }
        // No membership, a workspace id that does not exist, an invalid id, and nobody at all.
        for (const [who, id, want] of [[outsider, A.id, 404], [A.owner, 'ws_' + '0'.repeat(20), 404], [A.owner, '..%2F..', 404], [A.owner, 'default', 404], [null, A.id, 401]]) {
            const r = await call(who, e.method, `/api/v1/workspaces/${id}${e.wsPath}`);
            assert.equal(r.status, e.method === 'POST' && want === 401 ? 401 : want, `${e.key} with ${id}: ${r.status}`);
            assert.equal(/alfa|a\.test|203\.0\.113\.11|default\.test/.test(r.text), false, `${e.key} leaked data`);
            checked++;
        }
    }
    assert.ok(checked > 700, `only ${checked} checks ran`);
    // Platform routes: nobody but the platform owner, and only on the legacy path.
    for (const e of TABLE.filter((x) => x.level === 'platform')) {
        for (const role of roles) assert.equal((await call(A[role], e.method, e.path)).status, 403, `${role} reached ${e.key}`);
        assert.equal((await call(outsider, e.method, e.path)).status, 403);
        assert.equal((await call(null, e.method, e.path)).status, 401);
    }
});

test('management routes: who may do what; nothing about other workspaces in any answer', async () => {
    const platformOnly = TABLE.filter((e) => e.level === 'manage' && e.role === 'platform');
    assert.ok(platformOnly.length >= 9);
    for (const e of platformOnly) {
        const p = e.path.replace('{id}', A.id);
        for (const who of [A.owner, A.editor, A.viewer, outsider]) {
            const r = await call(who, e.method, p, { id: 'owner', username: 'x', name: 'x', status: 'disabled', password: 'x' });
            assert.ok(r.status === 403 || r.status === 404, `${e.key}: ${r.status}`);
            assert.equal(/beta|b\.test|nobody\.here/.test(r.text), false, `${e.key} leaked`);
        }
        assert.equal((await call(null, e.method, p)).status, 401);
    }
    // A user's list of workspaces is exactly their own.
    const mine = (await call(A.editor, 'GET', '/api/v1/workspaces')).json.workspaces;
    assert.deepEqual(mine.map((w) => [w.id, w.name, w.role]), [[A.id, 'Alfa', 'editor']]);
    assert.equal('portAllowlist' in mine[0], false);
    assert.equal('members' in mine[0], false);
    assert.deepEqual((await call(outsider, 'GET', '/api/v1/workspaces')).json.workspaces, []);
    const all = (await admin(ctx, 'GET', '/api/v1/workspaces')).json.workspaces;
    assert.deepEqual(all.map((w) => w.name).sort(), ['Alfa', 'Beta', 'Default']);
    // Workspace detail and members: members of that workspace only.
    assert.equal((await call(A.viewer, 'GET', `/api/v1/workspaces/${A.id}`)).json.workspace.role, 'viewer');
    assert.equal((await call(A.viewer, 'GET', `/api/v1/workspaces/${B.id}`)).status, 404);
    assert.equal((await call(A.editor, 'GET', `/api/v1/workspaces/${A.id}/members`)).status, 403);
    const members = (await call(A.owner, 'GET', `/api/v1/workspaces/${A.id}/members`)).json.members;
    assert.deepEqual(members.map((m) => `${m.username}:${m.role}`).sort(), ['alfa.editor:editor', 'alfa.owner:owner', 'alfa.viewer:viewer']);
    assert.equal(JSON.stringify(members).includes('passwordHash'), false);
    assert.equal((await call(A.owner, 'GET', `/api/v1/workspaces/${B.id}/members`)).status, 404);
    // A workspace owner changes roles in their own workspace only.
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${A.id}/members/set`, { username: 'alfa.viewer', role: 'editor' })).status, 200);
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${A.id}/members/set`, { username: 'alfa.viewer', role: 'viewer' })).status, 200);
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${A.id}/members/set`, { username: 'alfa.viewer', role: 'platform' })).status, 400);
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${B.id}/members/set`, { username: 'alfa.viewer', role: 'owner' })).status, 404);
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${A.id}/members/set`, { username: 'admin', role: 'viewer' })).status, 404, 'the owner account cannot be given a role');
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${A.id}/members/set`, { username: 'no.such.user', role: 'viewer' })).status, 404);
    // The default workspace takes editors and viewers, never a second owner (v3.2.1);
    // a workspace owner elsewhere cannot add anyone to it.
    const asOwner = await admin(ctx, 'POST', '/api/v1/workspaces/default/members/set', { username: 'alfa.viewer', role: 'owner' });
    assert.deepEqual([asOwner.status, asOwner.json.code], [409, 'workspace.default.role']);
    assert.equal((await call(A.owner, 'POST', '/api/v1/workspaces/default/members/set', { username: 'alfa.viewer', role: 'viewer' })).status, 404);
    assert.equal((await admin(ctx, 'POST', '/api/v1/workspaces/default/members/set', { username: 'alfa.viewer', role: 'viewer' })).status, 200);
    assert.equal((await admin(ctx, 'POST', '/api/v1/workspaces/default/members/remove', { username: 'alfa.viewer' })).status, 200);
    // Tokens cannot call management or account routes.
    const tok = (await call(A.owner, 'POST', `/api/v1/workspaces/${A.id}/tokens`, { name: 'm', scopes: ['admin'], role: 'owner' })).json.token;
    for (const p of ['/api/v1/me', '/api/v1/workspaces', `/api/v1/workspaces/${A.id}`, `/api/v1/workspaces/${A.id}/members`, `/api/v1/workspaces/${A.id}/admin-access`, '/api/v1/users']) {
        const r = await request(dash, { path: p, headers: { authorization: `Bearer ${tok}` } });
        assert.ok([401, 403].includes(r.status), `${p}: ${r.status}`);
    }
});

test('the platform owner cannot be deleted, disabled, reset or demoted through the API', async () => {
    for (const [p, body, status] of [
        ['/api/v1/users/delete', { id: 'owner' }, 409],
        ['/api/v1/users/status', { id: 'owner', status: 'disabled' }, 409],
        ['/api/v1/users/reset-password', { id: 'owner', password: 'Brand-new-password-99' }, 409],
        ['/api/v1/workspaces/default/delete', {}, 409],
        ['/api/v1/workspaces/default/update', { status: 'suspended' }, 409],
    ]) {
        const r = await admin(ctx, 'POST', p, body);
        assert.equal(r.status, status, `${p}: ${r.text}`);
    }
    assert.equal((await admin(ctx, 'GET', '/api/v1/me')).json.isPlatformAdmin, true);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username: 'admin', password: 'Another-strong-pass-1' })).json.code, 'user.username.reserved');
    assert.equal(ctx.app.registry.listUsers().filter((u) => u.isPlatformAdmin).length, 1);
});

test('decision 2: members cannot create or delete routes or move a target; the platform owner can', async () => {
    const base = `/api/v1/workspaces/${A.id}`;
    for (const who of [A.owner, A.editor]) {
        assert.equal((await call(who, 'POST', `${base}/vhosts/add`, { domain: 'new.a.test', port: 3000 })).status, 403);
        assert.equal((await call(who, 'POST', `${base}/vhosts/delete`, { domain: 'a.test' })).status, 403);
        for (const body of [{ upstreams: [`127.0.0.1:${upstream.port}`] }, { balance: 'least-connections' }, { priority: 'critical' }, { maxConcurrent: 5 }, { canary: null }, { maxSocketsPerUpstream: 9 }]) {
            const r = await call(who, 'POST', `${base}/routes/upstreams`, { domain: 'a.test', ...body });
            assert.deepEqual([r.status, r.json.code], [403, 'vhost.upstreams.forbidden'], JSON.stringify(body));
        }
        assert.equal((await call(who, 'POST', `${base}/routes/canary`, { domain: 'a.test', action: 'abort' })).status, 403);
        // What is inside the route is theirs to change.
        const ok = await call(who, 'POST', `${base}/routes/options`, { domain: 'a.test', options: { maxBodyBytes: 1024, frameOptions: 'SAMEORIGIN', maintenance: false } });
        assert.equal(ok.status, 200, ok.text);
        assert.equal((await call(who, 'POST', `${base}/routes/upstreams`, { domain: 'a.test', compress: true })).status, 200);
        // Not through the options endpoint either.
        for (const options of [{ upstreams: ['127.0.0.1:1'] }, { priority: 'critical' }, { port: 1 }, { nope: 1 }]) {
            assert.equal((await call(who, 'POST', `${base}/routes/options`, { domain: 'a.test', options })).status, 400, JSON.stringify(options));
        }
        // Nor through a config document.
        const doc = (await call(A.owner, 'GET', `${base}/config/export`)).json;
        for (const vhosts of [{ ...doc.vhosts, 'stolen.test': '3000' }, {}, { 'a.test': '1' }, { 'a.test': { ...(typeof doc.vhosts['a.test'] === 'object' ? doc.vhosts['a.test'] : { port: doc.vhosts['a.test'] }), upstreams: ['127.0.0.1:1'] } }]) {
            const r = await call(A.owner, 'POST', `${base}/config/apply`, { doc: { ...doc, vhosts } });
            assert.deepEqual([r.status, r.json.code], [403, 'ascode.routes.forbidden'], JSON.stringify(vhosts));
        }
    }
    assert.equal(ctx.app.workspaces.ownerOf('a.test'), A.id);
    // Maintenance switch of a member keeps the target.
    assert.equal((await call(A.editor, 'POST', `${base}/routes/options`, { domain: 'a.test', options: { maintenance: true } })).status, 200);
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 503);
    assert.equal((await call(A.editor, 'POST', `${base}/routes/options`, { domain: 'a.test', options: { maintenance: null } })).status, 200);
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 200);
    // The platform owner assigns routes; a host is one workspace's.
    assert.equal((await admin(ctx, 'POST', `${base}/vhosts/add`, { domain: 'b.test', port: 3000 })).json.code, 'vhost.taken');
    assert.equal((await admin(ctx, 'POST', `${base}/vhosts/add`, { domain: 'default.test', port: 3000 })).json.code, 'vhost.taken');
    assert.equal((await admin(ctx, 'POST', '/api/vhosts/add', { domain: 'a.test', port: 3000 })).json.code, 'vhost.taken');
    assert.equal((await admin(ctx, 'POST', `${base}/vhosts/add`, { domain: 'two.a.test', port: upstream.port })).status, 200);
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('two.a.test') })).status, 200);
    assert.equal((await admin(ctx, 'POST', `${base}/vhosts/delete`, { domain: 'two.a.test' })).status, 200);
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('two.a.test') })).status, 404);
    // The hidden flag lets editors change targets (not routes or domains).
    await admin(ctx, 'POST', '/api/config', { workspaces: { usersMayEditUpstreams: true } });
    assert.equal((await call(A.editor, 'POST', `${base}/routes/upstreams`, { domain: 'a.test', maxConcurrent: 7 })).status, 200);
    assert.equal(A.rt.vhosts.get('a.test').options.maxConcurrent, 7);
    assert.equal((await call(A.editor, 'POST', `${base}/vhosts/add`, { domain: 'x.a.test', port: 3000 })).status, 403);
    assert.equal((await call(A.viewer, 'POST', `${base}/routes/upstreams`, { domain: 'a.test', balance: 'round-robin' })).status, 403);
    await admin(ctx, 'POST', '/api/config', { workspaces: { usersMayEditUpstreams: false } });
});

test('workspace data through the scoped API is the workspace own data', async () => {
    const a = `/api/v1/workspaces/${A.id}`;
    const bans = (await call(A.viewer, 'GET', `${a}/bans`)).json;
    assert.equal(bans.some((e) => e.target === '203.0.113.11' && e.reason === 'alfa-ban-reason'), true);
    assert.equal(JSON.stringify(bans).includes('203.0.113.22'), false);
    // A platform (global) ban is listed read-only: target and expiry only.
    await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.99', reason: 'platform-private-reason' });
    const withGlobal = (await call(A.viewer, 'GET', `${a}/bans`)).json;
    assert.deepEqual(withGlobal.find((e) => e.target === '203.0.113.99'), { target: '203.0.113.99', expiresAt: null, global: true });
    assert.equal(JSON.stringify(withGlobal).includes('platform-private-reason'), false);
    assert.equal((await call(A.owner, 'POST', `${a}/bans/remove`, { target: '203.0.113.99' })).status, 404, 'a workspace removed a global ban');
    await admin(ctx, 'POST', '/api/bans/remove', { target: '203.0.113.99' });

    const rules = (await call(A.viewer, 'GET', `${a}/rules`)).json;
    assert.deepEqual(rules.rules.map((r) => r.id), ['alfa-rule']);
    assert.deepEqual(rules.builtins, []);
    const summary = (await call(A.viewer, 'GET', `${a}/summary`)).json;
    assert.deepEqual(Object.keys(summary.vhosts), ['a.test']);
    for (const k of ['uptime', 'cpus']) assert.equal(k in summary, false, `summary.${k} is a platform fact`);
    for (const k of ['memory', 'loadAvg']) assert.equal(k in summary.live, false, `live.${k} is a platform fact`);
    assert.equal(summary.live.workers, null);
    assert.equal(JSON.stringify(summary).includes('dashboardPasswordHash'), false);
    assert.equal(/beta|b\.test|default\.test/.test(JSON.stringify(summary)), false);
    const decisions = (await call(A.viewer, 'GET', `${a}/decisions`)).json;
    assert.ok(decisions.length > 0);
    assert.deepEqual([...new Set(decisions.map((d) => d.host))].filter((h) => h !== 'a.test' && h !== 'two.a.test'), [], 'decisions of another workspace');
    const sessions = (await call(A.viewer, 'GET', `${a}/sessions/list`)).json;
    assert.equal(sessions.total, 1);
    const logs = (await call(A.viewer, 'GET', `${a}/access-logs`)).json.join('\n');
    assert.match(logs, /a\.test\/alfa-visit/);
    assert.equal(/b\.test|default\.test/.test(logs), false);
    // Mixed ids: A's URL with B's object ids finds nothing.
    assert.equal((await call(A.owner, 'POST', `${a}/rules/delete`, { id: 'beta-rule' })).status, 404);
    assert.equal((await call(A.owner, 'POST', `${a}/bans/remove`, { target: '203.0.113.22' })).status, 404);
    assert.equal((await call(A.owner, 'POST', `${a}/cache/purge`, { domain: 'b.test' })).status, 404);
    assert.equal((await call(A.owner, 'POST', `${a}/routes/options`, { domain: 'b.test', options: { maintenance: true } })).status, 404);
    assert.equal((await call(A.owner, 'POST', `${a}/cloudflare/dns/sync`, { domain: 'b.test' })).status, 404);
    const bDecision = B.rt.decisions.recent({ limit: 1 })[0].id;
    assert.equal((await call(A.owner, 'GET', `${a}/decision?id=${bDecision}`)).status, 404);
    const whatIf = (await call(A.viewer, 'POST', `${a}/decisions/test`, { ip: '198.51.100.1', host: 'b.test', url: '/' })).json;
    assert.deepEqual([whatIf.action, whatIf.reason], ['reject', 'host.unknown']);
    assert.equal((await call(A.editor, 'POST', `${a}/rules`, { id: 'reach', name: 'r', scope: { hosts: ['b.test'] }, when: { all: [{ field: 'path', op: 'eq', value: '/' }] }, action: { type: 'log' } })).json.code, 'rule.scope.foreign');
    // Built-in packs belong to the platform.
    assert.equal((await call(A.owner, 'POST', `${a}/rules/toggle`, { id: 'builtin:waf', enabled: false })).status, 409);
    assert.equal(ctx.app.getConfig().wafMode, 'block');
    // Settings: an editor changes the day-to-day keys only; unknown and platform keys are refused.
    assert.equal((await call(A.editor, 'POST', `${a}/config`, { ipWhitelist: ['198.51.100.200'] })).status, 200);
    assert.equal((await call(A.editor, 'POST', `${a}/config`, { rateLimit: { limit: 10, window: 60000 } })).status, 403);
    assert.equal((await call(A.owner, 'POST', `${a}/config`, { rateLimit: { limit: 10, window: 60000 } })).status, 200);
    for (const patch of [{ maintenanceMode: true }, { requireCloudflare: false }, { multiUser: { enabled: false } }, { dashboardHost: '0.0.0.0' }, { plugins: { enabled: true } }, { __proto__: { x: 1 }, wafMode: 'off' }]) {
        assert.equal((await call(A.owner, 'POST', `${a}/config`, patch)).status, 400, JSON.stringify(patch));
    }
    assert.equal(ctx.app.getConfig().maintenanceMode, false);
    assert.deepEqual(ctx.app.getConfig().ipWhitelist, [], 'a workspace whitelist entry reached the platform list');
    // Scoped Prometheus text.
    const prom = (await call(A.viewer, 'GET', `${a}/metrics/prometheus`)).text;
    assert.match(prom, /dasii_workspace_requests_total \d+/);
    assert.equal(/workspace=|b\.test|a\.test/.test(prom), false);
});

test('tokens: scoped to one workspace and to a role', async () => {
    const a = `/api/v1/workspaces/${A.id}`;
    const b = `/api/v1/workspaces/${B.id}`;
    const mk = async (w, body) => (await call(w.owner, 'POST', `/api/v1/workspaces/${w.id}/tokens`, body)).json.token;
    const viewerTok = await mk(A, { name: 'ro', scopes: ['read', 'bans:write'], role: 'viewer' });
    const editorTok = await mk(A, { name: 'rw', scopes: ['read', 'bans:write'], role: 'editor' });
    const bearer = (tok, method, p, body) => request(dash, { method, path: p, headers: { authorization: `Bearer ${tok}` }, body });
    assert.equal((await bearer(viewerTok, 'GET', `${a}/bans`)).status, 200);
    // The role caps the token whatever its scopes say.
    assert.equal((await bearer(viewerTok, 'POST', `${a}/bans/add`, { target: '203.0.113.50' })).status, 403);
    assert.equal((await bearer(editorTok, 'POST', `${a}/bans/add`, { target: '203.0.113.50' })).status, 200);
    // The scope still applies.
    assert.equal((await bearer(editorTok, 'POST', `${a}/rules`, { id: 'x', name: 'x', when: { all: [{ field: 'path', op: 'eq', value: '/x' }] }, action: { type: 'log' } })).status, 403);
    assert.equal((await bearer(editorTok, 'GET', `${a}/tokens`)).status, 403);
    assert.equal((await bearer(editorTok, 'POST', `${a}/vhosts/add`, { domain: 'tok.a.test', port: 1 })).status, 403);
    // Not on another workspace, the default workspace, the legacy paths or platform routes.
    for (const p of [`${b}/bans`, '/api/v1/workspaces/default/bans', '/api/bans', '/api/summary', '/api/v1/plugins', '/api/logs']) {
        const r = await bearer(editorTok, 'GET', p);
        assert.ok([401, 404].includes(r.status), `${p}: ${r.status}`);
        assert.equal(/beta|b\.test|default\.test/.test(r.text), false);
    }
    // A platform token is not a workspace token.
    const platformTok = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'platform', scopes: ['admin'] })).json.token;
    assert.equal((await bearer(platformTok, 'GET', '/api/bans')).status, 200);
    assert.equal((await bearer(platformTok, 'GET', `${a}/bans`)).status, 401);
    // Listing shows the role and never the secret; an unknown role is refused; default role is viewer.
    const list = (await call(A.owner, 'GET', `${a}/tokens`)).json.tokens;
    assert.deepEqual(list.filter((x) => x.name === 'ro' || x.name === 'rw').map((x) => x.role).sort(), ['editor', 'viewer']);
    // The whole secret part: it is base64url and may contain "_", so split('_') could
    // yield an empty or short fragment that matches anything.
    const viewerSecret = /^dsp_[a-f0-9]{12}_([A-Za-z0-9_-]{43})$/.exec(viewerTok)[1];
    assert.equal(JSON.stringify(list).includes(viewerSecret), false);
    assert.equal((await call(A.owner, 'POST', `${a}/tokens`, { name: 'bad', scopes: ['read'], role: 'platform' })).status, 400);
    const implicit = await mk(A, { name: 'implicit', scopes: ['read', 'bans:write'] });
    assert.equal((await bearer(implicit, 'POST', `${a}/bans/add`, { target: '203.0.113.51' })).status, 403);
    // Expired and revoked tokens stop working.
    const id = list.find((x) => x.name === 'rw').id;
    assert.equal((await call(A.owner, 'POST', `${a}/tokens/revoke`, { id })).status, 200);
    assert.equal((await bearer(editorTok, 'GET', `${a}/bans`)).status, 401);
    assert.equal((await call(A.owner, 'POST', `${b}/tokens/revoke`, { id: 'whatever' })).status, 404);
});

test('account creation and reset: one-time password, forced change, nothing kept in logs, audit or answers', async () => {
    await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: true, forcePasswordChange: true } });
    const first = 'Gen3rated-Once-pw-AbCd';
    const second = 'Reset-Again-pw-XyZ-9876';
    const own = 'My-very-own-password-2026';
    // Validation of the user name and the password strength happens on the server.
    for (const [username, password, code] of [['ab', first, 'user.username.invalid'], ['Has Space', first, 'user.username.invalid'], ['root', first, 'user.username.reserved'], ['alfa.owner', first, 'user.username.taken'], ['ALFA.OWNER', first, 'user.username.taken'], ['fresh.user', 'short', 'password.weak'], ['fresh.user', 'aaaaaaaaaaaaaaaa', 'password.weak']]) {
        const r = await admin(ctx, 'POST', '/api/v1/users', { username, password });
        assert.deepEqual([r.status, r.json.code], [400, code], `${username}`);
    }
    assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username: 'fresh.user', password: first, workspaceId: 'default', role: 'owner' })).status, 409);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username: 'fresh.user', password: first, workspaceId: A.id, role: 'boss' })).status, 400);
    assert.equal(ctx.app.registry.findUser('fresh.user'), null, 'a refused request left a user behind');
    assert.deepEqual((await admin(ctx, 'GET', '/api/v1/users/check?username=fresh.user')).json, { ok: true });
    assert.equal((await admin(ctx, 'GET', '/api/v1/users/check?username=root')).json.code, 'user.username.reserved');

    const created = await admin(ctx, 'POST', '/api/v1/users', { username: 'fresh.user', password: first, workspaceId: A.id, role: 'viewer' });
    assert.equal(created.status, 200);
    assert.equal(created.headers['cache-control'], 'no-store');
    assert.equal(created.text.includes(first), false, 'the password came back');
    assert.deepEqual(Object.keys(created.json.user).sort(), ['avatarUrl', 'createdAt', 'id', 'isPlatformAdmin', 'mustChangePassword', 'status', 'twoFactor', 'username']);
    const id = created.json.user.id;

    // First login: must change the password before anything else.
    const res = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: first } });
    assert.equal(res.json.mustChangePassword, true);
    let h = { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
    assert.deepEqual([(await call(h, 'GET', `/api/v1/workspaces/${A.id}/bans`)).status, (await call(h, 'GET', '/api/v1/workspaces')).status], [403, 403]);
    const ch = await call(h, 'POST', '/api/password', { currentPassword: first, newPassword: own });
    assert.equal(ch.status, 200);
    h = { cookie: String(ch.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': ch.json.csrfToken };
    assert.equal((await call(h, 'GET', `/api/v1/workspaces/${A.id}/bans`)).status, 200);

    // Sessions: listed without tokens; "log out everywhere" ends them all.
    const other = await signIn('fresh.user', own);
    const sessions = (await call(h, 'GET', '/api/v1/me/sessions')).json.sessions;
    assert.equal(sessions.length, 2);
    assert.equal(sessions.filter((s) => s.current).length, 1);
    assert.deepEqual(Object.keys(sessions[0]).sort(), ['created', 'current', 'lastSeen']);
    assert.equal((await call(h, 'POST', '/api/v1/me/logout-all')).json.ended, 2);
    assert.equal((await call(other, 'GET', '/api/v1/me')).status, 401);
    assert.equal((await call(h, 'GET', '/api/v1/me')).status, 401);

    // Reset by the platform owner: old password and sessions die, change is forced again.
    const live = await signIn('fresh.user', own);
    const reset = await admin(ctx, 'POST', '/api/v1/users/reset-password', { id, password: second });
    assert.equal(reset.status, 200);
    assert.equal(reset.text.includes(second), false);
    assert.equal((await call(live, 'GET', '/api/v1/me')).status, 401, 'the session survived a password reset');
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: own } })).status, 401);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: second } })).json.mustChangePassword, true);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/reset-password', { id, password: 'weak' })).status, 400);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/reset-password', { id: '../../x', password: second })).status, 404);

    // Disable ends sessions and logins; enable brings the account back; delete removes it.
    const again = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: second } });
    const hh = { cookie: String(again.headers['set-cookie'][0]).split(';')[0] };
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/status', { id, status: 'disabled' })).status, 200);
    assert.equal((await call(hh, 'GET', '/api/session')).json.authenticated, false);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: second } })).status, 401);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/status', { id, status: 'nonsense' })).status, 400);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/status', { id, status: 'active' })).status, 200);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: second } })).status, 200);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/delete', { id })).status, 200);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'fresh.user', password: second } })).status, 401);

    // No password, in any form, anywhere it could have been written.
    await ctx.app.workspaces.get(A.id).audit.flush();
    const haystack = [
        JSON.stringify(ctx.app.log.recent()),
        JSON.stringify((await admin(ctx, 'GET', '/api/audit?limit=500')).json),
        JSON.stringify((await admin(ctx, 'GET', '/api/v1/platform/audit?limit=500')).json),
        JSON.stringify((await admin(ctx, 'GET', '/api/v1/users')).json),
        fs.readFileSync(path.join(ctx.dataDir, 'workspaces.json'), 'utf8'),
        fs.readFileSync(path.join(ctx.dataDir, 'users.json'), 'utf8'),
        fs.existsSync(path.join(ctx.dataDir, 'audit.log')) ? fs.readFileSync(path.join(ctx.dataDir, 'audit.log'), 'utf8') : '',
    ].join('\n');
    for (const secret of [first, second, own, ...secretsSeen]) assert.equal(haystack.includes(secret), false, 'a password was written somewhere');
    // The audit log does say what happened, and to whom.
    const audit = (await admin(ctx, 'GET', '/api/audit?limit=500')).json;
    for (const event of ['user.created', 'user.passwordReset', 'user.status', 'user.deleted', 'workspace.created']) assert.ok(audit.some((e) => e.event === event), event);
    assert.equal(audit.find((e) => e.event === 'user.created' && e.detail.username === 'fresh.user').detail.workspaceId, A.id);
    await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: true, forcePasswordChange: false } });
});

test('decision 1: every platform-owner access to a workspace is recorded where its owner sees it', async () => {
    const a = `/api/v1/workspaces/${A.id}`;
    const before = (await call(A.owner, 'GET', `${a}/admin-access?limit=500`)).json.entries.length;
    await admin(ctx, 'GET', `${a}/access-logs`);
    await admin(ctx, 'GET', `${a}/decisions?search=alfa&limit=5`);
    await admin(ctx, 'GET', `${a}/sessions/list?page=1`);
    await admin(ctx, 'POST', `${a}/bans/add`, { target: '203.0.113.60', reason: 'by admin' });
    const entries = (await call(A.owner, 'GET', `${a}/admin-access?limit=500`)).json.entries;
    assert.equal(entries.length, before + 4);
    const [ban, sessions, decisions, logs] = entries;
    assert.deepEqual([logs.event, logs.detail.actor, logs.detail.method, logs.detail.path], ['admin.access', 'admin', 'GET', '/access-logs']);
    assert.deepEqual([decisions.detail.path, decisions.detail.query], ['/decisions', '?search=alfa&limit=5']);
    assert.equal(sessions.detail.path, '/sessions/list');
    assert.deepEqual([ban.detail.method, ban.detail.path], ['POST', '/bans/add']);
    assert.match(logs.time, /^\d{4}-\d\d-\d\dT/);
    assert.ok(logs.ip);
    // Members' own requests, and the owner's requests on the default workspace, are not admin access.
    await call(A.owner, 'GET', `${a}/bans`);
    await admin(ctx, 'GET', '/api/bans');
    await admin(ctx, 'GET', '/api/v1/workspaces/default/bans');
    assert.equal((await call(A.owner, 'GET', `${a}/admin-access?limit=500`)).json.entries.length, before + 4);
    // Only the workspace owner (and the platform owner) may read the trail; nobody can change it.
    assert.equal((await call(A.editor, 'GET', `${a}/admin-access`)).status, 403);
    assert.equal((await call(B.owner, 'GET', `${a}/admin-access`)).status, 404);
    assert.equal(JSON.stringify((await call(B.owner, 'GET', `/api/v1/workspaces/${B.id}/admin-access`)).json).includes('/access-logs'), false);
    for (const method of ['POST', 'DELETE', 'PUT', 'PATCH']) {
        const r = await request(dash, { method, path: `${a}/admin-access`, headers: A.owner, body: {} });
        assert.ok([404, 405].includes(r.status), `${method} -> ${r.status}`);
    }
    for (const p of ['/admin-access/delete', '/admin-access/clear', '/admin-access/update']) assert.equal((await admin(ctx, 'POST', `${a}${p}`, {})).status, 404);
    // On disk it is an append-only file inside the workspace.
    await A.rt.adminAccess.flush();
    const file = fs.readFileSync(path.join(A.rt.ctx.dir, 'admin-access.log'), 'utf8').trim().split('\n');
    assert.ok(file.length >= 4);
    assert.equal(JSON.parse(file[file.length - 1]).detail.path, '/bans/add');
    // The platform audit page has them too, with the workspace.
    const platform = (await admin(ctx, 'GET', '/api/v1/platform/audit?limit=500')).json;
    assert.ok(platform.adminAccess.some((e) => e.workspace.id === A.id && e.detail.path === '/access-logs'));
    assert.ok(platform.audit.some((e) => e.event === 'admin.access' && e.detail.workspace === A.id));
    // The workspace's own audit log records the member's change with the user name.
    await call(A.editor, 'POST', `${a}/bans/add`, { target: '203.0.113.61', reason: 'by editor' });
    const own = (await call(A.owner, 'GET', `${a}/audit`)).json;
    assert.deepEqual([own[0].event, own[0].detail.user, own[0].detail.target], ['ban.created', 'alfa.editor', '203.0.113.61']);
    assert.equal(JSON.stringify((await admin(ctx, 'GET', '/api/audit?limit=500')).json).includes('by editor'), false);
});

test('SSE stream: only the workspace own events; ends when the role is taken away', async () => {
    const open = (headers, p) =>
        new Promise((resolve, reject) => {
            const req = http.request({ host: '127.0.0.1', port: dash, path: p, headers }, (res) => {
                let text = '';
                res.on('data', (c) => (text += c));
                resolve({ res, req, text: () => text, ended: new Promise((r) => res.on('end', r)) });
            });
            req.on('error', reject);
            req.end();
        });
    // Blocked requests in both workspaces show up in "recent blocks".
    await request(ctx.ports.proxy, { path: '/.env', headers: cfHeaders('a.test', { 'cf-connecting-ip': '198.51.100.71' }) });
    await request(ctx.ports.proxy, { path: '/.env', headers: cfHeaders('b.test', { 'cf-connecting-ip': '198.51.100.72' }) });
    const tmpUser = await makeUser('stream.viewer', A.id, 'viewer');
    const s = await open(tmpUser, `/api/v1/workspaces/${A.id}/events`);
    assert.equal(s.res.statusCode, 200);
    await new Promise((r) => setTimeout(r, 150));
    const first = s.text();
    assert.match(first, /event: summary/);
    assert.match(first, /198\.51\.100\.71/);
    assert.equal(/198\.51\.100\.72|b\.test|default\.test/.test(first), false, 'the stream carries another workspace');
    assert.equal(/"memory"|"loadAvg"/.test(first), false);
    // Foreign and anonymous streams never open.
    assert.equal((await call(tmpUser, 'GET', `/api/v1/workspaces/${B.id}/events`)).status, 404);
    assert.equal((await call(null, 'GET', `/api/v1/workspaces/${A.id}/events`)).status, 401);
    assert.equal((await call(tmpUser, 'GET', '/api/events')).status, 403);
    // Membership removed: the next push ends the stream.
    assert.equal((await admin(ctx, 'POST', `/api/v1/workspaces/${A.id}/members/remove`, { username: 'stream.viewer' })).status, 200);
    await Promise.race([s.ended, new Promise((_, rej) => setTimeout(() => rej(new Error('the stream stayed open after the role was removed')), 8000))]);
    s.req.destroy();
});

test('workspaces: quotas, suspension, deletion with a final export', async () => {
    const made = await admin(ctx, 'POST', '/api/v1/workspaces', { name: 'Gamma', quotas: { maxRoutes: 1 }, portAllowlist: ['3000-3010'] });
    const id = made.json.workspace.id;
    assert.match(id, /^ws_[a-f0-9]{20}$/);
    assert.deepEqual([made.json.workspace.slug, made.json.workspace.quotas.maxRoutes, made.json.workspace.portAllowlist], ['gamma', 1, ['3000-3010']]);
    const g = `/api/v1/workspaces/${id}`;
    for (const bad of [{ name: '' }, { name: 'x', quotas: { maxRoutes: -1 } }, { name: 'x', quotas: { bogus: 1 } }, { name: 'x', portAllowlist: ['99999'] }]) assert.equal((await admin(ctx, 'POST', '/api/v1/workspaces', bad)).status, 400, JSON.stringify(bad));
    assert.equal((await admin(ctx, 'POST', `${g}/vhosts/add`, { domain: 'g.test', port: 3001 })).status, 200);
    assert.equal((await admin(ctx, 'POST', `${g}/vhosts/add`, { domain: 'g2.test', port: 3002 })).json.code, 'workspace.quota');
    assert.equal((await admin(ctx, 'POST', `${g}/update`, { quotas: { maxRoutes: 3 } })).json.workspace.quotas.maxRoutes, 3);
    // Port outside the allowlist, or used by another workspace: a warning, not a refusal.
    const outside = await admin(ctx, 'POST', `${g}/vhosts/add`, { domain: 'g2.test', port: 4000 });
    assert.equal(outside.status, 200);
    assert.equal(outside.json.warning.code, 'port.outsideAllowlist');
    assert.deepEqual((await admin(ctx, 'POST', `${g}/update`, { portAllowlist: [] })).json.workspace.portAllowlist, []);
    const shared = await admin(ctx, 'POST', `${g}/vhosts/add`, { domain: 'g3.test', port: upstream.port });
    assert.equal(shared.status, 200);
    assert.equal(shared.json.warning.code, 'port.usedElsewhere');
    assert.equal(JSON.stringify(shared.json.warning).includes('a.test'), false, 'the warning names the other workspace');

    const member = await makeUser('gamma.owner', id, 'owner');
    assert.equal((await call(member, 'POST', `${g}/bans/add`, { target: '203.0.113.70' })).status, 200);
    // Suspended: members read, cannot write; traffic answers 503; the platform owner still manages.
    assert.equal((await admin(ctx, 'POST', `${g}/update`, { status: 'suspended' })).status, 200);
    assert.equal((await call(member, 'GET', `${g}/bans`)).status, 200);
    assert.deepEqual([(await call(member, 'POST', `${g}/bans/add`, { target: '203.0.113.71' })).status, (await call(member, 'POST', `${g}/bans/add`, { target: '203.0.113.71' })).json.code], [403, 'workspace.suspended']);
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('g.test') })).status, 503);
    assert.equal((await admin(ctx, 'POST', `${g}/bans/add`, { target: '203.0.113.72' })).status, 200);
    assert.equal((await admin(ctx, 'POST', `${g}/update`, { status: 'active' })).status, 200);

    // Export: encrypted, needs a real passphrase, opens only with it.
    assert.equal((await call(member, 'POST', `${g}/export`, { passphrase: 'short' })).status, 400);
    const exp = await call(member, 'POST', `${g}/export`, { passphrase: 'correct horse battery staple' });
    assert.equal(exp.status, 200);
    assert.equal(/203\.0\.113\.70|g\.test/.test(exp.json.export), false, 'the export is readable without the passphrase');
    const { unseal } = require('../src/workspaces/export');
    const doc = unseal(exp.json.export, 'correct horse battery staple');
    assert.deepEqual(Object.keys(doc.routes).sort(), ['g.test', 'g2.test', 'g3.test']);
    assert.ok(doc.bans.some((e) => e.target === '203.0.113.70'));
    assert.equal(JSON.stringify(doc).includes('a.test'), false);
    assert.throws(() => unseal(exp.json.export, 'wrong passphrase 12345'), (e) => e.code === 'export.decrypt');
    assert.equal((await call(A.owner, 'POST', `${g}/export`, { passphrase: 'correct horse battery staple' })).status, 404);

    // Deletion: refused while routes exist; with a passphrase the answer carries the final export.
    assert.equal((await call(member, 'POST', `${g}/delete`, {})).status, 403);
    assert.equal((await admin(ctx, 'POST', `${g}/delete`, {})).json.code, 'workspace.hasRoutes');
    for (const d of ['g.test', 'g2.test', 'g3.test']) await admin(ctx, 'POST', `${g}/vhosts/delete`, { domain: d });
    const dir = ctx.app.workspaces.get(id).ctx.dir;
    const del = await admin(ctx, 'POST', `${g}/delete`, { passphrase: 'correct horse battery staple' });
    assert.equal(del.status, 200);
    assert.ok(unseal(del.json.export, 'correct horse battery staple').bans.length >= 2);
    assert.equal(fs.existsSync(dir), false);
    assert.equal((await call(member, 'GET', `${g}/bans`)).status, 404);
    assert.deepEqual((await call(member, 'GET', '/api/v1/workspaces')).json.workspaces, []);
    assert.equal((await admin(ctx, 'GET', `${g}`)).status, 404);
});

test('OpenAPI and the route table describe the same API', () => {
    const { spawnSync } = require('child_process');
    const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'openapi-sync.js'), '--check'], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const text = fs.readFileSync(path.join(__dirname, '..', 'docs', 'openapi.yaml'), 'utf8');
    // Every path and method in the document is a route, and the other way round.
    const documented = new Set();
    let current = null;
    for (const line of text.split('\n')) {
        const p = /^ {2}(\/[^\s:]*):(.*)$/.exec(line);
        if (p) {
            current = p[1];
            for (const m of ['get', 'post']) if (new RegExp(`\\b${m}:`).test(p[2])) documented.add(`${m.toUpperCase()} ${current}`);
            continue;
        }
        const m = /^ {4}(get|post|put|delete|patch):/.exec(line);
        if (m && current) documented.add(`${m[1].toUpperCase()} ${current}`);
    }
    const expected = new Set();
    for (const e of TABLE) {
        expected.add(e.key);
        if (e.level === 'workspace') expected.add(`${e.method} /api/v1/workspaces/{id}${e.wsPath}`);
    }
    const apiDocs = [...documented].filter((k) => k.split(' ')[1].startsWith('/api/'));
    assert.deepEqual(apiDocs.filter((k) => !expected.has(k)), [], 'documented but not in the route table');
    assert.deepEqual([...expected].filter((k) => !documented.has(k)), [], 'in the route table but not documented');
    // x-routes carries the whole table with roles.
    const rows = text.split('\n').filter((l) => l.startsWith('  - { method: '));
    assert.equal(rows.length, TABLE.length);
    for (const e of TABLE) assert.ok(rows.some((l) => l.includes(`method: ${e.method}, path: '${e.path}', level: ${e.level}, role: ${e.role || 'none'}`)), e.key);
});

test('workspace config documents: a token needs every scope the document touches', async () => {
    const a = `/api/v1/workspaces/${A.id}`;
    const tok = (await call(A.owner, 'POST', `${a}/tokens`, { name: 'cfg-only', scopes: ['read', 'config:write'], role: 'owner' })).json.token;
    const bearer = (method, p, body) => request(dash, { method, path: p, headers: { authorization: `Bearer ${tok}` }, body });
    const doc = (await call(A.owner, 'GET', `${a}/config/export`)).json;
    assert.equal(doc.dasiiproxy, 'workspace-config');
    assert.equal('secrets' in doc.settings, false);
    // Settings alone are fine for config:write; rules, routes and sensitive settings are not.
    assert.equal((await bearer('POST', `${a}/config/apply`, { doc: { dasiiproxy: 'workspace-config', settings: { enableAccessLogs: true } } })).status, 200);
    for (const part of [{ rules: { rules: [] } }, { vhosts: doc.vhosts }, { settings: { webhooks: [] } }, { settings: { notifications: {} } }, { settings: { ipWhitelist: [] } }]) {
        const r = await bearer('POST', `${a}/config/apply`, { doc: { dasiiproxy: 'workspace-config', ...part } });
        assert.deepEqual([r.status, r.json.code], [403, 'tokens.scope'], JSON.stringify(part));
    }
    assert.deepEqual(A.rt.ruleStore.get().rules.map((r) => r.id), ['alfa-rule'], 'a refused document changed the rules');
    // A token without the admin scope gets channel and webhook URLs redacted in the export.
    await call(A.owner, 'POST', `${a}/config`, { webhooks: [{ id: 'h', url: 'https://hooks.example.test/secret-path-token' }] });
    assert.equal((await bearer('GET', `${a}/config/export`)).text.includes('secret-path-token'), false);
    assert.equal((await call(A.owner, 'GET', `${a}/config/export`)).text.includes('secret-path-token'), true);
    await call(A.owner, 'POST', `${a}/config`, { webhooks: [] });
    // Round trip by the owner: validate, dry run, apply.
    const full = (await call(A.owner, 'GET', `${a}/config/export`)).json;
    assert.deepEqual((await call(A.owner, 'POST', `${a}/config/validate`, { doc: full })).json, { ok: true, errors: [] });
    assert.equal((await call(A.owner, 'POST', `${a}/config/validate`, { doc: { ...full, settings: { nope: 1 } } })).json.ok, false);
    assert.equal((await call(A.owner, 'POST', `${a}/config/validate`, { doc: { dasiiproxy: 'config' } })).json.ok, false);
    assert.equal((await call(A.owner, 'POST', `${a}/config/apply`, { doc: full, dryRun: true })).json.dryRun, true);
    assert.equal((await call(A.owner, 'POST', `${a}/config/apply`, { doc: full })).status, 200);
});

// Profile pictures are links the browser loads (nothing stored or fetched
// here): https only, own picture only, shown to its owner.
test('profile picture: an https link of one\'s own, validated, audited, never another user\'s', async () => {
    const { avatarUrlProblem } = require('../src/workspaces/registry');
    for (const ok of ['', 'https://example.com/me.png', 'https://cdn.example.com/a/b.jpg?size=64#x']) assert.equal(avatarUrlProblem(ok), null, ok);
    for (const bad of ['http://example.com/me.png', 'javascript:alert(1)', 'data:image/png;base64,AAAA', 'https://user:pw@example.com/a.png', 'https://exa mple.com/a.png', 'https://example.com/a.png\n', 'file:///etc/passwd', '//example.com/a.png', 'https://' + 'a'.repeat(520) + '.com', 42, {}]) {
        assert.equal(avatarUrlProblem(bad), 'user.avatar', String(bad));
    }
    const url = 'https://images.example.com/alfa-owner.png';
    const set = await call(A.owner, 'POST', '/api/v1/me/avatar', { url });
    assert.equal(set.status, 200, set.text);
    assert.equal(set.json.avatarUrl, url);
    assert.equal((await call(A.owner, 'GET', '/api/v1/me')).json.avatarUrl, url);
    // Another user is not changed, and does not see it in their own answer.
    assert.equal((await call(A.viewer, 'GET', '/api/v1/me')).json.avatarUrl, null);
    for (const bad of [{ url: 'http://images.example.com/x.png' }, { url: 'javascript:alert(1)' }, {}]) {
        const r = await call(A.owner, 'POST', '/api/v1/me/avatar', bad);
        assert.deepEqual([r.status, r.json.code], [400, 'user.avatar'], JSON.stringify(bad));
    }
    assert.equal((await call(A.owner, 'GET', '/api/v1/me')).json.avatarUrl, url, 'a refused link keeps the old one');
    // The platform owner has one too; a token cannot use the account route.
    const own = await admin(ctx, 'POST', '/api/v1/me/avatar', { url: 'https://images.example.com/owner.png' });
    assert.equal(own.status, 200, own.text);
    // Removing it.
    const cleared = await call(A.owner, 'POST', '/api/v1/me/avatar', { url: '' });
    assert.equal(cleared.json.avatarUrl, null);
    // Audited, without the link itself.
    const audit = (await admin(ctx, 'GET', '/api/v1/platform/audit?limit=500')).json.audit;
    const entries = audit.filter((e) => e.event === 'user.avatarChanged');
    assert.ok(entries.length >= 2, JSON.stringify(audit.slice(0, 3)));
    assert.equal(JSON.stringify(entries).includes('images.example.com'), false, 'the audit does not keep the link');
});
