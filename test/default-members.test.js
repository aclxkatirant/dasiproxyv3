'use strict';

// v3.2.1: extra users in the default workspace (multi-user mode). The
// platform owner may add editors and viewers to the default workspace; the
// owner stays its only owner. test/leak.test.js walks every endpoint for
// these users; this file covers the account life cycle, the CLI, the stored
// file and mode off.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const cmds = require('../src/cli/commands');
const { createRegistry } = require('../src/workspaces/registry');
const { startApp, startUpstream, request, admin, makeDataDir } = require('./helpers');

let ctx;
let upstream;
let dash;
const call = (headers, method, p, body) => request(dash, { method, path: p, headers: headers || {}, body: method === 'POST' ? body || {} : undefined });
const quiet = { info() {}, warn() {}, error() {}, debug() {} };

before(async () => {
    upstream = await startUpstream();
    ctx = await startApp({ vhosts: () => ({ 'own.test': String(upstream.port) }), config: { multiUser: { enabled: true } } });
    dash = ctx.ports.dashboard;
});
after(async () => {
    await ctx.close();
    await upstream.close();
});

test('a new editor of the default workspace: one-time password, forced change, then the default workspace only', async () => {
    const first = 'Default-first-password-1';
    const own = 'Default-own-password-2026';
    const created = await admin(ctx, 'POST', '/api/v1/users', { username: 'helper.one', password: first, workspaceId: 'default', role: 'editor' });
    assert.equal(created.status, 200, created.text);
    assert.equal(created.text.includes(first), false, 'the password came back');
    assert.equal(created.json.user.mustChangePassword, true);

    const res = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'helper.one', password: first } });
    assert.equal(res.status, 200);
    assert.equal(res.json.mustChangePassword, true);
    let h = { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
    // Nothing but the password change until it is done.
    for (const p of ['/api/bans', '/api/v1/workspaces/default/bans', '/api/summary', '/api/v1/workspaces']) assert.equal((await call(h, 'GET', p)).status, 403, p);
    const ch = await call(h, 'POST', '/api/password', { currentPassword: first, newPassword: own });
    assert.equal(ch.status, 200, ch.text);
    h = { cookie: String(ch.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': ch.json.csrfToken };

    const me = (await call(h, 'GET', '/api/v1/me')).json;
    assert.deepEqual(me.workspaces.map((w) => [w.id, w.role]), [['default', 'editor']]);
    assert.equal((await call(h, 'GET', '/api/bans')).status, 200);
    assert.equal((await call(h, 'GET', '/api/v1/workspaces/default/vhosts')).json['own.test'] !== undefined, true);
    // The global ban list is the platform's; an editor of default changes its route options.
    assert.equal((await call(h, 'POST', '/api/v1/workspaces/default/bans/add', { target: '203.0.113.60' })).status, 403);
    assert.equal((await call(h, 'POST', '/api/v1/workspaces/default/routes/options', { domain: 'own.test', options: { compress: true } })).status, 200);
    // Owner-level and platform-level things are not theirs.
    for (const [m, p] of [['GET', '/api/audit'], ['GET', '/api/v1/tokens'], ['POST', '/api/v1/secrets'], ['GET', '/api/v1/workspaces/default/members'], ['GET', '/api/v1/users'], ['GET', '/api/v1/platform/audit'], ['POST', '/api/reload'], ['GET', '/api/logs'], ['POST', '/api/vhosts/add']]) {
        assert.equal((await call(h, m, p, { name: 'cfApiToken', value: 'x', domain: 'z.test', port: 1 })).status, 403, `${m} ${p}`);
    }
    assert.equal((await call(h, 'POST', '/api/v1/workspaces', { name: 'Mine' })).status, 403);

    // Disabled: the session ends and the login is refused; enabled again: back in.
    const id = created.json.user.id;
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/status', { id, status: 'disabled' })).status, 200);
    assert.equal((await call(h, 'GET', '/api/bans')).status, 401);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'helper.one', password: own } })).status, 401);
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/status', { id, status: 'active' })).status, 200);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'helper.one', password: own } })).status, 200);
});

test('Sahip is refused for the default workspace; the platform owner cannot be removed, demoted or disabled', async () => {
    const r = await admin(ctx, 'POST', '/api/v1/users', { username: 'would.be.owner', password: 'A-strong-password-1234', workspaceId: 'default', role: 'owner' });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'workspace.default.role');
    assert.match(r.json.error, /Düzenleyici ya da İzleyici/);
    assert.equal(ctx.app.registry.findUser('would.be.owner'), null);

    assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username: 'viewer.two', password: 'A-strong-password-1234', workspaceId: 'default', role: 'viewer' })).status, 200);
    const promote = await admin(ctx, 'POST', '/api/v1/workspaces/default/members/set', { username: 'viewer.two', role: 'owner' });
    assert.deepEqual([promote.status, promote.json.code], [409, 'workspace.default.role']);
    assert.equal((await admin(ctx, 'POST', '/api/v1/workspaces/default/members/set', { username: 'viewer.two', role: 'editor' })).status, 200);
    assert.equal(ctx.app.registry.roleOf(ctx.app.registry.findUser('viewer.two').id, 'default'), 'editor');

    for (const [p, body] of [
        ['/api/v1/workspaces/default/members/remove', { username: 'admin' }],
        ['/api/v1/users/status', { id: 'owner', status: 'disabled' }],
        ['/api/v1/users/delete', { id: 'owner' }],
        ['/api/v1/users/reset-password', { id: 'owner', password: 'A-strong-password-1234' }],
    ]) {
        const res = await admin(ctx, 'POST', p, body);
        assert.equal(res.status, 409, `${p} -> ${res.status}`);
    }
    // No role can be given to the owner account (it would be a demotion).
    assert.equal((await admin(ctx, 'POST', '/api/v1/workspaces/default/members/set', { username: 'admin', role: 'viewer' })).status, 404);
    assert.equal(ctx.app.registry.roleOf('owner', 'default'), 'platform');

    const list = (await admin(ctx, 'GET', '/api/v1/workspaces/default/members')).json;
    assert.deepEqual(list.roles, ['viewer', 'editor']);
    assert.deepEqual(list.members[0], { username: 'admin', role: 'owner', status: 'active', twoFactor: false, locked: true });
    assert.equal(list.members.filter((m) => m.locked).length, 1);
});

test('the stored file: editors and viewers of default are kept, an owner role there is dropped', () => {
    const dataDir = makeDataDir({});
    try {
        const reg = createRegistry({ dataDir, log: quiet });
        reg.load();
        const ed = reg.createUser({ username: 'stored.editor', passwordHash: 'h' });
        const vi = reg.createUser({ username: 'stored.viewer', passwordHash: 'h' });
        const ow = reg.createUser({ username: 'stored.owner', passwordHash: 'h' });
        reg.setMembership(ed.id, 'default', 'editor');
        reg.setMembership(vi.id, 'default', 'viewer');
        const file = path.join(dataDir, 'workspaces.json');
        const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
        doc.memberships.push({ userId: ow.id, workspaceId: 'default', role: 'owner' });
        fs.writeFileSync(file, JSON.stringify(doc));
        const again = createRegistry({ dataDir, log: quiet });
        again.load();
        assert.equal(again.roleOf(ed.id, 'default'), 'editor');
        assert.equal(again.roleOf(vi.id, 'default'), 'viewer');
        assert.equal(again.roleOf(ow.id, 'default'), null);
    } finally {
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

test('CLI: user create --workspace default --role editor|viewer; owner refused before an account is made', () => {
    const dataDir = makeDataDir({ vhosts: { 'own.test': '3000' } });
    try {
        const ed = cmds.userCreate(dataDir, 'cli.editor', { workspace: 'default', role: 'editor' });
        assert.deepEqual([ed.username, ed.workspace, ed.role], ['cli.editor', 'default', 'editor']);
        assert.match(ed.password, /^.{16,}$/);
        const vi = cmds.userCreate(dataDir, 'cli.viewer', { workspace: 'default' });
        assert.equal(vi.role, 'viewer');
        let codeSeen = null;
        try {
            cmds.userCreate(dataDir, 'cli.owner', { workspace: 'default', role: 'owner' });
        } catch (e) {
            codeSeen = e.code;
        }
        assert.equal(codeSeen, 'workspace.default.role');
        const reg = createRegistry({ dataDir, log: quiet });
        reg.load();
        assert.equal(reg.findUser('cli.owner'), null);
        assert.equal(reg.roleOf(reg.findUser('cli.editor').id, 'default'), 'editor');
        assert.equal(reg.findUser('cli.editor').mustChangePassword, true);
    } finally {
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

test('multi-user mode off: the default members endpoints are 404 and its extra users cannot sign in', async () => {
    assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username: 'off.viewer', password: 'Off-mode-password-1234', workspaceId: 'default', role: 'viewer' })).status, 200);
    assert.equal((await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: false } })).status, 200);
    try {
        for (const [m, p] of [['GET', '/api/v1/workspaces/default/members'], ['POST', '/api/v1/workspaces/default/members/set'], ['POST', '/api/v1/workspaces/default/members/remove'], ['GET', '/api/v1/workspaces/default/bans'], ['POST', '/api/v1/users']]) {
            const res = await admin(ctx, m, p, { username: 'off.viewer', role: 'viewer' });
            assert.equal(res.status, 404, `${m} ${p} -> ${res.status}`);
        }
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'off.viewer', password: 'Off-mode-password-1234' } })).status, 401);
    } finally {
        await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: true } });
    }
});
