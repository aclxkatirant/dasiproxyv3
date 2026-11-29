'use strict';

// Workspace model (W0): ids, repository layer, registry rules, accounts,
// migration from a v3.1 data directory, and the multi-user switch.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { isWorkspaceId, isUserId, newWorkspaceId, newUserId, DEFAULT_WORKSPACE, OWNER_USER } = require('../src/workspaces/ids');
const { createRepository, WorkspaceError, FILES } = require('../src/workspaces/repository');
const { createRegistry, RegistryError, roleAtLeast, DEFAULT_QUOTAS } = require('../src/workspaces/registry');
const { createAccounts, generatePassword, PASSWORD_ALPHABET, USER_MAX_FAILS, LOCK_MS } = require('../src/workspaces/accounts');
const { migrateWorkspaces } = require('../src/workspaces/migrate');
const { hashPasswordSync, verifyPassword } = require('../src/admin/password');
const { startApp, startUpstream, request, cfHeaders, login, admin, makeDataDir, TEST_PASSWORD } = require('./helpers');

const quiet = { info() {}, warn() {}, error() {} };
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-ws-'));
const code = (fn) => {
    try {
        fn();
    } catch (e) {
        return e.code;
    }
    return null;
};

test('ids: only generated ids are ids', () => {
    assert.match(newWorkspaceId(), /^ws_[a-f0-9]{20}$/);
    assert.match(newUserId(), /^u_[a-f0-9]{20}$/);
    assert.notEqual(newWorkspaceId(), newWorkspaceId());
    assert.equal(newWorkspaceId(() => Buffer.alloc(10, 0xab)), `ws_${'ab'.repeat(10)}`);
    assert.equal(isWorkspaceId(DEFAULT_WORKSPACE), true);
    assert.equal(isUserId(OWNER_USER), true);
    for (const bad of ['', 'ws_', 'ws_' + 'a'.repeat(19), 'ws_' + 'A'.repeat(20), 'ws_' + 'g'.repeat(20), '../default', 'default/..', 'ws_' + 'a'.repeat(20) + '/x', '.', '..', 'constructor', '__proto__', null, undefined, 42, {}, ['default']]) {
        assert.equal(isWorkspaceId(bad), false, `accepted ${JSON.stringify(bad)}`);
    }
});

test('repository: no path without a context, no context without a valid id', () => {
    const dataDir = tmp();
    const repo = createRepository({ dataDir });
    const id = newWorkspaceId();
    const ctx = repo.context(id);
    assert.equal(repo.file(ctx, 'routes'), path.join(dataDir, 'workspaces', id, 'vhosts.json'));
    assert.equal(repo.dir(ctx, 'logs'), path.join(dataDir, 'workspaces', id, 'logs'));
    // The default workspace is the data directory itself (the v3.1 layout).
    assert.equal(repo.file(repo.context('default'), 'routes'), path.join(path.resolve(dataDir), 'vhosts.json'));

    for (const bad of ['../../etc', '..', 'ws_../../x', `${id}/../${id}`, `${id}\\..`, 'ws_' + 'a'.repeat(20) + '\u0000', '', null, undefined, {}]) {
        assert.equal(code(() => repo.context(bad)), 'workspace.id', `context made for ${JSON.stringify(bad)}`);
    }
    // Missing or home-made contexts are refused by every function.
    const fake = { id, dir: path.join(dataDir, 'workspaces', id), isDefault: false };
    for (const c of [undefined, null, id, fake, Object.create(ctx)]) {
        for (const fn of [() => repo.file(c, 'routes'), () => repo.dir(c, 'logs'), () => repo.readJson(c, 'routes'), () => repo.writeJson(c, 'routes', {}), () => repo.ensure(c), () => repo.remove(c), () => repo.exists(c)]) {
            assert.equal(code(fn), 'workspace.context');
        }
    }
    // File names come from a fixed table, never from the caller.
    for (const name of ['../secrets.json', 'vhosts.json', 'constructor', '__proto__', 'toString', '', undefined]) {
        assert.equal(code(() => repo.file(ctx, name)), 'workspace.file', `file name ${name}`);
        assert.equal(code(() => repo.dir(ctx, name === undefined ? 'nope' : name)), 'workspace.file');
    }
    assert.throws(() => repo.context('nope'), WorkspaceError);
    // A context is frozen: it cannot be pointed somewhere else afterwards.
    assert.throws(() => {
        'use strict';
        ctx.dir = dataDir;
    });
    fs.rmSync(dataDir, { recursive: true, force: true });
});

test('repository: read, write, list and remove stay inside the workspace', () => {
    const dataDir = tmp();
    const repo = createRepository({ dataDir });
    const a = repo.context(newWorkspaceId());
    const b = repo.context(newWorkspaceId());
    assert.deepEqual(repo.readJson(a, 'routes', {}), {});
    repo.writeJson(a, 'routes', { 'a.test': '3000' });
    repo.writeJson(b, 'routes', { 'b.test': '3001' });
    assert.deepEqual(repo.readJson(a, 'routes'), { 'a.test': '3000' });
    assert.deepEqual(repo.readJson(b, 'routes'), { 'b.test': '3001' });
    if (process.platform !== 'win32') {
        assert.equal(fs.statSync(a.dir).mode & 0o777, 0o700);
        assert.equal(fs.statSync(repo.file(a, 'routes')).mode & 0o777, 0o600);
    }
    // Junk next to the workspace directories is not a workspace.
    fs.mkdirSync(path.join(dataDir, 'workspaces', 'not-an-id'));
    fs.writeFileSync(path.join(dataDir, 'workspaces', 'ws_file'), 'x');
    assert.deepEqual(repo.listIds().sort(), [a.id, b.id].sort());
    repo.remove(a);
    assert.equal(repo.exists(a), false);
    assert.equal(repo.exists(b), true);
    // The default workspace is the data directory: never removed.
    assert.equal(code(() => repo.remove(repo.context('default'))), 'workspace.default');
    assert.equal(fs.existsSync(dataDir), true);
    assert.ok(Object.isFrozen(FILES));
    fs.rmSync(dataDir, { recursive: true, force: true });
});

test('registry: the default workspace and the platform owner always exist and are protected', () => {
    const dataDir = tmp();
    let clock = 1000;
    const reg = createRegistry({ dataDir, log: quiet, now: () => clock });
    reg.load();
    assert.equal(reg.stored(), false);
    assert.deepEqual(reg.listWorkspaces().map((w) => w.id), ['default']);
    assert.deepEqual(reg.listUsers().map((u) => [u.id, u.username, u.isPlatformAdmin]), [['owner', 'admin', true]]);
    assert.equal(reg.roleOf('owner', 'default'), 'platform');

    // The owner cannot be deleted, disabled, demoted or given another password store.
    assert.equal(code(() => reg.removeUser('owner')), 'user.owner.protected');
    assert.equal(code(() => reg.setStatus('owner', 'disabled')), 'user.owner.protected');
    assert.equal(code(() => reg.setPassword('owner', 'x')), 'user.owner.protected');
    assert.equal(code(() => reg.setTotp('owner', null)), 'user.owner.protected');
    const ws = reg.createWorkspace({ name: 'Arkadas' });
    assert.equal(code(() => reg.setMembership('owner', ws.id, 'viewer')), 'user.owner.protected');
    assert.equal(reg.roleOf('owner', ws.id), 'platform');
    assert.equal(reg.credentials('owner'), null);

    // The default workspace cannot be deleted or suspended; extra members are editors or viewers.
    assert.equal(code(() => reg.removeWorkspace('default')), 'workspace.default');
    assert.equal(code(() => reg.updateWorkspace('default', { status: 'suspended' })), 'workspace.default');
    const u = reg.createUser({ username: 'Friend.One', passwordHash: 'h' });
    assert.equal(u.username, 'friend.one');
    assert.equal(u.mustChangePassword, true);
    assert.equal(u.isPlatformAdmin, false);
    assert.equal(code(() => reg.setMembership(u.id, 'default', 'owner')), 'workspace.default.role');
    assert.equal(reg.roleOf(u.id, 'default'), null);
    reg.setMembership(u.id, 'default', 'viewer');
    assert.equal(reg.roleOf(u.id, 'default'), 'viewer');
    reg.setMembership(u.id, 'default', 'editor');
    assert.equal(reg.roleOf(u.id, 'default'), 'editor');
    reg.removeMembership(u.id, 'default');
    assert.equal(reg.roleOf(u.id, 'default'), null);

    // Membership and roles.
    assert.equal(reg.roleOf(u.id, ws.id), null);
    reg.setMembership(u.id, ws.id, 'editor');
    assert.equal(reg.roleOf(u.id, ws.id), 'editor');
    assert.equal(code(() => reg.setMembership(u.id, ws.id, 'platform')), 'membership.role');
    assert.equal(code(() => reg.setMembership(u.id, 'ws_' + '0'.repeat(20), 'viewer')), 'workspace.notFound');
    reg.setStatus(u.id, 'disabled');
    assert.equal(reg.roleOf(u.id, ws.id), null, 'a disabled user has no role');
    reg.setStatus(u.id, 'active');
    assert.equal(roleAtLeast('editor', 'viewer'), true);
    assert.equal(roleAtLeast('viewer', 'editor'), false);
    assert.equal(roleAtLeast('platform', 'owner'), true);
    assert.equal(roleAtLeast(null, 'viewer'), false);
    assert.equal(roleAtLeast('owner', 'nonsense'), false);

    // Nothing public carries a hash or a TOTP secret.
    reg.setTotp(u.id, 'JBSWY3DPEHPK3PXP');
    const dump = JSON.stringify([reg.listUsers(), reg.getUser(u.id), reg.findUser('friend.one')]);
    assert.equal(dump.includes('passwordHash'), false);
    assert.equal(dump.includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(reg.getUser(u.id).twoFactor, true);

    // Persisted and read back; files have the expected shape and mode.
    clock = 2000;
    const again = createRegistry({ dataDir, log: quiet });
    again.load();
    assert.equal(again.stored(), true);
    assert.equal(again.roleOf(u.id, ws.id), 'editor');
    assert.equal(again.getWorkspace(ws.id).slug, 'arkadas');
    if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dataDir, 'users.json')).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(path.join(dataDir, 'workspaces.json'), 'utf8').includes('passwordHash'), false);

    // Removing a workspace or a user drops their memberships.
    again.removeWorkspace(ws.id);
    assert.deepEqual(again.membershipsOf(u.id), []);
    fs.rmSync(dataDir, { recursive: true, force: true });
});

test('registry: user names, quotas, limits and tampered files', () => {
    const dataDir = tmp();
    const reg = createRegistry({ dataDir, log: quiet });
    reg.load();
    for (const bad of ['ab', 'a'.repeat(33), 'has space', 'ünlü', 'semi;colon', 'slash/name', '../x', '', null, 42]) {
        assert.equal(code(() => reg.createUser({ username: bad, passwordHash: 'h' })), 'user.username.invalid', `accepted ${bad}`);
    }
    for (const reserved of ['admin', 'ADMIN', 'root', 'system', 'owner', 'platform', 'default']) {
        assert.equal(code(() => reg.createUser({ username: reserved, passwordHash: 'h' })), 'user.username.reserved');
    }
    reg.createUser({ username: 'ayse_k', passwordHash: 'h' });
    assert.equal(code(() => reg.createUser({ username: 'AYSE_K', passwordHash: 'h' })), 'user.username.taken');
    assert.equal(code(() => reg.createUser({ username: 'mehmet', passwordHash: '' })), 'user.password');
    assert.equal(reg.usernameProblem('mehmet'), null);

    assert.deepEqual(reg.createWorkspace({ name: 'A' }).quotas, { ...DEFAULT_QUOTAS });
    assert.equal(reg.createWorkspace({ name: 'B', quotas: { maxRoutes: 5 } }).quotas.maxRoutes, 5);
    for (const q of [{ maxRoutes: -1 }, { maxRoutes: 1.5 }, { maxRoutes: '5' }, { nope: 1 }, { __proto__: { x: 1 }, maxRules: 201 }, []]) {
        assert.equal(code(() => reg.createWorkspace({ name: 'C', quotas: q })), 'workspace.quotas');
    }
    for (const name of ['', '   ', 'x'.repeat(61), 'line\nbreak', null]) assert.equal(code(() => reg.createWorkspace({ name })), 'workspace.name');
    assert.deepEqual(reg.createWorkspace({ name: 'D', portAllowlist: [3000, '4000-4010'] }).portAllowlist, ['3000', '4000-4010']);
    for (const p of [['0'], ['70000'], ['5-1'], ['x'], 'nope']) assert.equal(code(() => reg.createWorkspace({ name: 'E', portAllowlist: p })), 'workspace.ports');
    // Two workspaces with the same name get different slugs and ids.
    const s1 = reg.createWorkspace({ name: 'Ayni Ad' });
    const s2 = reg.createWorkspace({ name: 'Ayni Ad' });
    assert.notEqual(s1.slug, s2.slug);
    assert.notEqual(s1.id, s2.id);
    assert.equal(reg.findWorkspace(s2.slug).id, s2.id);

    // A hand-edited file cannot create a second platform admin, put a user in
    // the default workspace, or smuggle in ids that are not ids.
    const wFile = path.join(dataDir, 'workspaces.json');
    const uFile = path.join(dataDir, 'users.json');
    const w = JSON.parse(fs.readFileSync(wFile, 'utf8'));
    const u = JSON.parse(fs.readFileSync(uFile, 'utf8'));
    const friend = u.users.find((x) => x.username === 'ayse_k');
    friend.isPlatformAdmin = true;
    u.users.push({ id: '../../x', username: 'evil', passwordHash: 'h' }, { id: 'u_' + '1'.repeat(20), username: 'ayse_k', passwordHash: 'h' });
    w.workspaces.push({ id: '../escape', name: 'x' }, { id: 'default', name: 'second default' });
    w.workspaces.find((x) => x.id === 'default').status = 'suspended';
    w.memberships.push({ userId: friend.id, workspaceId: 'default', role: 'owner' }, { userId: 'owner', workspaceId: s1.id, role: 'viewer' }, { userId: friend.id, workspaceId: s1.id, role: 'root' });
    fs.writeFileSync(wFile, JSON.stringify(w));
    fs.writeFileSync(uFile, JSON.stringify(u));
    const again = createRegistry({ dataDir, log: quiet });
    again.load();
    assert.equal(again.getUser(friend.id).isPlatformAdmin, false);
    assert.equal(again.listUsers().filter((x) => x.isPlatformAdmin).length, 1);
    assert.equal(again.listUsers().some((x) => x.username === 'evil'), false);
    assert.equal(again.listUsers().filter((x) => x.username === 'ayse_k').length, 1);
    assert.equal(again.listWorkspaces().some((x) => x.id === '../escape'), false);
    assert.equal(again.getWorkspace('default').status, 'active');
    assert.equal(again.roleOf(friend.id, 'default'), null);
    assert.equal(again.roleOf(friend.id, s1.id), null);
    assert.equal(again.roleOf('owner', s1.id), 'platform');

    // Unreadable JSON keeps the model in memory instead of emptying it.
    fs.writeFileSync(wFile, '{broken');
    assert.equal(again.load(), false);
    assert.equal(again.getWorkspace(s1.id).name, 'Ayni Ad');
    assert.ok(new RegistryError('x') instanceof Error);
    fs.rmSync(dataDir, { recursive: true, force: true });
});

test('accounts: one answer for every failure, equal work for unknown users, per-user lockout', async () => {
    const dataDir = tmp();
    const reg = createRegistry({ dataDir, log: quiet });
    reg.load();
    const goodHash = hashPasswordSync('correct horse battery 1');
    const ownerHash = hashPasswordSync('owner password 12345');
    const user = reg.createUser({ username: 'friend', passwordHash: goodHash });
    let clock = 0;
    const calls = [];
    const counting = async (pw, hash) => {
        calls.push(hash);
        return verifyPassword(pw, hash);
    };
    const acc = createAccounts({ registry: reg, getConfig: () => ({ dashboardPasswordHash: ownerHash, totpSecret: 'T' }), verifyPassword: counting, hashPasswordSync, now: () => clock });

    assert.deepEqual(await acc.verify('friend', 'correct horse battery 1'), { ok: true, userId: user.id, totpSecret: null, mustChangePassword: true });
    assert.deepEqual(await acc.verify('ADMIN', 'owner password 12345'), { ok: true, userId: 'owner', totpSecret: 'T', mustChangePassword: false });
    calls.length = 0;
    // Wrong password, unknown user, invalid name, disabled user: same shape.
    reg.createUser({ username: 'sleeper', passwordHash: goodHash });
    reg.setStatus(reg.findUser('sleeper').id, 'disabled');
    for (const [name, pw] of [['friend', 'wrong'], ['nobody', 'correct horse battery 1'], ['../../x', 'x'], ['sleeper', 'correct horse battery 1'], ['friend', undefined], [null, 'x']]) {
        assert.deepEqual(await acc.verify(name, pw), { ok: false });
    }
    // Every attempt cost exactly one scrypt verification, against a real
    // hash or the dummy (same parameters), so timing says nothing.
    assert.equal(calls.length, 6);
    assert.equal(new Set(calls.map((h) => h.split('$').slice(0, 4).join('$'))).size, 1);
    assert.ok(calls.filter((h) => h !== goodHash).length >= 4);

    // Lockout per user name: the right password stops working, other names do not.
    acc.success('friend');
    for (let i = 0; i < USER_MAX_FAILS; i++) await acc.verify('friend', 'wrong');
    assert.ok(acc.lockedFor('friend') > 0);
    assert.ok(acc.lockedFor('FRIEND') > 0);
    assert.deepEqual(await acc.verify('friend', 'correct horse battery 1'), { ok: false });
    assert.equal(acc.lockedFor('admin'), 0);
    assert.equal((await acc.verify('admin', 'owner password 12345')).ok, true);
    // Unknown names are throttled too, so the lock does not reveal real users.
    for (let i = 0; i < USER_MAX_FAILS; i++) await acc.verify('ghost', 'x');
    assert.ok(acc.lockedFor('ghost') > 0);
    clock += LOCK_MS + 1;
    assert.equal(acc.lockedFor('friend'), 0);
    assert.equal((await acc.verify('friend', 'correct horse battery 1')).ok, true);
    clock += 60 * 60 * 1000;
    acc.sweep();
    assert.equal(acc.tracked(), 0);
    fs.rmSync(dataDir, { recursive: true, force: true });
});

test('generatePassword: length, alphabet, no modulo bias, different every time', () => {
    const p = generatePassword();
    assert.equal(p.length, 20);
    assert.ok([...p].every((c) => PASSWORD_ALPHABET.includes(c)));
    assert.equal(/[0O1lI]/.test(PASSWORD_ALPHABET), false, 'look-alike characters');
    assert.equal(new Set(PASSWORD_ALPHABET).size, PASSWORD_ALPHABET.length);
    assert.notEqual(generatePassword(), generatePassword());
    // Bytes that would favour the first characters are thrown away: with a
    // source that yields every byte value equally often, every character
    // comes out equally often.
    let next = 0;
    const cycle = (n) => Buffer.from(Array.from({ length: n }, () => next++ % 256));
    const counts = new Map();
    const n = PASSWORD_ALPHABET.length;
    for (const c of generatePassword(n * 4 * 50, cycle)) counts.set(c, (counts.get(c) || 0) + 1);
    assert.equal(counts.size, n);
    const values = [...counts.values()];
    assert.ok(Math.max(...values) - Math.min(...values) <= 1, `uneven: ${Math.min(...values)}..${Math.max(...values)}`);
    // A source that only returns rejected bytes first still terminates correctly.
    let call = 0;
    const stubborn = (len) => Buffer.alloc(len, call++ < 3 ? 255 : 7);
    assert.equal(generatePassword(5, stubborn), PASSWORD_ALPHABET[7].repeat(5));
});

test('migration: a v3.1 data directory gets the default workspace and the owner; idempotent; dry run', () => {
    const dataDir = makeDataDir({ vhosts: { 'shop.test': '3000' }, blacklist: [{ target: '198.51.100.9', reason: 'x', source: 'manual', createdAt: 1, expiresAt: null }], files: { 'rules.json': { version: 3, rules: [] } } });
    const before = Object.fromEntries(fs.readdirSync(dataDir).map((f) => [f, fs.readFileSync(path.join(dataDir, f), 'utf8')]));

    const dry = migrateWorkspaces(dataDir, { dryRun: true });
    assert.deepEqual({ action: dry.action, workspaces: dry.workspaces, users: dry.users, owner: dry.owner }, { action: 'created', workspaces: 1, users: 1, owner: 'admin' });
    assert.equal(fs.existsSync(path.join(dataDir, 'workspaces.json')), false, 'dry run wrote a file');

    const first = migrateWorkspaces(dataDir);
    assert.equal(first.action, 'created');
    const w = JSON.parse(fs.readFileSync(path.join(dataDir, 'workspaces.json'), 'utf8'));
    const u = JSON.parse(fs.readFileSync(path.join(dataDir, 'users.json'), 'utf8'));
    assert.deepEqual(w.workspaces.map((x) => x.id), ['default']);
    assert.deepEqual(u.users.map((x) => [x.id, x.username, x.isPlatformAdmin]), [['owner', 'admin', true]]);
    assert.equal(JSON.stringify(u).includes('scrypt'), false, 'the owner password stays in secrets.json');
    // No v3.1 file was touched.
    for (const [f, content] of Object.entries(before)) assert.equal(fs.readFileSync(path.join(dataDir, f), 'utf8'), content, `${f} changed`);

    const stat = fs.statSync(path.join(dataDir, 'workspaces.json')).mtimeMs;
    const second = migrateWorkspaces(dataDir);
    assert.equal(second.action, 'present');
    assert.equal(fs.statSync(path.join(dataDir, 'workspaces.json')).mtimeMs, stat, 'second run rewrote the file');

    // Half a model (one file missing) is backed up and completed.
    fs.rmSync(path.join(dataDir, 'users.json'));
    const third = migrateWorkspaces(dataDir, { now: () => Date.UTC(2026, 0, 2, 3, 4, 5) });
    assert.equal(third.action, 'created');
    assert.equal(fs.existsSync(path.join(third.backup, 'workspaces.json')), true);
    assert.equal(path.basename(third.backup), 'before-workspaces-20260102T030405');

    // The CLI migrate command includes the step and stays idempotent.
    const cmds = require('../src/cli/commands');
    const report = cmds.migrate(dataDir, { dryRun: true });
    assert.equal(report.steps.find((s) => s.file === 'workspaces.json').action, 'present');
    fs.rmSync(dataDir, { recursive: true, force: true });
});

test('multi-user off (default): v3.1 behaviour, no multi-user API, no other logins', async () => {
    const upstream = await startUpstream();
    const ctx = await startApp({ vhosts: () => ({ 'shop.test': String(upstream.port) }) });
    try {
        assert.equal(ctx.app.getConfig().multiUser.enabled, false);
        const session = await request(ctx.ports.dashboard, { path: '/api/session' });
        assert.equal('multiUser' in session.json, false);
        assert.equal('user' in session.json, false);
        // Every multi-user endpoint is absent, signed in or not.
        const headers = await login(ctx);
        for (const p of ['/api/v1/me', '/api/v1/workspaces', '/api/v1/workspaces/default', '/api/v1/workspaces/default/bans', '/api/v1/users', '/api/v1/users/x/reset-password', '/api/v1/platform/audit']) {
            for (const h of [{}, headers]) {
                for (const method of ['GET', 'POST']) {
                    const r = await request(ctx.ports.dashboard, { method, path: p, headers: h, body: method === 'POST' ? {} : undefined });
                    assert.equal(r.status, 404, `${method} ${p}`);
                    assert.equal(r.json.code, 'notFound');
                }
            }
        }
        // A user account that exists on disk cannot log in while the mode is off.
        const u = ctx.app.registry.createUser({ username: 'friend', passwordHash: hashPasswordSync('friend password 123') });
        const ws = ctx.app.registry.createWorkspace({ name: 'Friend' });
        ctx.app.registry.setMembership(u.id, ws.id, 'owner');
        const denied = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { username: 'friend', password: 'friend password 123' } });
        assert.equal(denied.status, 401);
        assert.equal(denied.json.code, 'auth.invalidPassword');
        // The owner logs in as before, with or without the user name.
        assert.equal((await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: TEST_PASSWORD } })).status, 200);
        assert.equal((await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { username: 'admin', password: TEST_PASSWORD } })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('shop.test') })).status, 200);
    } finally {
        await ctx.close();
        await upstream.close();
    }
});

test('multi-user on/off round trip: data and traffic stay, other users are suspended and come back', async () => {
    const upstream = await startUpstream();
    const ctx = await startApp({ vhosts: () => ({ 'shop.test': String(upstream.port) }), blacklist: [{ target: '198.51.100.99', reason: 'kept', source: 'manual', createdAt: 1, expiresAt: null }] });
    const dash = ctx.ports.dashboard;
    const traffic = async () => (await request(ctx.ports.proxy, { headers: cfHeaders('shop.test') })).status;
    const snapshot = () => ['vhosts.json', 'blacklist.json'].map((f) => fs.readFileSync(path.join(ctx.dataDir, f), 'utf8')).join('|');
    try {
        const before = snapshot();
        assert.equal(await traffic(), 200);
        // The owner switches the mode on in the settings.
        const on = await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: true } });
        assert.equal(on.status, 200);
        assert.equal(on.json.config.multiUser.enabled, true);
        assert.equal(on.json.config.multiUser.forcePasswordChange, true, 'defaults kept when only one key is sent');
        assert.equal(await traffic(), 200);
        assert.equal((await request(dash, { path: '/api/session' })).json.multiUser, true);

        const reg = ctx.app.registry;
        const ws = reg.createWorkspace({ name: 'Friend' });
        const u = reg.createUser({ username: 'friend', passwordHash: hashPasswordSync('temporary password 1') });
        reg.setMembership(u.id, ws.id, 'owner');

        // First login: generic failure for a wrong password, then a forced change.
        const bad = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'friend', password: 'nope' } });
        assert.deepEqual([bad.status, bad.json.code], [401, 'auth.invalidCredentials']);
        const ghost = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'ghost', password: 'nope' } });
        assert.deepEqual([ghost.status, ghost.json], [bad.status, bad.json], 'unknown user answers differently');
        const res = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'friend', password: 'temporary password 1' } });
        assert.equal(res.status, 200);
        assert.equal(res.json.mustChangePassword, true);
        let friend = { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
        const meBefore = await request(dash, { path: '/api/v1/me', headers: friend });
        assert.equal(meBefore.json.mustChangePassword, true);
        // Until the password is changed nothing else answers.
        for (const p of ['/api/summary', '/api/bans', `/api/v1/workspaces/${ws.id}/bans`]) {
            const r = await request(dash, { path: p, headers: friend });
            assert.ok(r.status === 403 || r.status === 404, `${p} -> ${r.status}`);
            assert.equal(JSON.stringify(r.json).includes('198.51.100.99'), false);
        }
        const same = await request(dash, { method: 'POST', path: '/api/password', headers: friend, body: { currentPassword: 'temporary password 1', newPassword: 'temporary password 1' } });
        assert.deepEqual([same.status, same.json.code], [400, 'password.same']);
        const changed = await request(dash, { method: 'POST', path: '/api/password', headers: friend, body: { currentPassword: 'temporary password 1', newPassword: 'my own password 2026' } });
        assert.equal(changed.status, 200);
        assert.equal((await request(dash, { path: '/api/v1/me', headers: friend })).status, 401, 'old session must end');
        friend = { cookie: String(changed.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': changed.json.csrfToken };
        const me = (await request(dash, { path: '/api/v1/me', headers: friend })).json;
        assert.deepEqual(me, { username: 'friend', avatarUrl: null, isPlatformAdmin: false, mustChangePassword: false, twoFactor: false, workspaces: [{ id: ws.id, name: 'Friend', slug: 'friend', status: 'active', role: 'owner' }] });
        assert.equal(reg.getUser(u.id).mustChangePassword, false);

        // The legacy paths are the platform owner's: a user gets nothing there.
        for (const [method, p] of [['GET', '/api/summary'], ['GET', '/api/bans'], ['GET', '/api/vhosts'], ['GET', '/api/config'], ['GET', '/api/audit'], ['GET', '/api/sessions'], ['GET', '/api/logs'], ['GET', '/api/v1/rules'], ['GET', '/api/v1/tokens'], ['GET', '/api/events'], ['POST', '/api/bans/add'], ['POST', '/api/config'], ['POST', '/api/vhosts/add']]) {
            const r = await request(dash, { method, path: p, headers: friend, body: method === 'POST' ? { target: '1.2.3.4', domain: 'x.test', port: 1 } : undefined });
            assert.equal(r.status, 403, `${method} ${p}`);
            assert.equal(r.text.includes('198.51.100.99') || r.text.includes('shop.test'), false, `${p} leaked data`);
        }
        assert.equal((await request(dash, { path: '/metrics', headers: { cookie: friend.cookie, 'x-forwarded-for': '203.0.113.5' } })).status, 401);
        assert.equal(snapshot(), before, 'a user changed platform files');
        // The owner still sees everything and is listed as platform admin.
        const owner = await request(dash, { path: '/api/v1/me', headers: ctx.authHeaders });
        assert.equal(owner.json.isPlatformAdmin, true);
        assert.deepEqual(owner.json.workspaces.map((w) => w.role), ['platform', 'platform']);

        // Off: the user's session and login stop; nothing is deleted; traffic flows.
        assert.equal((await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: false } })).status, 200);
        assert.equal(await traffic(), 200);
        assert.equal((await request(dash, { path: '/api/v1/me', headers: friend })).status, 404);
        assert.equal((await request(dash, { path: '/api/session', headers: friend })).json.authenticated, false);
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'friend', password: 'my own password 2026' } })).status, 401);
        assert.equal((await admin(ctx, 'GET', '/api/summary')).status, 200, 'the owner keeps working');
        assert.equal(reg.getUser(u.id).username, 'friend');
        assert.equal(reg.getWorkspace(ws.id).name, 'Friend');
        assert.equal(snapshot(), before);

        // On again: the same account, password and membership are back.
        assert.equal((await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: true } })).status, 200);
        const back = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'friend', password: 'my own password 2026' } });
        assert.equal(back.status, 200);
        assert.equal('mustChangePassword' in back.json, false);
        assert.equal(await traffic(), 200);

        // A disabled account loses its open session at once.
        const live = { cookie: String(back.headers['set-cookie'][0]).split(';')[0] };
        reg.setStatus(u.id, 'disabled');
        assert.equal((await request(dash, { path: '/api/session', headers: live })).json.authenticated, false);
    } finally {
        await ctx.close();
        await upstream.close();
    }
});

test('multiUser setting: validated, not writable by a non-admin token, not part of config as code', async () => {
    const ctx = await startApp();
    try {
        for (const bad of [{ enabled: 'yes' }, { nope: true }, [], 'on', { globalRateLimit: { limit: 0, window: 1000 } }]) {
            assert.equal((await admin(ctx, 'POST', '/api/config', { multiUser: bad })).status, 400, JSON.stringify(bad));
        }
        assert.equal((await admin(ctx, 'POST', '/api/config', { workspaces: { usersMayEditUpstreams: 'x' } })).status, 400);
        const { token } = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'cfg', scopes: ['read', 'config:write'] })).json;
        const r = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/config', headers: { authorization: `Bearer ${token}` }, body: { multiUser: { enabled: true } } });
        assert.equal(r.status, 403);
        assert.equal(ctx.app.getConfig().multiUser.enabled, false);
        const doc = (await admin(ctx, 'GET', '/api/v1/config/export')).json;
        assert.equal('multiUser' in doc.settings, false);
        assert.equal('platformSecret' in doc.settings, false);
        assert.equal(JSON.stringify((await admin(ctx, 'GET', '/api/config')).json).includes('platformSecret":"'), false);

        // CLI switch: enabling writes the model, disabling keeps it.
        const cmds = require('../src/cli/commands');
        assert.deepEqual(cmds.multiUser(ctx.dataDir, 'status'), { enabled: false, workspaces: 1, users: 1 });
        assert.equal(cmds.multiUser(ctx.dataDir, 'enable').enabled, true);
        assert.equal(fs.existsSync(path.join(ctx.dataDir, 'workspaces.json')), true);
        assert.equal(cmds.multiUser(ctx.dataDir, 'disable').enabled, false);
        assert.equal(fs.existsSync(path.join(ctx.dataDir, 'workspaces.json')), true);
    } finally {
        await ctx.close();
    }
});

test('lint: a path into the workspaces directory outside the repository layer is rejected', () => {
    const { spawnSync } = require('child_process');
    const probe = path.join(__dirname, '..', 'src', 'workspaces', 'zz-lint-probe.js');
    fs.writeFileSync(probe, "'use strict';\nconst path = require('path');\nmodule.exports = (dataDir, id) => path.join(dataDir, 'workspaces', id, 'vhosts.json');\n");
    try {
        const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'lint.js')], { encoding: 'utf8' });
        assert.equal(r.status, 1);
        assert.match(r.stderr, /zz-lint-probe\.js:3: workspace directory path outside the repository layer/);
    } finally {
        fs.rmSync(probe, { force: true });
    }
});

test('multi-user on: a login without a user name is counted under the owner name (no lockout bypass)', async () => {
    const ctx = await startApp({ config: { multiUser: { enabled: true } } });
    const dash = ctx.ports.dashboard;
    // Different client addresses, so only the per-user counter can stop this.
    let n = 0;
    const from = () => ({ 'cf-connecting-ip': `198.51.100.${++n}`, 'cf-ray': 'x' });
    try {
        for (let i = 0; i < USER_MAX_FAILS; i++) {
            const r = await request(dash, { method: 'POST', path: '/api/login', headers: from(), body: { password: `wrong guess number ${i}` } });
            assert.deepEqual([r.status, r.json.code], [401, 'auth.invalidCredentials']);
        }
        assert.ok(ctx.app.accounts.lockedFor('admin') > 0, 'unnamed failures were not counted for the owner');
        // Locked: even the right password is refused, named or not, with the generic answer.
        for (const body of [{ password: TEST_PASSWORD }, { username: 'admin', password: TEST_PASSWORD }]) {
            const r = await request(dash, { method: 'POST', path: '/api/login', headers: from(), body });
            assert.deepEqual([r.status, r.json.code], [401, 'auth.invalidCredentials']);
        }
    } finally {
        await ctx.close();
    }
});

test('multi-user on: a locked owner can still log in from loopback (the way back in)', async () => {
    const ctx = await startApp({ config: { multiUser: { enabled: true } } });
    const dash = ctx.ports.dashboard;
    try {
        for (let i = 0; i < USER_MAX_FAILS; i++) await request(dash, { method: 'POST', path: '/api/login', headers: { 'cf-connecting-ip': `198.51.100.${i + 1}`, 'cf-ray': 'x' }, body: { username: 'admin', password: 'wrong' } });
        assert.ok(ctx.app.accounts.lockedFor('admin') > 0);
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', headers: { 'cf-connecting-ip': '198.51.100.200', 'cf-ray': 'x' }, body: { username: 'admin', password: TEST_PASSWORD } })).status, 401);
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'admin', password: TEST_PASSWORD } })).status, 200);
    } finally {
        await ctx.close();
    }
});

test('multi-user on: the per-user lock is not lifted by a whitelisted or relayed loopback address', async () => {
    const ctx = await startApp({ config: { multiUser: { enabled: true }, ipWhitelist: ['203.0.113.77'] } });
    const dash = ctx.ports.dashboard;
    try {
        for (let i = 0; i < USER_MAX_FAILS; i++) await request(dash, { method: 'POST', path: '/api/login', headers: { 'cf-connecting-ip': `198.51.100.${i + 1}`, 'cf-ray': 'x' }, body: { username: 'admin', password: 'wrong' } });
        const ok = { username: 'admin', password: TEST_PASSWORD };
        // Whitelisted client address: still locked.
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', headers: { 'cf-connecting-ip': '203.0.113.77', 'cf-ray': 'x' }, body: ok })).status, 401);
        // Loopback socket, but relayed (forwarding headers): still locked.
        for (const h of [{ 'x-forwarded-for': '127.0.0.1' }, { forwarded: 'for=127.0.0.1' }, { 'x-real-ip': '127.0.0.1' }, { 'cf-connecting-ip': '127.0.0.1' }]) {
            assert.equal((await request(dash, { method: 'POST', path: '/api/login', headers: h, body: ok })).status, 401, JSON.stringify(h));
        }
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: ok })).status, 200);
    } finally {
        await ctx.close();
    }
});
