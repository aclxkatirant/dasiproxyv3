'use strict';

// CLI for multi-user mode: workspace, user and --workspace on the existing
// commands. The CLI works on the files; the server picks the changes up.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const cmds = require('../src/cli/commands');
const { createApp } = require('../src/app');
const { PASSWORD_ALPHABET } = require('../src/workspaces/accounts');
const { makeDataDir, startUpstream, request, cfHeaders } = require('./helpers');

const BIN = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
const cli = (dataDir, ...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: { ...process.env, DASIIPROXY_DATA_DIR: dataDir } });
const code = (fn) => {
    try {
        fn();
    } catch (e) {
        return e.code;
    }
    return null;
};

test('workspace and user commands, --workspace on add/remove/ban/unban', async () => {
    const dataDir = makeDataDir({ vhosts: { 'default.test': '3000' } });
    try {
        const ws = cmds.workspaceCreate(dataDir, 'Arkadas');
        assert.match(ws.id, /^ws_[a-f0-9]{20}$/);
        assert.equal(fs.existsSync(path.join(dataDir, 'workspaces', ws.id)), true);
        assert.deepEqual(cmds.workspaceList(dataDir).map((w) => [w.slug, w.routes]), [['default', 1], ['arkadas', 0]]);

        // Routes: by id or slug; a host is one workspace's.
        assert.deepEqual(cmds.addRoute(dataDir, 'friend.test', '4000', { workspace: 'arkadas' }), { ok: true, host: 'friend.test' });
        assert.deepEqual(cmds.addRoute(dataDir, 'friend2.test', '4001', { workspace: ws.id }), { ok: true, host: 'friend2.test' });
        assert.deepEqual(cmds.addRoute(dataDir, 'default.test', '4000', { workspace: ws.id }), { ok: false, error: 'taken' });
        assert.deepEqual(cmds.addRoute(dataDir, 'friend.test', '3001'), { ok: false, error: 'taken' });
        assert.equal(code(() => cmds.addRoute(dataDir, 'x.test', '1', { workspace: 'nope' })), 'workspace.notFound');
        assert.equal(code(() => cmds.addRoute(dataDir, 'x.test', '1', { workspace: '../..' })), 'workspace.notFound');
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dataDir, 'vhosts.json'), 'utf8')), { 'default.test': '3000' });
        assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(dataDir, 'workspaces', ws.id, 'vhosts.json'), 'utf8'))), ['friend.test', 'friend2.test']);

        // Bans go to the workspace's own list.
        assert.equal((await cmds.ban(dataDir, '203.0.113.5', { workspace: 'arkadas', reason: 'cli' })).target, '203.0.113.5');
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dataDir, 'blacklist.json'), 'utf8')), []);
        assert.equal(await cmds.unban(dataDir, '203.0.113.5'), false, 'the default list must not know the workspace ban');
        assert.equal(await cmds.unban(dataDir, '203.0.113.5', { workspace: 'arkadas' }), true);

        // user create: a 20 character one-time password, printed once, only its hash stored.
        const out = cli(dataDir, 'user', 'create', 'ayse', '--workspace', 'arkadas', '--role', 'owner');
        assert.equal(out.status, 0, out.stderr);
        const password = /Geçici Şifre: (\S+)/.exec(out.stdout)[1];
        assert.equal(password.length, 20);
        assert.ok([...password].every((c) => PASSWORD_ALPHABET.includes(c)));
        assert.match(out.stdout, /bir daha gösterilmeyecek/);
        const users = fs.readFileSync(path.join(dataDir, 'users.json'), 'utf8');
        assert.equal(users.includes(password), false);
        assert.match(users, /scrypt\$/);
        // Errors come out in Turkish with a failing exit code.
        const dup = cli(dataDir, 'user', 'create', 'ayse');
        assert.equal(dup.status, 1);
        assert.match(dup.stderr, /Kullanıcı Adı kullanılıyor/);
        assert.match(cli(dataDir, 'user', 'create', 'root').stderr, /ayrılmış/);
        assert.match(cli(dataDir, 'user', 'create', 'veli', '--workspace', 'default', '--role', 'owner').stderr, /Varsayılan Çalışma Alanı/);
        assert.equal(cli(dataDir, 'user').status, 1);
        assert.match(cli(dataDir, 'workspace', 'list').stdout, /arkadas\s+Arkadas\s+\(etkin, 2 rota, 1 üye\)/);
        assert.match(cli(dataDir, 'multiuser', 'enable').stdout, /Çoklu Kullanıcı Modu açıldı/);
        assert.match(cli(dataDir, 'help').stdout, /workspace create/);

        // The running server serves the workspace and accepts the account.
        const upstream = await startUpstream();
        cmds.addRoute(dataDir, 'live.test', String(upstream.port), { workspace: 'arkadas' });
        const app = createApp({ dataDir, silent: true, detectPublicIp: false, refreshCloudflareRanges: false });
        const ports = await app.start({ proxyPort: 0, proxyHost: '127.0.0.1', dashboardPort: 0, dashboardHost: '127.0.0.1', httpsPort: 0, httpsHost: '127.0.0.1' });
        try {
            assert.equal((await request(ports.proxy, { headers: cfHeaders('live.test') })).status, 200);
            const res = await request(ports.dashboard, { method: 'POST', path: '/api/login', body: { username: 'ayse', password } });
            assert.equal(res.status, 200);
            assert.equal(res.json.mustChangePassword, true);
            // reset-password gives a new one-time password; the old one stops working after a reload.
            const reset = cmds.userResetPassword(dataDir, 'ayse');
            assert.notEqual(reset.password, password);
            app.reload();
            assert.equal((await request(ports.dashboard, { method: 'POST', path: '/api/login', body: { username: 'ayse', password } })).status, 401);
            assert.equal((await request(ports.dashboard, { method: 'POST', path: '/api/login', body: { username: 'ayse', password: reset.password } })).status, 200);
            cmds.userDisable(dataDir, 'ayse');
            app.reload();
            assert.equal((await request(ports.dashboard, { method: 'POST', path: '/api/login', body: { username: 'ayse', password: reset.password } })).status, 401);
            assert.equal(code(() => cmds.userDisable(dataDir, 'admin')), 'user.owner.protected');
            assert.equal(code(() => cmds.userResetPassword(dataDir, 'admin')), 'user.owner.protected');
            assert.equal(code(() => cmds.userDisable(dataDir, 'ghost')), 'user.notFound');
        } finally {
            await app.close();
            await upstream.close();
        }

        // delete: only when empty; never the default workspace.
        assert.equal(code(() => cmds.workspaceDelete(dataDir, 'arkadas')), 'workspace.hasRoutes');
        assert.equal(code(() => cmds.workspaceDelete(dataDir, 'default')), 'workspace.default');
        for (const d of ['friend.test', 'friend2.test', 'live.test']) assert.equal(cmds.removeRoute(dataDir, d, { workspace: 'arkadas' }), true);
        cmds.workspaceDelete(dataDir, 'arkadas');
        assert.equal(fs.existsSync(path.join(dataDir, 'workspaces', ws.id)), false);
        assert.deepEqual(cmds.workspaceList(dataDir).map((w) => w.slug), ['default']);
        assert.equal(fs.existsSync(path.join(dataDir, 'vhosts.json')), true);
    } finally {
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});
