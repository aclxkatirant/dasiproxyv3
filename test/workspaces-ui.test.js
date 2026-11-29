'use strict';

// W4: dashboard in multi-user mode. DOM-free checks, as for the rest of
// the dashboard: the pure helpers are run directly, the page is checked
// statically. scripts/ui-smoke.mjs drives the real pages in a browser.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const gen = require('../public/password-gen.js');
const { PASSWORD_ALPHABET } = require('../src/workspaces/accounts');
const { passwordProblem } = require('../src/admin/password');
const { TABLE } = require('../src/admin/routes');
const { startApp, request, login } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'dashboard.html'), 'utf8');
const js = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.js'), 'utf8');
const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));

test('password generator: length, alphabet, unique results, no modulo bias, injectable source', () => {
    assert.equal(gen.DEFAULT_LENGTH, 20);
    assert.equal(gen.ALPHABET, PASSWORD_ALPHABET, 'browser and CLI generators must share one alphabet');
    assert.equal(/[0O1lI]/.test(gen.ALPHABET), false);
    const seen = new Set();
    for (let i = 0; i < 200; i++) {
        const p = gen.generate();
        assert.equal(p.length, 20);
        assert.ok([...p].every((c) => gen.ALPHABET.includes(c)));
        // Every generated password passes the server's strength check.
        assert.equal(passwordProblem(p), null, p);
        seen.add(p);
    }
    assert.equal(seen.size, 200);
    assert.equal(gen.generate(7).length, 7);

    // With a source that produces every byte value equally often, every
    // character must come out equally often (a plain "byte % 56" would
    // favour the first 32 characters).
    let next = 0;
    const cycle = (buf) => {
        for (let i = 0; i < buf.length; i++) buf[i] = next++ % 256;
    };
    const n = gen.ALPHABET.length;
    const counts = new Map();
    for (const c of gen.generate(n * 4 * 100, cycle)) counts.set(c, (counts.get(c) || 0) + 1);
    assert.equal(counts.size, n);
    const values = [...counts.values()];
    assert.ok(Math.max(...values) - Math.min(...values) <= 1, `uneven: ${Math.min(...values)}..${Math.max(...values)}`);
    // Bytes at or above the limit are rejected, not folded.
    const limit = 256 - (256 % n);
    let calls = 0;
    const high = (buf) => buf.fill(calls++ < 2 ? 255 : 3);
    assert.equal(gen.generate(4, high), gen.ALPHABET[3].repeat(4));
    assert.ok(limit < 256 && limit % n === 0);
    // The default source is the platform CSPRNG, and nothing else.
    const src = fs.readFileSync(path.join(ROOT, 'public', 'password-gen.js'), 'utf8');
    assert.match(src, /crypto\.getRandomValues\(buf\)/);
    assert.equal(/Math\.random/.test(src), false);
});

test('scopedPath: workspace routes get the workspace prefix; account, management and platform routes do not', () => {
    const start = js.indexOf('    const UNSCOPED = [');
    const end = js.indexOf('    async function api(method, path, body) {');
    assert.ok(start > 0 && end > start);
    const state = { multiUser: true, ws: 'ws_' + 'a'.repeat(20) };
    const scopedPath = vm.runInNewContext(`${js.slice(start, end)}; scopedPath`, { state });
    const prefix = `/api/v1/workspaces/${state.ws}`;
    assert.equal(scopedPath('/api/bans/add', 'POST'), `${prefix}/bans/add`);
    assert.equal(scopedPath('/api/v1/rules', 'GET'), `${prefix}/rules`);
    assert.equal(scopedPath('/api/decisions?limit=5&search=x', 'GET'), `${prefix}/decisions?limit=5&search=x`);
    assert.equal(scopedPath('/api/events', 'GET'), `${prefix}/events`);
    assert.equal(scopedPath('/api/v1/attack', 'GET'), `${prefix}/attack`);
    assert.equal(scopedPath('/api/v1/attack', 'POST'), '/api/v1/attack');
    assert.equal(scopedPath('/assets/tr.json', 'GET'), '/assets/tr.json');
    // Every route of the table goes where the server expects it.
    for (const e of TABLE) {
        const out = scopedPath(e.path, e.method);
        if (e.path.includes('{id}')) continue;
        if (e.level === 'workspace') assert.equal(out, `${prefix}${e.wsPath}`, e.key);
        else assert.equal(out, e.path, `${e.key} must not be rewritten`);
    }
    // In the default workspace, or with the mode off, nothing is rewritten.
    for (const s of [{ multiUser: true, ws: 'default' }, { multiUser: false, ws: state.ws }, { multiUser: true, ws: null }]) {
        const plain = vm.runInNewContext(`${js.slice(start, end)}; scopedPath`, { state: s });
        assert.equal(plain('/api/bans/add', 'POST'), '/api/bans/add');
    }
});

test('the page is wired for multi-user mode', () => {
    for (const id of ['login-username-field', 'login-username', 'ws-bar']) assert.ok(html.includes(`id="${id}"`), id);
    assert.match(html, /<label class="field" id="login-username-field" hidden>/, 'the user name field is hidden unless the mode is on');
    assert.match(html, /<script src="\/assets\/password-gen\.js" defer><\/script>/);
    assert.match(js, /fetch\(scopedPath\(path, method\)/);
    assert.match(js, /new EventSource\(scopedPath\('\/api\/events', 'GET'\)\)/);
    // New pages exist and are shown by role.
    for (const page of ['access', 'workspaces', 'users', 'platformaudit']) {
        assert.match(js, new RegExp(`\\{ id: '${page}', icon: '[a-z]+', render: \\(root\\) => render[A-Za-z]+\\(root\\), when: `), page);
        assert.equal(typeof dict.ui.titles[page], 'string', page);
    }
    // Members and users are one page (3.4.2): a workspace owner sees the
    // members section, the platform owner also every account; #/members
    // still opens it.
    assert.doesNotMatch(js, /\{ id: 'members'/);
    assert.match(js, /\{ id: 'users', icon: 'sessions', render: \(root\) => renderUsers\(root\), when: \(\) => Boolean\(state\.multiUser\) && \(isPlatformAdmin\(\) \|\| \(Boolean\(state\.ws\) && roleAtLeast\('owner'\)\)\) \}/);
    assert.match(js, /const PAGE_ALIASES = \{ members: 'users' \};/);
    assert.match(js, /if \(state\.ws && roleAtLeast\('owner'\)\) loaders\.push\(membersSection\(root, reloadAll\)\);/);
    assert.match(js, /if \(platform\) loaders\.push\(accountsSection\(root, reloadAll\)\);/);
    assert.equal(dict.ui.users.allTitle, 'Tüm Kullanıcılar');
    // Glossary terms of the task, as written.
    assert.equal(dict.ui.titles.access, 'Yönetici Erişimleri');
    assert.equal(dict.ui.titles.workspaces, 'Çalışma Alanları');
    assert.equal(dict.ui.titles.members, 'Üyeler');
    assert.equal(dict.ui.multiuser.title, 'Çoklu Kullanıcı Modu');
    assert.equal(dict.ui.login.username, 'Kullanıcı Adı');
    assert.equal(dict.ui.users.tempPassword, 'Geçici Şifre');
    assert.equal(dict.ui.users.copy, 'Şifreyi Kopyala');
    assert.equal(dict.ui.users.regenerate, 'Yeniden Üret');
    assert.match(dict.ui.users.shownOnce, /^Şifre bir daha gösterilmeyecek/);
    assert.equal(dict.ui.force.title, 'Şifreni Değiştir');
    assert.deepEqual([dict.ui.ws.roles.owner, dict.ui.ws.roles.editor, dict.ui.ws.roles.viewer, dict.ui.ws.roles.platform], ['Sahip', 'Düzenleyici', 'İzleyici', 'Platform Yöneticisi']);
    assert.match(dict.ui.multiuser.point3, /hiçbir veri silinmez/);
    // The one-time password dialog: generated in the browser, confirmation
    // required before it can close, value wiped on close.
    const dialog = js.slice(js.indexOf('    function passwordPanel('), js.indexOf('    function userDialog('));
    assert.match(dialog, /window\.DasiiPassword\.generate\(\)/);
    assert.match(dialog, /close\.guard\(\(\) => check\.checked\)/);
    assert.match(dialog, /closeBtn\.disabled = !check\.checked/);
    assert.match(dialog, /value = '';\s*\n\s*code\.textContent = '';/);
    assert.match(js, /if \(guardFn && !guardFn\(\)\) return;/);
    const users = js.slice(js.indexOf('    function userDialog('), js.indexOf('    function resetDialog('));
    assert.match(users, /openLayer\(dialog, \{ onClose: \(\) => pw\.clear\(\) \}\)/);
    assert.match(users, /\/api\/v1\/users\/check\?username=/);
    assert.equal(/localStorage|sessionStorage/.test(dialog + users), false, 'a password must never be stored');
    // Route create/delete/re-target controls (add domain, add subdomain,
    // upstreams, edit, delete) are marked for the platform owner.
    assert.equal((js.match(/data: \{ role: 'platform' \}/g) || []).length, 5);
    // The mode switch card is for the platform owner in the default workspace.
    assert.match(js, /isPlatformAdmin\(\) && !inWorkspace\(\) \? multiUserCard\(\) : null/);
});

test('served assets and the session answer', async () => {
    const ctx = await startApp();
    try {
        const asset = await request(ctx.ports.dashboard, { path: '/assets/password-gen.js' });
        assert.equal(asset.status, 200);
        assert.match(asset.headers['content-type'], /text\/javascript/);
        assert.match(asset.text, /DasiiPassword/);
        // Off: the login form gets no hint that accounts exist.
        assert.deepEqual(Object.keys((await request(ctx.ports.dashboard, { path: '/api/session' })).json).sort(), ['authenticated', 'csrfToken', 'passwordSet', 'totpEnabled']);
        const headers = await login(ctx);
        await request(ctx.ports.dashboard, { method: 'POST', path: '/api/config', headers, body: { multiUser: { enabled: true } } });
        const on = (await request(ctx.ports.dashboard, { path: '/api/session' })).json;
        assert.equal(on.multiUser, true);
        assert.equal('user' in on, false, 'nothing about accounts before login');
        const mine = (await request(ctx.ports.dashboard, { path: '/api/session', headers })).json;
        assert.deepEqual([mine.user.username, mine.user.isPlatformAdmin], ['admin', true]);
    } finally {
        await ctx.close();
    }
});

// The workspace switcher is a floating, draggable pill (3.4.2), fixed to
// the viewport (so it must not sit in the animated work panel), and turns
// into the admin-mode warning while the platform owner is in somebody
// else's workspace.
test('workspace pill: outside the work panel, admin warning on the pill, place kept safely', () => {
    const main = html.slice(html.indexOf('<main'), html.indexOf('</main>'));
    assert.doesNotMatch(main, /id="ws-bar"/);
    assert.match(html, /<div class="ws-bar" id="ws-bar" hidden><\/div>/);
    assert.match(js, /class: `ws-pill\$\{admin \? ' ws-pill--admin' : ''\}`/);
    assert.match(js, /admin \? t\('ui\.ws\.adminShort'\)/);
    assert.match(js, /admin \? h\('p', \{ class: 'ws-bar__admin', attrs: \{ role: 'status' \} \}/);
    assert.match(js, /id: 'ws-select'/);
    assert.match(js, /const WS_PILL_KEY = 'wsPillPos';/);
    // Storage may be blocked: every access is guarded.
    for (const call of ['localStorage.getItem(WS_PILL_KEY)', 'localStorage.setItem(WS_PILL_KEY']) {
        const at = js.indexOf(call);
        assert.ok(at > 0 && js.lastIndexOf('try {', at) > js.lastIndexOf('function ', at), call);
    }
    for (const key of ['open', 'openAdmin', 'adminShort', 'dragHint']) assert.equal(typeof dict.ui.ws[key], 'string', key);
});

// Domainler: one block per domain, the base route is its head row and the
// subdomains are flat rows in it (no cards in cards, no repeated heading).
test('domains page: flat rows in one block per domain', () => {
    assert.match(js, /const inDomain = Boolean\(opts\.base \|\| opts\.parent\);/);
    assert.match(js, /h\('div', \{ class: 'domain__subs' \}|\{ class: 'domain__subs' \}/);
    const routes = js.slice(js.indexOf('function renderRoutes('), js.indexOf('function sessionStorageGet('));
    assert.doesNotMatch(routes, /sectionHead\(/);
    for (const key of ['noSubs', 'noSubsCatchAll']) assert.match(dict.ui.domains[key], /\{\{domain\}\}/, key);
});
