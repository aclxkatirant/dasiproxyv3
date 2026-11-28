'use strict';

// Public status page (rendering, uptime buckets, privacy of unlisted
// routes, pipeline protection) and the first-run setup wizard.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { createStatusPage } = require('../src/status/page');
const { createSettings } = require('../src/config/settings');
const { normalizeHost } = require('../src/config/vhosts');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');

function page(config, states, clock = { t: Date.UTC(2026, 0, 1) }) {
    return { p: createStatusPage({ getConfig: () => config, stateOf: (d) => states[d] || 'unknown', normalizeHost, now: () => clock.t }), clock };
}
function fakeRes() {
    const r = { status: 0, headers: {}, body: '' };
    r.writeHead = (s, h) => ((r.status = s), (r.headers = h));
    r.end = (b) => (r.body = b === undefined ? '' : String(b));
    return r;
}

test('status page: uptime from minute samples, degraded state, labels instead of host names', () => {
    const states = { 'a.test': 'up', 'b.test': 'up' };
    const config = { statusPage: { enabled: true, host: 'status.test', title: 'Durum <x>', routes: [{ domain: 'a.test', label: 'Mağaza' }, 'b.test'] } };
    const { p, clock } = page(config, states);
    for (let i = 0; i < 10; i++) {
        p.tick();
        clock.t += 60000;
    }
    states['b.test'] = 'down';
    for (let i = 0; i < 10; i++) {
        p.tick();
        clock.t += 60000;
    }
    const snap = p.snapshot();
    assert.equal(snap.status, 'degraded');
    assert.deepEqual(snap.routes.map((r) => [r.name, r.state]), [['Mağaza', 'up'], ['b.test', 'down']]);
    assert.equal(snap.routes[0].uptime24h, 100);
    assert.equal(snap.routes[1].uptime24h, 50);
    const res = fakeRes();
    p.handle({ method: 'GET', url: '/' }, res);
    assert.equal(res.status, 200);
    assert.match(res.headers['Content-Security-Policy'], /default-src 'none'/);
    assert.ok(res.body.includes('Durum &#60;x&#62;'));
    assert.equal(res.body.includes('<x>'), false);
    assert.equal(res.body.includes('a.test'), false); // label only
    assert.equal(res.body.includes('<script'), false);
    const json = fakeRes();
    p.handle({ method: 'GET', url: '/status.json' }, json);
    assert.equal(JSON.parse(json.body).routes.length, 2);
    const post = fakeRes();
    p.handle({ method: 'POST', url: '/' }, post);
    assert.equal(post.status, 405);
    assert.equal(p.matches('STATUS.test'), true);
    assert.equal(p.matches('other.test'), false);
});

test('status page: maintenance is not counted as downtime; all down; disabled page does not match', () => {
    const states = { 'a.test': 'maintenance' };
    const { p } = page({ statusPage: { enabled: true, host: 'status.test', routes: ['a.test'] } }, states);
    p.tick();
    assert.equal(p.snapshot().routes[0].uptime24h, null);
    states['a.test'] = 'down';
    assert.equal(p.snapshot().status, 'down');
    const off = page({ statusPage: { enabled: false, host: 'status.test' } }, {}).p;
    assert.equal(off.matches('status.test'), false);
});

test('status page through the proxy: served on its host after the protection checks; unlisted routes stay hidden', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { statusPage: { enabled: true, host: 'status.example.com', routes: [{ domain: 'shop.test', label: 'Mağaza' }] } },
        vhosts: { 'shop.test': String(up.port), 'secret-admin.test': String(up.port) },
        blacklist: [{ target: '203.0.113.99', source: 'manual', reason: 'x', createdAt: Date.now(), expiresAt: null }],
        appOptions: { healthChecks: false },
    });
    try {
        const r = await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('status.example.com') });
        assert.equal(r.status, 200);
        assert.match(r.text, /Mağaza/);
        assert.equal(r.text.includes('secret-admin'), false);
        const j = await request(ctx.ports.proxy, { path: '/status.json', headers: cfHeaders('status.example.com') });
        assert.equal(j.json.routes[0].name, 'Mağaza');
        // Blacklisted clients are refused before the page.
        assert.equal((await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('status.example.com', { 'cf-connecting-ip': '203.0.113.99' }) })).status, 403);
        // Other unknown hosts still get 404.
        assert.equal((await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('nope.example.com') })).status, 404);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('settings: statusPage validation', () => {
    const dir = makeDataDir();
    try {
        const s = createSettings({ dataDir: dir });
        assert.doesNotThrow(() => s.update({ statusPage: { enabled: true, host: 'status.example.com', title: 'Durum', routes: ['a.example.com', { domain: 'b.example.com', label: 'B' }], showUptime: false } }));
        for (const bad of [{ host: 'not a host' }, { title: 'x'.repeat(81) }, { routes: ['bad host'] }, { routes: [{ domain: 'a.example.com', label: '' }] }, { foo: 1 }]) assert.throws(() => s.update({ statusPage: bad }), JSON.stringify(bad));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('first-run wizard: one-time code from a 0600 file, password rules, first route, then closed', async () => {
    const ctx = await startApp({ config: { dashboardPassword: undefined }, appOptions: { healthChecks: false } });
    try {
        const file = path.join(ctx.dataDir, 'setup-token');
        assert.ok(fs.existsSync(file));
        if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o077, 0);
        const code = fs.readFileSync(file, 'utf8').trim();
        const st = await request(ctx.ports.dashboard, { path: '/api/setup' });
        assert.deepEqual(st.json, { needed: true, codeFile: 'setup-token' });
        const post = (body) => request(ctx.ports.dashboard, { method: 'POST', path: '/api/setup', body });
        assert.equal((await post({ code: 'wrong', password: 'Uzun-ve-guclu-sifre-42' })).status, 401);
        assert.equal((await post({ code, password: 'short' })).json.code, 'password.weak');
        assert.equal((await post({ code, password: 'Uzun-ve-guclu-sifre-42', route: { domain: 'bad host', port: '1' } })).json.code, 'setup.route');
        const ok = await post({ code, password: 'Uzun-ve-guclu-sifre-42', timezone: 'Europe/Istanbul', route: { domain: 'first.test', port: '3000' } });
        assert.equal(ok.status, 200, ok.text);
        assert.match(String(ok.headers['set-cookie']), /HttpOnly/i);
        assert.equal(fs.existsSync(file), false);
        assert.equal(JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'vhosts.json'), 'utf8'))['first.test'], '3000');
        // Done: the wizard is closed and the new password works.
        assert.equal((await post({ code, password: 'Baska-bir-sifre-123!' })).status, 409);
        assert.equal((await request(ctx.ports.dashboard, { path: '/api/setup' })).json.needed, false);
        const login = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: 'Uzun-ve-guclu-sifre-42' } });
        assert.equal(login.status, 200);
    } finally {
        await ctx.close();
    }
});

test('first-run wizard: no code file means no setup; an installed password never creates one', async () => {
    const ctx = await startApp({ appOptions: { healthChecks: false } });
    try {
        assert.equal(fs.existsSync(path.join(ctx.dataDir, 'setup-token')), false);
        assert.equal((await request(ctx.ports.dashboard, { method: 'POST', path: '/api/setup', body: { code: '', password: 'Uzun-ve-guclu-sifre-42' } })).status, 409);
    } finally {
        await ctx.close();
    }
    const fresh = await startApp({ config: { dashboardPassword: undefined }, appOptions: { healthChecks: false } });
    try {
        fs.rmSync(path.join(fresh.dataDir, 'setup-token'));
        assert.equal((await request(fresh.ports.dashboard, { method: 'POST', path: '/api/setup', body: { code: '', password: 'Uzun-ve-guclu-sifre-42' } })).status, 401);
    } finally {
        await fresh.close();
    }
});

test('dashboard: wizard view and strings exist', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    assert.ok(js.includes('async function showWizard('));
    assert.ok(js.includes("'/api/setup'"));
    for (const k of ['title', 'codeHint', 'code', 'password', 'timezone', 'finish']) assert.equal(typeof dict.ui.wizard[k], 'string', k);
    for (const k of ['title', 'allUp', 'someDown', 'allDown', 'attack', 'uptime24h']) assert.equal(typeof dict.status[k], 'string', k);
    void admin;
});
