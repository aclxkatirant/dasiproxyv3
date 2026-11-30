'use strict';

// Version updates (src/update/): the GitHub release list, the request and
// status files shared with the update agent, automatic updates and the
// admin API around them.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const releases = require('../src/update/releases');
const { createUpdater, MIN_TARGET } = require('../src/update/manager');
const { startApp, admin } = require('./helpers');

const gh = (tag, extra = {}) => ({ tag_name: tag, name: `dasiiproxy ${tag}`, draft: false, prerelease: false, published_at: '2026-11-01T10:00:00Z', body: `notes ${tag}`, html_url: `https://github.com/mcnkc/dasiproxyv3/releases/tag/${tag}`, ...extra });
const LIST = [gh('v3.4.2'), gh('v3.5.0'), gh('v3.6.0'), gh('v3.7.0-beta.1', { prerelease: true }), gh('v9.9.9', { draft: true }), gh('not-a-tag'), gh('v3.6.0;rm -rf /')];
const okFetch = (list = LIST) => {
    const calls = [];
    const fn = async (url, opts) => {
        calls.push({ url, opts });
        return { ok: true, status: 200, json: async () => list };
    };
    fn.calls = calls;
    return fn;
};

function tmp() {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'dasiiproxy-update-'));
}
function withAgent(dir, kind = 'linux-systemd') {
    fs.mkdirSync(path.join(dir, 'update'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'update', 'agent.json'), JSON.stringify({ kind, installedAt: '2026-11-01T00:00:00Z' }));
}
const readReq = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'update', 'request.json'), 'utf8'));

test('tags: only vMAJOR.MINOR.PATCH(-pre) parse; semver order with prereleases first', () => {
    assert.deepEqual(releases.parseTag('v3.4.2'), { major: 3, minor: 4, patch: 2, pre: '' });
    assert.equal(releases.parseTag('v3.5.0-beta.1').pre, 'beta.1');
    for (const bad of ['3.4.2', 'v3.4', 'v3.4.2 ', 'v3.4.2;id', 'v3.4.2-', '-v3.4.2', 'v3.4.2-a b', 'v3.4.2/../x', 'main', '']) assert.equal(releases.parseTag(bad), null, bad);
    assert.ok(releases.compare('v3.10.0', 'v3.9.9') > 0);
    assert.ok(releases.compare('v3.5.0', 'v3.5.0-rc.1') > 0);
    assert.ok(releases.compare('3.4.2', 'v3.4.2') === 0);
});

test('releases: drafts and odd tags dropped, newest first, notes kept as text', () => {
    const list = releases.normalize(LIST);
    assert.deepEqual(list.map((r) => r.tag), ['v3.7.0-beta.1', 'v3.6.0', 'v3.5.0', 'v3.4.2']);
    assert.equal(list[0].prerelease, true);
    assert.equal(list[1].notes, 'notes v3.6.0');
    assert.equal(releases.normalize([gh('v3.5.0', { html_url: 'https://evil.example/x' })])[0].url, '');
    assert.throws(() => releases.normalize({ message: 'rate limited' }), /update.badResponse/);
});

test('fetchReleases asks the public API without a token', async () => {
    const f = okFetch();
    await releases.fetchReleases({ fetchImpl: f });
    assert.match(f.calls[0].url, /^https:\/\/api\.github\.com\/repos\/mcnkc\/dasiproxyv3\/releases\?per_page=30$/);
    assert.equal(f.calls[0].opts.headers.authorization, undefined);
    await assert.rejects(releases.fetchReleases({ repo: '../x', fetchImpl: f }), /update.badRepo/);
    await assert.rejects(releases.fetchReleases({ fetchImpl: async () => ({ ok: false, status: 403 }) }), /update.http/);
});

test('without an agent: kind manual or docker, nothing can be installed', async () => {
    const dir = tmp();
    const u = createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: okFetch(), env: {} });
    let st = await u.check({ force: true });
    assert.equal(st.kind, 'manual');
    assert.equal(st.canInstall, false);
    assert.equal(st.latest, 'v3.6.0');
    assert.equal(st.updateAvailable, true);
    assert.throws(() => u.request('v3.6.0'), (e) => e.code === 'update.noAgent' && e.status === 409);
    st = createUpdater({ dataDir: dir, version: '3.5.0', env: { DASIIPROXY_INSTALL_KIND: 'docker' } }).status();
    assert.equal(st.kind, 'docker');
    assert.equal(st.releases.length, 4, 'the list survives a restart (releases.json)');
    // A forged agent.json with an unknown kind is ignored.
    fs.writeFileSync(path.join(dir, 'update', 'agent.json'), JSON.stringify({ kind: 'root-shell' }));
    assert.equal(createUpdater({ dataDir: dir, version: '3.5.0', env: {} }).status().canInstall, false);
});

test('request: written for the agent; refused when unknown, too old, same, or busy', async () => {
    const dir = tmp();
    withAgent(dir);
    const u = createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: okFetch(), env: {} });
    assert.throws(() => u.request('v3.6.0'), (e) => e.code === 'update.unknownTag', 'not before the list is known');
    await u.check({ force: true });
    assert.throws(() => u.request('v3.6.0;id'), (e) => e.code === 'update.badTag');
    assert.throws(() => u.request('v3.4.2'), (e) => e.code === 'update.tooOld');
    assert.throws(() => u.request('v3.5.0'), (e) => e.code === 'update.same');
    assert.equal(MIN_TARGET, '3.5.0');
    const st = u.request('v3.6.0', { by: 'admin@127.0.0.1' });
    assert.equal(st.busy, true);
    assert.equal(st.job.state, 'queued');
    const req = readReq(dir);
    assert.equal(req.tag, 'v3.6.0');
    assert.equal(req.reason, 'manual');
    assert.match(req.id, /^[a-f0-9]{16}$/);
    if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, 'update', 'request.json')).mode & 0o777, 0o600);
    assert.throws(() => u.request('v3.7.0-beta.1'), (e) => e.code === 'update.busy');
    u.cancel();
    assert.equal(fs.existsSync(path.join(dir, 'update', 'request.json')), false);
    assert.throws(() => u.cancel(), (e) => e.code === 'update.nothingQueued');
    // Downgrades within the supported range are allowed.
    const v36 = createUpdater({ dataDir: dir, version: '3.6.0', env: {} });
    assert.equal(v36.request('v3.5.0').job.tag, 'v3.5.0');
});

test('job: the agent status file is validated; old runs and lost requests stop blocking', async () => {
    const dir = tmp();
    withAgent(dir, 'windows-exe');
    let clock = Date.parse('2026-11-30T12:00:00Z');
    const u = createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: okFetch(), env: {}, now: () => clock });
    await u.check({ force: true });
    const write = (s) => fs.writeFileSync(path.join(dir, 'update', 'status.json'), JSON.stringify(s));
    write({ id: 'a', tag: 'v3.6.0', from: 'v3.5.0', state: 'running', startedAt: new Date(clock).toISOString(), log: ['x'.repeat(900), 42] });
    let st = u.status();
    assert.equal(st.busy, true);
    assert.equal(st.job.log.length, 1);
    assert.equal(st.job.log[0].length, 500);
    clock += 46 * 60 * 1000;
    st = u.status();
    assert.equal(st.job.state, 'stalled');
    assert.equal(st.busy, false);
    write({ tag: 'v3.6.0', state: 'pwned' });
    assert.equal(u.status().job, null);
    u.request('v3.6.0');
    clock += 11 * 60 * 1000;
    assert.equal(u.status().job.state, 'stalled', 'no agent picked it up');
    assert.equal(u.status().busy, false);
});

test('prefs: validated; automatic updates also turn checks on', () => {
    const dir = tmp();
    const u = createUpdater({ dataDir: dir, version: '3.5.0', env: {} });
    assert.deepEqual(u.status().prefs, { check: true, auto: false });
    assert.deepEqual(u.setPrefs({ check: false }).prefs, { check: false, auto: false });
    assert.deepEqual(u.setPrefs({ auto: true }).prefs, { check: true, auto: true });
    assert.throws(() => u.setPrefs({ auto: 'yes' }), (e) => e.code === 'update.badPrefs');
    assert.throws(() => u.setPrefs(null), (e) => e.code === 'update.badPrefs');
});

test('automatic: newest stable release queued; prereleases and a failed tag are not', async () => {
    const dir = tmp();
    withAgent(dir);
    const f = okFetch();
    const u = createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: f, env: {} });
    await u.tick();
    assert.equal(fs.existsSync(path.join(dir, 'update', 'request.json')), false, 'auto is off by default');
    u.setPrefs({ auto: true });
    await u.tick();
    const req = readReq(dir);
    assert.equal(req.tag, 'v3.6.0');
    assert.equal(req.reason, 'auto');
    u.cancel();
    fs.writeFileSync(path.join(dir, 'update', 'status.json'), JSON.stringify({ id: 'b', tag: 'v3.6.0', state: 'rolledBack', startedAt: new Date().toISOString(), finishedAt: new Date().toISOString() }));
    await u.tick();
    assert.equal(fs.existsSync(path.join(dir, 'update', 'request.json')), false, 'a rolled back tag is not retried on its own');
    fs.writeFileSync(path.join(dir, 'update', 'status.json'), JSON.stringify({ id: 'c', tag: 'v3.6.0', state: 'done', startedAt: new Date().toISOString(), finishedAt: new Date().toISOString() }));
    await u.tick();
    assert.equal(fs.existsSync(path.join(dir, 'update', 'request.json')), false, 'a run that left the version unchanged is not repeated every tick');
    u.setPrefs({ check: false, auto: false });
    const before = f.calls.length;
    await u.tick();
    assert.equal(f.calls.length, before, 'checks off: no request to GitHub');
});

test('API: platform owner sees and queues updates; audit names the tag', async () => {
    const ctx = await startApp({ appOptions: { updateFetch: okFetch() } });
    try {
        let r = await admin(ctx, 'GET', '/api/v1/updates');
        assert.equal(r.status, 200);
        assert.equal(r.json.kind, 'manual');
        assert.equal(r.json.current, require('../package.json').version);
        r = await admin(ctx, 'POST', '/api/v1/updates/install', { tag: 'v3.6.0' });
        assert.equal(r.status, 409);
        assert.equal(r.json.code, 'update.noAgent');
        withAgent(ctx.dataDir);
        r = await admin(ctx, 'POST', '/api/v1/updates/check', {});
        assert.equal(r.status, 200);
        assert.equal(r.json.canInstall, true);
        const target = r.json.releases.find((x) => x.installable && !x.prerelease).tag;
        r = await admin(ctx, 'POST', '/api/v1/updates/install', { tag: target });
        assert.equal(r.status, 200, r.text);
        assert.equal(r.json.job.state, 'queued');
        r = await admin(ctx, 'POST', '/api/v1/updates/install', { tag: target });
        assert.equal(r.status, 409);
        assert.equal(r.json.code, 'update.busy');
        r = await admin(ctx, 'POST', '/api/v1/updates/settings', { auto: 1 });
        assert.equal(r.status, 400);
        r = await admin(ctx, 'POST', '/api/v1/updates/cancel', {});
        assert.equal(r.status, 200);
        const audit = await admin(ctx, 'GET', '/api/audit');
        const rows = JSON.stringify(audit.json);
        assert.match(rows, /update\.requested/);
        assert.ok(rows.includes(target));
    } finally {
        await ctx.close();
    }
});

test('API: an offline check is reported, not thrown', async () => {
    const ctx = await startApp();
    try {
        const r = await admin(ctx, 'POST', '/api/v1/updates/check', {});
        assert.equal(r.status, 200);
        assert.equal(r.json.checkError, 'network');
        assert.deepEqual(r.json.releases, []);
    } finally {
        await ctx.close();
    }
});

test('job: a symlinked or oversized status file is ignored', async () => {
    const dir = tmp();
    withAgent(dir);
    const u = createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: okFetch(), env: {} });
    const status = path.join(dir, 'update', 'status.json');
    const good = JSON.stringify({ id: 'a', tag: 'v3.6.0', from: 'v3.5.0', state: 'done', startedAt: '2026-11-30T12:00:00Z' });
    fs.writeFileSync(status, good);
    assert.equal(u.status().job.state, 'done');
    fs.writeFileSync(status, good.slice(0, -1) + `,"pad":"${'x'.repeat(256 * 1024)}"}`);
    assert.equal(u.status().job, null, 'oversized');
    fs.rmSync(status);
    const target = path.join(dir, 'elsewhere.json');
    fs.writeFileSync(target, good);
    let linked = true;
    try {
        fs.symlinkSync(target, status);
    } catch {
        linked = false; // Windows without the symlink privilege
    }
    if (linked) assert.equal(u.status().job, null, 'symlink');
});

test('releases cache: a full list with long notes survives a restart', async () => {
    const dir = tmp();
    withAgent(dir);
    const many = Array.from({ length: 30 }, (_, i) => gh(`v3.${5 + i}.0`, { body: 'ü"\n'.repeat(7000) }));
    await createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: okFetch(many), env: {} }).check({ force: true });
    assert.ok(fs.statSync(path.join(dir, 'update', 'releases.json')).size > 256 * 1024);
    const again = createUpdater({ dataDir: dir, version: '3.5.0', fetchImpl: okFetch([]), env: {} });
    assert.equal(again.status().releases.length, 30);
});

test('dashboard: update polling stops on a 4xx; the nav dot survives a rebuilt nav', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const poll = js.slice(js.indexOf('async function poll()'), js.indexOf("check.addEventListener('click'"));
    // An expired session shows the login form; polling on would reset it.
    assert.match(poll, /offline = !e\.status \|\| e\.status >= 500;/);
    assert.match(poll, /if \(alive && offline\) timer = setTimeout\(poll/);
    const nav = js.slice(js.indexOf('function buildNav()'), js.indexOf('function markNav('));
    assert.match(nav, /paintUpdateDot\(\);/);
    // The Ayarlar link only where the page exists (platform scope).
    assert.match(js, /platformScope\(\) && isPlatformAdmin\(\) \? h\('div', \{ class: 'form-actions' \}, \[h\('a', \{ class: 'btn btn--secondary btn--compact', attrs: \{ href: '#\/updates' \}/);
});
