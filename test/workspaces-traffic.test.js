'use strict';

// W1: the request path with several workspaces. Two workspaces (the default
// one and "B", sometimes a third) see the same visitor addresses; nothing
// one of them does or stores may touch the other.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { createApp } = require('../src/app');
const { createMicrocache } = require('../src/proxy/cache');
const { createStorage, sqliteAvailable } = require('../src/storage');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');

const IP = '198.51.100.20';
const from = (host, ip = IP, extra = {}) => cfHeaders(host, { 'cf-connecting-ip': ip, ...extra });
const get = (ctx, host, p = '/', ip = IP, extra = {}) => request(ctx.ports.proxy, { path: p, headers: from(host, ip, extra) });

function addWorkspace(ctx, name, routes, quotas) {
    const ws = ctx.app.registry.createWorkspace({ name, quotas });
    ctx.app.workspaces.sync();
    const rt = ctx.app.workspaces.get(ws.id);
    for (const [domain, port] of Object.entries(routes)) assert.deepEqual(ctx.app.workspaces.setRoute(rt, domain, String(port)), { ok: true, host: domain });
    return rt;
}

async function setup(opts = {}) {
    const upstream = await startUpstream();
    const ctx = await startApp({ vhosts: () => ({ 'a.test': String(upstream.port) }), ...opts });
    const b = addWorkspace(ctx, 'B', { 'b.test': upstream.port }, opts.quotas);
    return { ctx, upstream, b, close: async () => { await ctx.close(); await upstream.close(); } };
}

test('host resolution: each host is served by its workspace; unknown hosts behave as before', async () => {
    const s = await setup();
    try {
        const a = await get(s.ctx, 'a.test', '/one');
        const b = await get(s.ctx, 'b.test', '/two');
        assert.equal(a.status, 200);
        assert.equal(b.status, 200);
        assert.equal(JSON.parse(b.text).url, '/two');
        assert.equal((await get(s.ctx, 'nobody.test')).status, 404);
        assert.equal(s.ctx.app.workspaces.byHost('b.test'), s.b);
        assert.equal(s.ctx.app.workspaces.byHost('a.test'), undefined, 'default hosts are not in the workspace index');
        assert.equal(s.ctx.app.workspaces.ownerOf('a.test'), 'default');
        assert.equal(s.ctx.app.workspaces.ownerOf('b.test'), s.b.id);
        assert.equal(s.ctx.app.workspaces.ownerOf('nobody.test'), null);

        // A request id resolves only in the workspace that served the request.
        const idB = b.headers['x-request-id'];
        const idA = a.headers['x-request-id'];
        assert.equal(s.b.decisions.get(idB).host, 'b.test');
        assert.equal(s.b.decisions.get(idA), null);
        assert.equal((await admin(s.ctx, 'GET', `/api/decision?id=${idB}`)).status, 404, 'the default workspace resolved a foreign request id');
        assert.equal((await admin(s.ctx, 'GET', `/api/decision?id=${idA}`)).status, 200);
        const recent = (await admin(s.ctx, 'GET', '/api/decisions?limit=200')).json;
        assert.equal(recent.some((d) => d.host === 'b.test'), false);
        // The trace names the workspace's own checks.
        assert.equal(s.b.decisions.get(idB).trace.some((t) => t.check === 'route' && t.result === 'pass'), true);

        // Statistics: per-host numbers stay with the owner; platform totals count everything.
        await new Promise((r) => setTimeout(r, 30));
        assert.equal(s.b.metrics.snapshot().totals.requests, 1);
        const platform = (await admin(s.ctx, 'GET', '/api/metrics')).json;
        assert.equal(platform.totals.requests, 3);
        assert.equal(JSON.stringify(platform).includes('b.test'), false, 'platform per-host stats name a workspace host');
        assert.equal(JSON.stringify(s.b.metrics.snapshot()).includes('a.test'), false);
    } finally {
        await s.close();
    }
});

test('the owner can see the default workspace alone: ?scope=workspace on metrics, history and summary', async () => {
    const s = await setup();
    try {
        // Blocked on B's host from one IP, a normal request on a.test from another.
        s.b.bans.ban('203.0.113.66', { reason: 'b only', source: 'manual' });
        await get(s.ctx, 'b.test', '/', '203.0.113.66');
        await get(s.ctx, 'a.test', '/');
        await new Promise((r) => setTimeout(r, 30));
        const platform = (await admin(s.ctx, 'GET', '/api/metrics')).json;
        assert.equal(platform.totals.requests, 2);
        assert.equal(platform.topBlockedIps.some((x) => x.ip === '203.0.113.66'), true);
        const own = (await admin(s.ctx, 'GET', '/api/metrics?scope=workspace')).json;
        assert.equal(own.totals.requests, 1);
        assert.equal(own.topBlockedIps.some((x) => x.ip === '203.0.113.66'), false, 'a blocked IP of another workspace in the default view');
        const summary = (await admin(s.ctx, 'GET', '/api/summary?scope=workspace')).json;
        assert.equal(summary.live.metrics.totals.requests, 1);
        assert.equal((await admin(s.ctx, 'GET', '/api/metrics/history?range=1h&scope=workspace')).status, 200);
    } finally {
        await s.close();
    }
});

test('rate limits: the same client is counted per workspace; a global ban covers both', async () => {
    const s = await setup({ config: { rateLimit: { limit: 5, window: 60000 }, rateLimitBanMultiplier: 0 } });
    try {
        s.b.settings.update({ rateLimit: { limit: 3, window: 60000 }, rateLimitBanMultiplier: 0 });
        const statuses = async (host, n, ip = IP) => {
            const out = [];
            for (let i = 0; i < n; i++) out.push((await get(s.ctx, host, '/', ip)).status);
            return out;
        };
        // B's limit is used up by B's traffic only.
        assert.deepEqual(await statuses('b.test', 5), [200, 200, 200, 429, 429]);
        assert.deepEqual(await statuses('a.test', 5), [200, 200, 200, 200, 200], 'traffic to B used up the default limit');
        assert.equal((await get(s.ctx, 'a.test')).status, 429);
        // And the default workspace's limit does not shorten B's for another client.
        assert.deepEqual(await statuses('b.test', 3, '198.51.100.21'), [200, 200, 200]);
        assert.deepEqual(await statuses('a.test', 5, '198.51.100.21'), [200, 200, 200, 200, 200]);

        // Bans: a workspace ban applies to that workspace's hosts only.
        const banned = '198.51.100.30';
        s.b.bans.ban(banned, { reason: 'b only', source: 'manual' });
        assert.equal((await get(s.ctx, 'b.test', '/', banned)).status, 403);
        assert.equal((await get(s.ctx, 'a.test', '/', banned)).status, 200);
        // A platform (global) ban applies everywhere.
        const everywhere = '198.51.100.31';
        assert.equal((await admin(s.ctx, 'POST', '/api/bans/add', { target: everywhere, reason: 'global' })).status, 200);
        assert.equal((await get(s.ctx, 'a.test', '/', everywhere)).status, 403);
        assert.equal((await get(s.ctx, 'b.test', '/', everywhere)).status, 403);
        assert.equal(s.b.bans.list().some((e) => e.target === everywhere), false, 'the global ban was copied into the workspace');
        assert.equal((await admin(s.ctx, 'GET', '/api/bans')).json.some((e) => e.target === banned), false, 'the workspace ban shows up in the platform list');

        // Whitelist: a workspace entry skips that workspace's limit, nothing else.
        const friendly = '198.51.100.40';
        s.b.settings.update({ ipWhitelist: [friendly] });
        assert.deepEqual(await statuses('b.test', 6, friendly), [200, 200, 200, 200, 200, 200]);
        assert.deepEqual((await statuses('a.test', 6, friendly)).slice(-1), [429]);
        // An automatic ban from B's limiter lands in B's list.
        s.b.settings.update({ rateLimit: { limit: 1, window: 60000 }, rateLimitBanMultiplier: 2 });
        const noisy = '198.51.100.50';
        await statuses('b.test', 6, noisy);
        assert.equal(s.b.bans.isBanned(noisy), true);
        assert.equal((await get(s.ctx, 'a.test', '/', noisy)).status, 200, 'B banned a client of the default workspace');
    } finally {
        await s.close();
    }
});

test('the global safety limit sits above the workspace limits and only applies to workspace hosts', async () => {
    const s = await setup({ config: { multiUser: { enabled: true, globalRateLimit: { limit: 4, window: 60000 } }, rateLimit: { limit: 100, window: 60000 } } });
    const c = addWorkspace(s.ctx, 'C', { 'c.test': s.upstream.port });
    try {
        const ip = '198.51.100.60';
        const codes = [];
        for (const host of ['b.test', 'c.test', 'b.test', 'c.test', 'b.test', 'c.test']) codes.push((await get(s.ctx, host, '/', ip)).status);
        assert.deepEqual(codes, [200, 200, 200, 200, 429, 429]);
        assert.equal(s.b.decisions.recent({ limit: 1 })[0].trace.find((t) => t.check === 'rateLimit').detail, 'global');
        // The default workspace keeps the v3.1 limiter and nothing more.
        for (let i = 0; i < 8; i++) assert.equal((await get(s.ctx, 'a.test', '/', ip)).status, 200);
        assert.equal(c.bans.isBanned(ip), false, 'the safety limit must not ban');
    } finally {
        await s.close();
    }
});

test('sessions and access logs are per workspace', async () => {
    const s = await setup({ config: { enableAccessLogs: true } });
    try {
        await get(s.ctx, 'a.test', '/in-a');
        await get(s.ctx, 'b.test', '/in-b');
        await get(s.ctx, 'a.test', '/in-a-again');
        // Same visitor, two unrelated session ids, each stored with its workspace.
        const defaultSessions = (await admin(s.ctx, 'GET', '/api/sessions')).json;
        const bSessions = s.b.sessions.toObject();
        assert.equal(Object.keys(defaultSessions).length, 1);
        assert.equal(Object.keys(bSessions).length, 1);
        assert.equal(Object.keys(defaultSessions)[0], Object.keys(bSessions)[0], 'same fingerprint expected');
        assert.notEqual(Object.values(defaultSessions)[0], Object.values(bSessions)[0], 'one session id shared across workspaces');
        assert.equal(s.b.sessions.findIps(Object.values(defaultSessions)[0]).length, 0);

        // Log files: each workspace has its own directory and only its own lines.
        await s.b.accessLog.flush();
        const day = new Date().toISOString().slice(0, 10);
        const bLog = fs.readFileSync(path.join(s.b.logsDir(), `access-${day}.log`), 'utf8');
        assert.match(bLog, /URL: b\.test\/in-b/);
        assert.equal(bLog.includes('a.test'), false);
        assert.equal(bLog.includes(Object.values(defaultSessions)[0]), false);
        const tail = (await admin(s.ctx, 'GET', '/api/access-logs')).json.join('\n');
        assert.match(tail, /a\.test\/in-a-again/);
        assert.equal(tail.includes('b.test'), false, 'the default access log has a workspace line');
        assert.notEqual(path.resolve(s.b.logsDir()), path.resolve(s.ctx.dataDir, 'logs'));
        // A workspace can switch its own access log off.
        s.b.settings.update({ enableAccessLogs: false });
        await get(s.ctx, 'b.test', '/not-logged');
        await s.b.accessLog.flush();
        assert.equal(fs.readFileSync(path.join(s.b.logsDir(), `access-${day}.log`), 'utf8').includes('not-logged'), false);
        // Clients seen: the scoped score view only knows this workspace's visitors.
        await get(s.ctx, 'a.test', '/', '198.51.100.77');
        assert.equal(s.b.hasSeen(IP), true);
        assert.equal(s.b.hasSeen('198.51.100.77'), false);
    } finally {
        await s.close();
    }
});

test('rules: platform rules run on every host, workspace rules only on their own', async () => {
    const s = await setup();
    try {
        const block = (id, p, extra = {}) => ({ id, name: id, mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: p }] }, action: { type: 'block', status: 403 }, ...extra });
        assert.equal((await admin(s.ctx, 'POST', '/api/v1/rules', block('global-rule', '/global'))).status, 200);
        s.b.ruleStore.create(block('b-rule', '/b-only'), 'test');
        assert.equal((await get(s.ctx, 'a.test', '/global')).status, 403);
        assert.equal((await get(s.ctx, 'b.test', '/global')).status, 403, 'a platform rule did not apply to a workspace host');
        assert.equal((await get(s.ctx, 'b.test', '/b-only')).status, 403);
        assert.equal((await get(s.ctx, 'a.test', '/b-only')).status, 200, 'a workspace rule applied to another workspace');
        const d = s.b.decisions.recent({ limit: 5 }).find((x) => x.path === '/b-only');
        assert.deepEqual([d.reason, d.rule], ['rule.blocked', 'b-rule']);
        // Hit counters are per workspace.
        assert.equal(s.b.ruleEngine.hits('b-rule').h24, 1);
        assert.equal(s.ctx.app.pipeline && s.b.ruleEngine.hits('global-rule').h24, 0);
        // The built-in packs (WAF, honeypot) protect workspace hosts too.
        assert.equal((await get(s.ctx, 'b.test', '/.env')).status, 403);

        // Scope: '*' means "every host of this workspace"; a foreign host is refused.
        const code = (fn) => {
            try {
                fn();
            } catch (e) {
                return e.code;
            }
            return null;
        };
        assert.equal(code(() => s.b.ruleStore.create(block('ok-scope', '/x', { scope: { hosts: ['b.test'] } }), 't')), null);
        for (const hosts of [['a.test'], ['b.test', 'a.test'], ['*.test'], ['nobody.test'], ['?.test']]) {
            assert.equal(code(() => s.b.ruleStore.create(block('bad-scope', '/x', { scope: { hosts } }), 't')), 'rule.scope.foreign', JSON.stringify(hosts));
        }
        // A route action cannot send traffic to another workspace's upstream.
        const route = (to) => ({ id: 'route-rule', name: 'r', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/r' }] }, action: { type: 'route', to } });
        assert.equal(code(() => s.b.ruleStore.create(route('a.test'), 't')), 'rule.action.route');
        assert.equal(code(() => s.b.ruleStore.create(route('b.test'), 't')), null);
        // Candidate sets go through the same validation.
        assert.equal(code(() => s.b.ruleStore.validate([block('x', '/x', { scope: { hosts: ['a.test'] } })], {})), 'rule.scope.foreign');
        // Rule files are separate.
        assert.equal(JSON.stringify((await admin(s.ctx, 'GET', '/api/v1/rules')).json).includes('b-rule'), false);
        assert.equal(JSON.stringify(s.b.ruleStore.get()).includes('global-rule'), false);
        assert.equal(fs.existsSync(path.join(s.b.ctx.dir, 'rules.json')), true);
    } finally {
        await s.close();
    }
});

test('what-if runs are confined to the caller workspace', async () => {
    const s = await setup();
    try {
        const pipeline = s.ctx.app.pipeline;
        const fake = (host) => ({ url: '/', method: 'GET', headers: { host, 'user-agent': 'Mozilla/5.0 test' }, socket: { remoteAddress: IP } });
        const client = { ip: IP, peer: IP, viaCloudflare: true };
        const run = (host, workspace) => pipeline.evaluate(fake(host), { dryRun: true, client, workspace });
        assert.equal(run('b.test', s.b).action, 'proxy');
        assert.equal(run('a.test', null).action, 'proxy');
        // The other workspace's hosts look unknown, exactly like a host nobody has.
        for (const [host, workspace] of [['a.test', s.b], ['b.test', null], ['nobody.test', s.b], ['nobody.test', null]]) {
            const d = run(host, workspace);
            assert.deepEqual([d.action, d.status, d.reason], ['reject', 404, 'host.unknown'], `${host}`);
            assert.equal(JSON.stringify(d.ctx.trace).includes('3'), false, 'the trace of a foreign host shows its port');
        }
        // The legacy what-if endpoint is the default workspace's.
        const r = await admin(s.ctx, 'POST', '/api/decisions/test', { ip: IP, host: 'b.test', url: '/', userAgent: 'Mozilla/5.0 test' });
        assert.deepEqual([r.json.action, r.json.reason], ['reject', 'host.unknown']);
    } finally {
        await s.close();
    }
});

test('quotas: routes, rules, requests per second, connections, suspension', async () => {
    const slow = await startUpstream((req, res) => setTimeout(() => res.end('ok'), 150));
    const s = await setup({ quotas: { maxRoutes: 2, maxRules: 1 } });
    try {
        const ws = s.ctx.app.workspaces;
        assert.equal(ws.setRoute(s.b, 'b2.test', String(slow.port)).ok, true);
        assert.deepEqual(ws.setRoute(s.b, 'b3.test', '3000'), { ok: false, error: 'quota' });
        assert.equal(ws.setRoute(s.b, 'b2.test', String(slow.port)).ok, true, 'changing an existing route must not count against the quota');
        // A host belongs to one workspace.
        assert.deepEqual(ws.setRoute(s.b, 'a.test', '3000'), { ok: false, error: 'taken' });
        assert.deepEqual(ws.setRoute(s.b, 'not a host', '3000'), { ok: false, error: 'domain' });
        const c = addWorkspace(s.ctx, 'C', {});
        assert.deepEqual(ws.setRoute(c, 'b.test', '3000'), { ok: false, error: 'taken' });

        const rule = (id) => ({ id, name: id, when: { all: [{ field: 'path', op: 'eq', value: `/${id}` }] }, action: { type: 'log' } });
        s.b.ruleStore.create(rule('one'), 't');
        assert.throws(() => s.b.ruleStore.create(rule('two'), 't'), (e) => e.code === 'rule.set.tooMany');

        // Connections: one in flight, the second is turned away.
        s.ctx.app.registry.updateWorkspace(s.b.id, { quotas: { maxConnections: 1 } });
        ws.sync();
        const [r1, r2] = await Promise.all([get(s.ctx, 'b2.test', '/1'), new Promise((r) => setTimeout(r, 30)).then(() => get(s.ctx, 'b2.test', '/2'))]);
        assert.deepEqual([r1.status, r2.status], [200, 503]);
        assert.equal(r2.headers['retry-after'], '1');
        assert.equal(s.b.inFlight(), 0, 'the slot was not given back');
        assert.equal((await get(s.ctx, 'b2.test', '/3')).status, 200);
        assert.equal((await get(s.ctx, 'a.test')).status, 200, 'the quota of B touched the default workspace');

        // Requests per second (soft budget).
        s.ctx.app.registry.updateWorkspace(s.b.id, { quotas: { maxConnections: 0, requestsPerSecond: 2 } });
        ws.sync();
        const burst = await Promise.all([1, 2, 3, 4, 5].map((i) => get(s.ctx, 'b.test', `/${i}`)));
        assert.equal(burst.filter((r) => r.status === 200).length, 2);
        assert.equal(burst.filter((r) => r.status === 503).length, 3);
        assert.equal(s.b.decisions.recent({ limit: 1, blockedOnly: true })[0].reason, 'workspace.busy');

        // Suspended: the workspace's hosts answer 503; others are untouched.
        s.ctx.app.registry.updateWorkspace(s.b.id, { status: 'suspended', quotas: { requestsPerSecond: 0 } });
        ws.sync();
        const sus = await get(s.ctx, 'b.test');
        assert.equal(sus.status, 503);
        assert.equal(s.b.decisions.get(sus.headers['x-request-id']).reason, 'workspace.suspended');
        assert.equal((await get(s.ctx, 'a.test')).status, 200);
        s.ctx.app.registry.updateWorkspace(s.b.id, { status: 'active' });
        ws.sync();
        assert.equal((await get(s.ctx, 'b.test')).status, 200);

        // A workspace cannot raise its per-client limit above the quota.
        s.ctx.app.registry.updateWorkspace(s.b.id, { quotas: { rateLimitMax: 50 } });
        ws.sync();
        assert.throws(() => s.b.settings.update({ rateLimit: { limit: 51, window: 60000 } }), (e) => e.quota === true);
        s.b.settings.update({ rateLimit: { limit: 50, window: 60000 } });
        assert.equal(s.b.settings.get().rateLimit.limit, 50);
    } finally {
        await s.close();
        await slow.close();
    }
});

test('a host assigned twice by a hand-edited file goes to the first owner, never to both', async () => {
    const s = await setup();
    try {
        const c = addWorkspace(s.ctx, 'C', { 'c.test': s.upstream.port });
        // Someone edits C's route file to claim B's host and a default host.
        fs.writeFileSync(path.join(c.ctx.dir, 'vhosts.json'), JSON.stringify({ 'c.test': String(s.upstream.port), 'b.test': '1', 'a.test': '1' }));
        s.ctx.app.reload();
        assert.equal(s.ctx.app.workspaces.byHost('b.test'), s.b);
        assert.equal(s.ctx.app.workspaces.byHost('a.test'), undefined);
        assert.deepEqual(s.ctx.app.workspaces.conflicts().map((x) => x.host).sort(), ['a.test', 'b.test']);
        assert.equal((await get(s.ctx, 'b.test')).status, 200);
        assert.equal((await get(s.ctx, 'a.test')).status, 200);
        assert.equal((await get(s.ctx, 'c.test')).status, 200);
    } finally {
        await s.close();
    }
});

test('workspaces survive a restart and are served with multi-user mode off', async () => {
    const upstream = await startUpstream();
    const dataDir = makeDataDir({ vhosts: { 'a.test': String(upstream.port) } });
    const listen = { proxyPort: 0, proxyHost: '127.0.0.1', dashboardPort: 0, dashboardHost: '127.0.0.1', httpsPort: 0, httpsHost: '127.0.0.1' };
    const opts = { dataDir, silent: true, detectPublicIp: false, refreshCloudflareRanges: false };
    let app = createApp(opts);
    let ports = await app.start(listen);
    try {
        assert.equal(app.getConfig().multiUser.enabled, false);
        const ws = app.registry.createWorkspace({ name: 'B' });
        app.workspaces.sync();
        const rt = app.workspaces.get(ws.id);
        app.workspaces.setRoute(rt, 'b.test', String(upstream.port));
        rt.bans.ban('198.51.100.9', { reason: 'kept', source: 'manual' });
        assert.equal((await request(ports.proxy, { headers: from('b.test') })).status, 200);
        const sid = Object.values(rt.sessions.toObject())[0];
        await app.close();

        app = createApp(opts);
        ports = await app.start(listen);
        const again = app.workspaces.get(ws.id);
        assert.ok(again, 'the workspace is gone after a restart');
        assert.equal((await request(ports.proxy, { headers: from('b.test') })).status, 200);
        assert.equal((await request(ports.proxy, { headers: from('b.test', '198.51.100.9') })).status, 403);
        assert.equal(Object.values(again.sessions.toObject())[0], sid, 'the session id changed across a restart');
        assert.equal(again.metrics.snapshot().totals.requests >= 1, true);
        // Files are where the layout says, with tight permissions.
        const dir = path.join(dataDir, 'workspaces', ws.id);
        for (const f of ['vhosts.json', 'blacklist.json', 'dpsessions.json', 'logs']) assert.equal(fs.existsSync(path.join(dir, f)), true, f);
        if (process.platform !== 'win32') assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
        // Removing the workspace removes its runtime, index entries and files.
        app.workspaces.removeRoute(again, 'b.test');
        app.registry.removeWorkspace(ws.id);
        await app.workspaces.destroy(ws.id);
        assert.equal(fs.existsSync(dir), false);
        assert.equal((await request(ports.proxy, { headers: from('b.test') })).status, 404);
        assert.equal((await request(ports.proxy, { headers: from('a.test') })).status, 200);
    } finally {
        await app.close();
        await upstream.close();
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

test('microcache: per-owner byte budget, statistics and purge', () => {
    let clock = 0;
    const cache = createMicrocache({ now: () => clock, maxBytes: 1024 * 1024 });
    const route = { options: { microcache: { enabled: true, ttl: 10 } } };
    const store = (host, p, size, owner, budget) => {
        const r = cache.lookup({ method: 'GET', url: p, headers: {} }, route, host, { owner, budget });
        assert.equal(r.type, 'miss');
        assert.equal(r.capture.begin(200, { 'content-type': 'text/plain' }), true);
        r.capture.data(Buffer.alloc(size, 1));
        r.capture.end();
    };
    const hit = (host, p, owner) => cache.lookup({ method: 'GET', url: p, headers: {} }, route, host, { owner }).type;
    const budget = 4000;
    store('b.test', '/1', 1000, 'ws_b', budget);
    store('b.test', '/2', 1000, 'ws_b', budget);
    store('a.test', '/1', 1000, null, 0);
    store('c.test', '/1', 1000, 'ws_c', budget);
    assert.equal(cache.statsFor('ws_b').entries, 2);
    // Over budget: B's own oldest entry goes, nobody else's.
    store('b.test', '/3', 1000, 'ws_b', budget);
    assert.equal(cache.statsFor('ws_b').entries, 2);
    assert.ok(cache.statsFor('ws_b').bytes <= budget);
    assert.equal(hit('b.test', '/1', 'ws_b'), 'miss');
    assert.equal(hit('a.test', '/1', null), 'hit');
    assert.equal(hit('c.test', '/1', 'ws_c'), 'hit');
    // One answer larger than the whole budget is not kept at all.
    const big = cache.lookup({ method: 'GET', url: '/big', headers: {} }, route, 'b.test', { owner: 'ws_b', budget });
    big.capture.begin(200, {});
    big.capture.data(Buffer.alloc(5000, 1));
    big.capture.end();
    assert.equal(hit('b.test', '/big', 'ws_b'), 'miss');
    // Statistics are per owner.
    assert.equal(cache.statsFor('ws_c').hits, 1);
    assert.equal(cache.statsFor('ws_c').stores, 1);
    assert.equal(cache.statsFor('nobody').entries, 0);
    // Purge confined to an owner: C cannot purge B's or the default entries,
    // even by naming their host.
    assert.equal(cache.purge('b.test', null, 'ws_c'), 0);
    assert.equal(cache.purge('a.test', null, 'ws_c'), 0);
    assert.equal(cache.purge(null, null, 'ws_c'), 1);
    assert.equal(cache.statsFor('ws_c').entries, 0);
    assert.equal(hit('a.test', '/1', null), 'hit');
    assert.equal(cache.purge(null, null, null), 1, 'the default workspace purges only its own entries');
    assert.ok(cache.statsFor('ws_b').entries >= 1);
    cache.forgetOwner('ws_b');
    assert.equal(cache.size(), 0);
});

test('storage: documents are keyed by workspace in both backends; a 3.1 SQLite file is upgraded', { skip: !sqliteAvailable() && 'node:sqlite not available' }, () => {
    const dataDir = makeDataDir();
    const fileOf = (id) => (name) => path.join(dataDir, `${id}-${name}.json`);
    try {
        // A 3.1 database: table without the workspace column.
        const { DatabaseSync } = require('node:sqlite');
        const db = new DatabaseSync(path.join(dataDir, 'dasiiproxy.db'));
        db.exec('CREATE TABLE docs (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated INTEGER NOT NULL)');
        db.prepare('INSERT INTO docs (name, value, updated) VALUES (?, ?, ?)').run('dpsessions', JSON.stringify({ fp: 'old-default' }), 1);
        db.close();
        for (const kind of ['sqlite', 'json']) {
            const st = createStorage({ dataDir, kind });
            assert.equal(st.kind, kind);
            if (kind === 'sqlite') assert.deepEqual(st.read('dpsessions').value, { fp: 'old-default' }, 'the 3.1 rows must become the default workspace');
            const a = st.scoped('ws_' + 'a'.repeat(20), fileOf('a'));
            const b = st.scoped('ws_' + 'b'.repeat(20), fileOf('b'));
            a.writeNow('dpsessions', { fp: 'in-a' });
            b.writeNow('dpsessions', { fp: 'in-b' });
            st.writeNow('stats', { hours: [] });
            assert.deepEqual(a.read('dpsessions').value, { fp: 'in-a' });
            assert.deepEqual(b.read('dpsessions').value, { fp: 'in-b' });
            assert.equal(a.read('stats').value, undefined);
            assert.deepEqual(st.read('stats').value, { hours: [] });
            if (kind === 'sqlite') {
                a.remove();
                assert.equal(a.read('dpsessions').value, undefined);
                assert.deepEqual(b.read('dpsessions').value, { fp: 'in-b' });
                assert.deepEqual(st.read('dpsessions').value, { fp: 'old-default' });
            }
            st.close();
        }
    } finally {
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

test('/metrics: workspace series carry only the workspace id as a label', async () => {
    const s = await setup();
    try {
        await get(s.ctx, 'b.test', '/secret-path?token=abc');
        await get(s.ctx, 'b.test', '/.env');
        await new Promise((r) => setTimeout(r, 30));
        const text = (await request(s.ctx.ports.dashboard, { path: '/metrics' })).text;
        assert.match(text, new RegExp(`dasii_workspace_requests_total\{workspace="${s.b.id}"\} 2`));
        assert.match(text, new RegExp(`dasii_workspace_blocked_total\{workspace="${s.b.id}"\} 1`));
        const labelled = text.split('\n').filter((l) => l.startsWith('dasii_workspace_'));
        assert.ok(labelled.length >= 5);
        for (const line of labelled) assert.match(line, /^dasii_workspace_[a-z_]+\{workspace="ws_[a-f0-9]{20}"\} \d+$/);
        for (const leak of ['b.test', 'secret-path', IP]) assert.equal(text.includes(leak), false, `metrics name ${leak}`);
    } finally {
        await s.close();
    }
});

test('a workspace whitelist entry lifts only the workspace controls, never the platform gates', async () => {
    const s = await setup({ config: { multiUser: { enabled: true, globalRateLimit: { limit: 3, window: 60000 } } } });
    try {
        const friendly = '198.51.100.90';
        s.b.settings.update({ ipWhitelist: [friendly], rateLimit: { limit: 1, window: 60000 }, rateLimitBanMultiplier: 0 });
        s.b.ruleStore.create({ id: 'ws-block', name: 'x', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/ws-blocked' }] }, action: { type: 'block', status: 403 } }, 't');
        await admin(s.ctx, 'POST', '/api/v1/rules', { id: 'platform-block', name: 'x', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/platform-blocked' }] }, action: { type: 'block', status: 403 } });
        // The workspace's own limiter (1 per minute) is lifted for its whitelisted client.
        assert.equal((await get(s.ctx, 'b.test', '/', friendly)).status, 200);
        assert.equal((await get(s.ctx, 'b.test', '/', friendly)).status, 200);
        assert.equal((await get(s.ctx, 'b.test', '/', '198.51.100.92')).status, 200);
        assert.equal((await get(s.ctx, 'b.test', '/', '198.51.100.92')).status, 429, 'the workspace limit is not active');
        // Platform rules still apply to it (3rd request of this client).
        assert.equal((await get(s.ctx, 'b.test', '/platform-blocked', friendly)).status, 403);
        // So does the platform's global safety limit (3 per minute): the 4th is refused.
        const fourth = await get(s.ctx, 'b.test', '/', friendly);
        assert.equal(fourth.status, 429);
        assert.equal(s.b.decisions.get(fourth.headers['x-request-id']).trace.find((x) => x.check === 'rateLimit').detail, 'global');
        // Platform rules and the workspace's own rules apply to whitelisted clients as in 3.1.
        const other = '198.51.100.93';
        s.b.settings.update({ ipWhitelist: [friendly, other] });
        assert.equal((await get(s.ctx, 'b.test', '/platform-blocked', other)).status, 403);
        assert.equal((await get(s.ctx, 'b.test', '/ws-blocked', other)).status, 403);
        // Built-in packs (honeypot) are the platform's: a workspace whitelist does not switch them off.
        assert.equal((await get(s.ctx, 'b.test', '/.env', other)).status, 403, 'a workspace whitelist switched the platform packs off');
        // Global maintenance applies to the workspace-whitelisted client too.
        await admin(s.ctx, 'POST', '/api/config', { maintenanceMode: true });
        assert.equal((await get(s.ctx, 'b.test', '/', '198.51.100.91')).status, 503);
        s.b.settings.update({ ipWhitelist: ['198.51.100.91'] });
        assert.equal((await get(s.ctx, 'b.test', '/', '198.51.100.91')).status, 503);
    } finally {
        await s.close();
    }
});
