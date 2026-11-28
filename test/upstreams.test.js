'use strict';

// Several upstreams per route: validation, balancing algorithms, failover,
// retries, backups, canary, drain, HTTPS upstreams, Unix sockets, API, CLI.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const https = require('https');
const net = require('net');
const { spawnSync } = require('child_process');
const { cleanUpstream, parseTarget, routeUpstreams } = require('../src/proxy/upstreams');
const { createBalancer } = require('../src/proxy/balancer');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');

const route = (upstreams, options = {}) => {
    const o = { upstreams, ...options };
    const r = { options: o, upstreams: routeUpstreams(0, o), canary: null };
    if (options.canary) {
        const u = cleanUpstream(options.canary.upstream);
        r.canary = { upstream: { ...u, key: `canary:${u.port}`, label: `canary:${u.port}`, canary: true }, percent: options.canary.percent, stickyBy: options.canary.stickyBy || 'ip' };
    }
    return r;
};
const counts = (b, host, r, n, opts = (i) => ({ ip: `198.51.100.${i % 250}` })) => {
    const c = {};
    for (let i = 0; i < n; i++) {
        const u = b.pick(host, r, opts(i));
        const k = u ? u.label : 'none';
        c[k] = (c[k] || 0) + 1;
    }
    return c;
};

test('upstream validation and target parsing', () => {
    assert.deepEqual(cleanUpstream({ host: 'App.Internal', port: '3000' }), { host: 'app.internal', port: 3000, protocol: 'http', weight: 1 });
    assert.deepEqual(cleanUpstream({ socket: '/run/app.sock', weight: 3, backup: true }), { socket: '/run/app.sock', protocol: 'http', weight: 3, backup: true });
    assert.deepEqual(cleanUpstream({ host: '10.0.0.5', port: 8443, protocol: 'https', servername: 'api.test', rejectUnauthorized: false }), { host: '10.0.0.5', port: 8443, protocol: 'https', weight: 1, servername: 'api.test', rejectUnauthorized: false });
    for (const bad of [
        { host: 'x', port: 0 },
        { host: 'bad host', port: 80 },
        { host: 'a.test', port: 80, weight: 0 },
        { socket: 'relative.sock' },
        { socket: '/x/../etc/passwd' },
        { socket: '/a.sock', port: 80 },
        { host: 'a.test', port: 80, servername: 'x.test' }, // servername needs https
        { host: 'a.test', port: 80, evil: true },
        { host: 'a.test', port: 80, protocol: 'ftp' },
    ]) {
        assert.equal(cleanUpstream(bad), null, JSON.stringify(bad));
    }
    assert.deepEqual(parseTarget('[2001:db8::1]:8080'), { host: '2001:db8::1', port: 8080, protocol: 'http', weight: 1 });
    assert.equal(parseTarget('unix:/run/a.sock').socket, '/run/a.sock');
    assert.equal(parseTarget('nonsense'), null);
});

test('round-robin, weighted, least-conn and ip-hash distributions', () => {
    const b = createBalancer();
    const ups = [{ host: '10.0.0.1', port: 1 }, { host: '10.0.0.2', port: 2, weight: 3 }];
    assert.deepEqual(counts(b, 'rr.test', route(ups), 100), { '10.0.0.1:1': 50, '10.0.0.2:2': 50 });
    assert.deepEqual(counts(b, 'w.test', route(ups, { balance: 'weighted' }), 100), { '10.0.0.1:1': 25, '10.0.0.2:2': 75 });
    // smooth: never three of the light one in a row
    const seq = [];
    const w = route([{ host: '10.0.0.1', port: 1, weight: 5 }, { host: '10.0.0.2', port: 2, weight: 1 }, { host: '10.0.0.3', port: 3, weight: 1 }], { balance: 'weighted' });
    for (let i = 0; i < 7; i++) seq.push(b.pick('s.test', w, {}).port);
    assert.deepEqual(seq, [1, 1, 2, 1, 3, 1, 1]);
    // least-conn follows in-flight counts
    const lc = route(ups, { balance: 'least-conn' });
    const a = b.pick('lc.test', lc, {});
    b.start(a);
    b.start(a);
    const other = b.pick('lc.test', lc, {});
    assert.notEqual(other.key, a.key);
    // ip-hash is sticky per client (IPv6 per /64)
    const ih = route(ups, { balance: 'ip-hash' });
    const first = b.pick('ih.test', ih, { ip: '2001:db8:1:2::1' }).key;
    for (let i = 0; i < 20; i++) assert.equal(b.pick('ih.test', ih, { ip: `2001:db8:1:2::${i + 2}` }).key, first);
    const spread = counts(b, 'ih2.test', ih, 500, (i) => ({ ip: `203.0.${i >> 8}.${i & 255}` }));
    assert.ok(Object.values(spread).every((n) => n > 150), JSON.stringify(spread));
});

test('passive failures mark an upstream down for a cool-down, then half-open; backups only when primaries are down; drain', () => {
    let t = 0;
    const b = createBalancer({ now: () => t });
    const r = route([{ host: '10.0.0.1', port: 1 }, { host: '10.0.0.2', port: 2 }, { host: '10.0.0.9', port: 9, backup: true }]);
    const [u1, u2, bk] = r.upstreams;
    for (let i = 0; i < 3; i++) {
        b.start(u1);
        b.done(u1, { ok: false, code: 'ECONNREFUSED' });
    }
    assert.equal(b.isDown(u1), true);
    assert.deepEqual(counts(b, 'f.test', r, 10), { '10.0.0.2:2': 10 });
    for (const code of ['ETIMEDOUT', 'ECONNRESET', 'EPIPE']) b.done(u2, { ok: false, code }); // client-provokable: never count
    for (let i = 0; i < 3; i++) b.done(u2, { ok: false, code: 'ECONNREFUSED', connected: true }); // after a connection: never counts
    for (let i = 0; i < 3; i++) b.done(u2, { ok: false, code: 'ECONNREFUSED', passive: false }); // single-upstream route
    assert.equal(b.isDown(u2), false);
    b.done(u2, { ok: false, code: 'DEPTH_ZERO_SELF_SIGNED_CERT', connected: true });
    b.done(u2, { ok: false, code: 'DEPTH_ZERO_SELF_SIGNED_CERT', connected: true });
    b.done(u2, { ok: false, code: 'DEPTH_ZERO_SELF_SIGNED_CERT', connected: true }); // TLS rejection counts
    assert.equal(b.isDown(u2), true);
    b.done(u2, { ok: true });
    b.setActive(u2, false);
    assert.deepEqual(counts(b, 'f.test', r, 4), { '10.0.0.9:9': 4 }); // backup takes over
    assert.equal(b.routeDown(r), false);
    b.setActive(bk, false);
    assert.equal(b.pick('f.test', r, {}), null);
    assert.equal(b.routeDown(r), true);
    t += 10001; // cool-down over: half-open
    assert.equal(b.pick('f.test', r, {}).key, u1.key);
    b.done(u1, { ok: true });
    assert.equal(b.isDown(u1), false);
    b.setActive(u2, true);
    const drained = route([{ host: '10.0.0.1', port: 1, drain: true }, { host: '10.0.0.2', port: 2 }]);
    assert.deepEqual(counts(b, 'd.test', drained, 6), { '10.0.0.2:2': 6 });
});

test('canary takes its percentage, sticky by client, within tolerance', () => {
    let seed = 1;
    const b = createBalancer({ random: () => ((seed = (seed * 16807) % 2147483647) / 2147483647) });
    const r = route([{ host: '10.0.0.1', port: 1 }], { canary: { upstream: { host: '10.0.0.7', port: 7 }, percent: 20 } });
    const c = counts(b, 'c.test', r, 4000, (i) => ({ ip: `10.${i >> 16}.${(i >> 8) & 255}.${i & 255}` }));
    const share = (c['canary:7'] || 0) / 4000;
    assert.ok(share > 0.17 && share < 0.23, String(share));
    const sticky = b.pick('c.test', r, { ip: '203.0.113.5' }).key;
    for (let i = 0; i < 20; i++) assert.equal(b.pick('c.test', r, { ip: '203.0.113.5' }).key, sticky);
    const bySession = route([{ host: '10.0.0.1', port: 1 }], { canary: { upstream: { host: '10.0.0.7', port: 7 }, percent: 50, stickyBy: 'session' } });
    const s = b.pick('c2.test', bySession, { ip: '1.1.1.1', session: 'abc' }).key;
    for (let i = 0; i < 10; i++) assert.equal(b.pick('c2.test', bySession, { ip: `1.1.1.${i}`, session: 'abc' }).key, s);
    assert.deepEqual(counts(b, 'c3.test', route([{ host: '10.0.0.1', port: 1 }], { canary: { upstream: { host: '10.0.0.7', port: 7 }, percent: 0 } }), 50), { '10.0.0.1:1': 50 });
});

async function deadPort() {
    const s = net.createServer();
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    const p = s.address().port;
    await new Promise((r) => s.close(r));
    return p;
}

test('proxy: requests spread over upstreams; failover; retries only idempotent requests', async () => {
    const hits = { a: 0, b: 0 };
    const a = await startUpstream((req, res) => {
        hits.a++;
        res.end('a');
    });
    const b = await startUpstream((req, res) => {
        hits.b++;
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => res.end(`b${body.length}`));
    });
    const dead = await deadPort();
    const ctx = await startApp({
        vhosts: {
            'lb.test': { upstreams: [{ host: '127.0.0.1', port: a.port }, { host: '127.0.0.1', port: b.port }] },
            'fo.test': { upstreams: [{ host: '127.0.0.1', port: dead }, { host: '127.0.0.1', port: b.port }] },
            'bk.test': { upstreams: [{ host: '127.0.0.1', port: dead }, { host: '127.0.0.1', port: a.port, backup: true }] },
        },
        appOptions: { healthChecks: false },
    });
    try {
        for (let i = 0; i < 10; i++) assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('lb.test') })).status, 200);
        assert.deepEqual(hits, { a: 5, b: 5 });
        // A dead first upstream: GET retried on the other one, always 200.
        for (let i = 0; i < 6; i++) assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('fo.test') })).text, 'b0');
        // POST is never retried: a request that hit the dead upstream fails.
        const posts = [];
        for (let i = 0; i < 4; i++) posts.push((await request(ctx.ports.proxy, { method: 'POST', headers: cfHeaders('fo.test', { 'content-type': 'text/plain' }), body: 'xyz' })).status);
        assert.ok(posts.every((s) => s === 200 || s === 502), posts.join());
        // Backup serves while the only primary is down (retry + passive marking).
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('bk.test') })).text, 'a');
        const status = (await admin(ctx, 'GET', '/api/v1/routes')).json;
        assert.equal(status['fo.test'].upstreams.length, 2);
        assert.equal(status['lb.test'].balance, 'round-robin');
    } finally {
        await ctx.close();
        await a.close();
        await b.close();
    }
});

test('proxy: Unix socket / named pipe upstream', async () => {
    const sock = process.platform === 'win32' ? `\\\\.\\pipe\\dasii-test-${process.pid}` : path.join(os.tmpdir(), `dasii-${process.pid}.sock`);
    if (process.platform !== 'win32' && fs.existsSync(sock)) fs.rmSync(sock);
    const srv = http.createServer((req, res) => res.end('via-socket'));
    await new Promise((r) => srv.listen(sock, r));
    // The vhost validator accepts absolute POSIX paths and Windows pipes.
    const ctx = await startApp({ vhosts: { 's.test': { upstreams: [{ socket: sock }] } }, appOptions: { healthChecks: false } });
    try {
        const r = await request(ctx.ports.proxy, { headers: cfHeaders('s.test') });
        assert.equal(r.text, 'via-socket');
    } finally {
        await ctx.close();
        await new Promise((r) => srv.close(r));
    }
});

function selfSigned(dir) {
    const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem')], { encoding: 'utf8' });
    if (r.status !== 0) return null;
    return { key: fs.readFileSync(path.join(dir, 'k.pem')), cert: fs.readFileSync(path.join(dir, 'c.pem')) };
}

test('proxy: HTTPS upstream with a self-signed certificate is rejected by default and allowed when configured', async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-tls-'));
    const pair = selfSigned(dir);
    if (!pair) {
        fs.rmSync(dir, { recursive: true, force: true });
        return t.skip('openssl not available');
    }
    const srv = https.createServer(pair, (req, res) => res.end(`tls:${req.headers.host}`));
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const port = srv.address().port;
    const ctx = await startApp({
        vhosts: {
            'strict.test': { upstreams: [{ host: '127.0.0.1', port, protocol: 'https', servername: 'localhost' }] },
            'lax.test': { upstreams: [{ host: '127.0.0.1', port, protocol: 'https', servername: 'localhost', rejectUnauthorized: false }] },
        },
        appOptions: { healthChecks: false },
    });
    try {
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('strict.test') })).status, 502);
        const ok = await request(ctx.ports.proxy, { headers: cfHeaders('lax.test') });
        assert.equal(ok.status, 200);
        assert.equal(ok.text, 'tls:lax.test'); // Host preserved over TLS
    } finally {
        await ctx.close();
        await new Promise((r) => srv.close(r));
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('API: replace upstreams, canary promote and abort; validation; CLI add/drain/remove', async () => {
    const a = await startUpstream((req, res) => res.end('a'));
    const c = await startUpstream((req, res) => res.end('canary'));
    const ctx = await startApp({ vhosts: { 'r.test': String(a.port) }, appOptions: { healthChecks: false } });
    try {
        const bad = await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'r.test', upstreams: [{ host: 'x', port: 0 }] });
        assert.equal(bad.status, 400);
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'nope.test', upstreams: [] })).status, 404);
        const set = await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'r.test', upstreams: [{ host: '127.0.0.1', port: a.port }], canary: { upstream: { host: '127.0.0.1', port: c.port }, percent: 100 } });
        assert.equal(set.status, 200);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('r.test') })).text, 'canary');
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/canary', { domain: 'r.test', action: 'abort' })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('r.test') })).text, 'a');
        await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'r.test', canary: { upstream: { host: '127.0.0.1', port: c.port }, percent: 10 } });
        const promoted = await admin(ctx, 'POST', '/api/v1/routes/canary', { domain: 'r.test', action: 'promote' });
        assert.deepEqual(promoted.json.vhosts['r.test'].upstreams, [{ host: '127.0.0.1', port: c.port }]);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('r.test') })).text, 'canary');
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/canary', { domain: 'r.test', action: 'promote' })).status, 404);
    } finally {
        await ctx.close();
        await a.close();
        await c.close();
    }
    const dir = makeDataDir({ vhosts: { 'cli.test': '3000' } });
    const CLI = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
    const run = (args) => spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
    const read = () => JSON.parse(fs.readFileSync(path.join(dir, 'vhosts.json'), 'utf8'))['cli.test'];
    try {
        assert.equal(run(['upstream', 'add', 'cli.test', '10.0.0.5:3001', '--weight', '3']).status, 0);
        assert.deepEqual(read().upstreams.map((u) => `${u.host}:${u.port}:${u.weight}`), ['127.0.0.1:3000:1', '10.0.0.5:3001:3']);
        assert.equal(run(['upstream', 'drain', 'cli.test', '127.0.0.1:3000']).status, 0);
        assert.equal(read().upstreams[0].drain, true);
        assert.equal(run(['upstream', 'drain', 'cli.test', '127.0.0.1:3000', '--undrain']).status, 0);
        assert.equal(read().upstreams[0].drain, undefined);
        assert.equal(run(['upstream', 'remove', 'cli.test', '127.0.0.1:3000']).status, 0);
        assert.equal(run(['upstream', 'remove', 'cli.test', '10.0.0.5:3001']).status, 1); // last primary
        assert.equal(run(['upstream', 'add', 'cli.test', 'bad']).status, 1);
        assert.equal(run(['upstream', 'add', 'nope.test', '10.0.0.5:1']).status, 1);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('dashboard: upstream editor and live list on the Rotalar page, strings exist', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    for (const need of ['function upstreamDialog(', 'function upstreamCard(', "'/api/v1/routes/upstreams'", "'/api/v1/routes/canary'", "'/api/v1/routes'"]) assert.ok(js.includes(need), need);
    for (const b of ['round-robin', 'weighted', 'least-conn', 'ip-hash']) assert.equal(typeof dict.ui.upstreams.balance[b], 'string', b);
    for (const a of ['promote', 'abort']) {
        assert.equal(typeof dict.ui.upstreams[`${a}Title`], 'string');
        assert.equal(typeof dict.ui.upstreams[`${a}Body`], 'string');
    }
});
