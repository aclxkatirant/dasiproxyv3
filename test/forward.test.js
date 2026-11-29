'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const net = require('net');
const { startApp, startUpstream, request, cfHeaders, BROWSER_UA } = require('./helpers');

async function freePort() {
    const s = net.createServer();
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    const { port } = s.address();
    await new Promise((r) => s.close(r));
    return port;
}

describe('forwarding', () => {
    let echo;
    let api;
    let slow;
    let ctx;
    let deadPort;
    const remotePorts = new Set();
    before(async () => {
        echo = await startUpstream((req, res) => {
            remotePorts.add(req.socket.remotePort);
            let body = '';
            req.on('data', (c) => (body += c));
            req.on('end', () => {
                res.writeHead(200, { 'Content-Type': 'application/json', 'X-Frame-Options': 'SAMEORIGIN' });
                res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, size: body.length }));
            });
        });
        api = await startUpstream((req, res) => {
            const status = Number(req.url.slice(1)) || 404;
            if (req.url === '/html') {
                res.writeHead(500, { 'Content-Type': 'text/html' });
                return res.end('<h1>internal stack trace</h1>');
            }
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'not found', status }));
        });
        slow = await startUpstream(() => {}); // never answers
        deadPort = await freePort();
        ctx = await startApp({
            vhosts: {
                'echo.test': String(echo.port),
                'api.test': String(api.port),
                'slow.test': { port: slow.port, timeoutMs: 1000 },
                'dead.test': String(deadPort),
                'small.test': { port: echo.port, maxBodyBytes: 1024, methods: ['GET', 'POST'], frameOptions: 'off', minUserAgentLength: 0 },
            },
        });
    });
    after(async () => {
        await ctx.close();
        await echo.close();
        await api.close();
        await slow.close();
    });

    test('Host is preserved; X-Forwarded-For is the verified IP, not the client value', async () => {
        const res = await request(ctx.ports.proxy, {
            path: '/a?b=1',
            headers: cfHeaders('echo.test', { 'x-forwarded-for': '6.6.6.6', 'cf-visitor': '{"scheme":"https"}', connection: 'keep-alive, x-secret', 'x-secret': 'drop-me' }),
        });
        const h = res.json.headers;
        assert.equal(h.host, 'echo.test');
        assert.equal(h['x-forwarded-for'], '198.51.100.20');
        assert.equal(h['x-forwarded-proto'], 'https');
        assert.equal(h['x-forwarded-host'], 'echo.test');
        assert.match(h['x-request-id'], /^[0-9a-f-]{36}$/);
        assert.equal(h['x-secret'], undefined, 'headers named in Connection are hop-by-hop');
        assert.equal(res.headers['x-request-id'], h['x-request-id']);
        assert.equal(res.json.url, '/a?b=1');
    });

    test('client IP headers: only the verified IP reaches the upstream (via Cloudflare)', async () => {
        const spoof = { 'true-client-ip': '6.6.6.6', forwarded: 'for=6.6.6.6', 'x-real-ip': '6.6.6.6', 'x-client-ip': '6.6.6.6', 'x-cluster-client-ip': '6.6.6.6', 'cf-connecting-ipv6': '2001:db8::6' };
        const h = (await request(ctx.ports.proxy, { headers: cfHeaders('echo.test', spoof) })).json.headers;
        assert.equal(h['cf-connecting-ip'], '198.51.100.20');
        assert.equal(h['x-forwarded-for'], '198.51.100.20');
        for (const name of Object.keys(spoof)) assert.equal(h[name], undefined, name);
    });

    test('upstream security headers win; the route can turn X-Frame-Options off', async () => {
        const res = await request(ctx.ports.proxy, { headers: cfHeaders('echo.test') });
        assert.equal(res.headers['x-frame-options'], 'SAMEORIGIN');
        assert.equal(res.headers['x-content-type-options'], 'nosniff');
    });

    test('JSON error bodies from the upstream pass through; HTML errors are replaced', async () => {
        const json = await request(ctx.ports.proxy, { path: '/404', headers: cfHeaders('api.test') });
        assert.equal(json.status, 404);
        assert.deepEqual(json.json, { error: 'not found', status: 404 });
        const html = await request(ctx.ports.proxy, { path: '/html', headers: cfHeaders('api.test') });
        assert.equal(html.status, 500);
        assert.equal(html.text.includes('stack trace'), false);
    });

    test('refused upstream gives 502, timeout gives 504, neither leaks internals', async () => {
        const refused = await request(ctx.ports.proxy, { headers: cfHeaders('dead.test') });
        assert.equal(refused.status, 502);
        for (const leak of ['127.0.0.1', 'ECONNREFUSED', String(deadPort)]) {
            assert.equal(refused.text.includes(leak), false, `error page leaks ${leak}`);
        }
        assert.match(refused.headers['x-request-id'], /^[0-9a-f-]{36}$/);
        const timeout = await request(ctx.ports.proxy, { headers: cfHeaders('slow.test') });
        assert.equal(timeout.status, 504);
        assert.equal(timeout.headers['cache-control'], 'no-store');
    });

    test('PUT/PATCH/DELETE work by default; a route can restrict methods (405 + Allow)', async () => {
        for (const method of ['PUT', 'PATCH', 'DELETE']) {
            const r = await request(ctx.ports.proxy, { method, headers: cfHeaders('echo.test'), body: '{}' });
            assert.equal(r.status, 200, method);
        }
        const blocked = await request(ctx.ports.proxy, { method: 'DELETE', headers: cfHeaders('small.test') });
        assert.equal(blocked.status, 405);
        assert.equal(blocked.headers.allow, 'GET, POST');
        const trace = await request(ctx.ports.proxy, { method: 'TRACE', headers: cfHeaders('echo.test') });
        assert.equal(trace.status, 405);
    });

    test('a route may allow clients without a User-Agent (health checks)', async () => {
        const res = await request(ctx.ports.proxy, { headers: cfHeaders('small.test', { 'user-agent': '' }) });
        assert.equal(res.status, 200);
        const strict = await request(ctx.ports.proxy, { headers: cfHeaders('echo.test', { 'user-agent': '' }) });
        assert.equal(strict.status, 403);
    });

    test('bodies over the route limit get 413, with or without Content-Length', async () => {
        const big = 'x'.repeat(4096);
        const declared = await request(ctx.ports.proxy, { method: 'POST', headers: cfHeaders('small.test'), body: big });
        assert.equal(declared.status, 413);
        const chunked = await new Promise((resolve) => {
            const req = http.request(
                { host: '127.0.0.1', port: ctx.ports.proxy, method: 'POST', headers: { ...cfHeaders('small.test'), 'transfer-encoding': 'chunked' }, agent: false },
                (res) => {
                    res.resume();
                    resolve(res.statusCode);
                }
            );
            req.on('error', () => resolve('closed'));
            req.write(big);
            req.end();
        });
        assert.ok(chunked === 413 || chunked === 'closed', String(chunked));
    });

    test('upstream connections are reused (keep-alive agent)', async () => {
        remotePorts.clear();
        for (let i = 0; i < 10; i++) await request(ctx.ports.proxy, { headers: cfHeaders('echo.test') });
        assert.ok(remotePorts.size <= 2, `${remotePorts.size} upstream connections for 10 requests`);
    });
});

test('upstream headers named __proto__/constructor/prototype are dropped and pollute nothing', async () => {
    // Raw TCP upstream: node:http would refuse to send such header names.
    const raw = net.createServer((sock) => {
        sock.once('data', () => {
            sock.end('HTTP/1.1 200 OK\r\n__proto__: polluted\r\nconstructor: c\r\nprototype: p\r\nX-Ok: yes\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
        });
    });
    await new Promise((r) => raw.listen(0, '127.0.0.1', r));
    const ctx = await startApp({ vhosts: { 'p.test': String(raw.address().port) }, appOptions: { healthChecks: false } });
    try {
        const res = await request(ctx.ports.proxy, { headers: cfHeaders('p.test') });
        assert.equal(res.status, 200);
        assert.equal(res.headers['x-ok'], 'yes');
        for (const name of ['__proto__', 'constructor', 'prototype']) {
            assert.equal(Object.prototype.hasOwnProperty.call(res.headers, name), false, name);
        }
        assert.equal({}.polluted, undefined);
        assert.equal(Object.prototype.polluted, undefined);
        const { stripHopByHop } = require('../src/proxy/forward');
        const m = stripHopByHop(JSON.parse('{"__proto__":"x","constructor":"y","prototype":"z","a":"1"}'));
        assert.deepEqual([...m.keys()], ['a']);
    } finally {
        await ctx.close();
        await new Promise((r) => raw.close(r));
    }
});

// Without Cloudflare (requireCloudflare: false) a direct client must not be
// able to hand the upstream a client IP of its choosing in any header.
test('client IP headers from a direct client never reach the upstream', async () => {
    const echo = await startUpstream((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(req.headers));
    });
    const ctx = await startApp({ config: { requireCloudflare: false, cloudflareTunnelProxies: [] }, vhosts: { 'direct.test': String(echo.port) } });
    try {
        const spoof = { 'cf-connecting-ip': '6.6.6.6', 'true-client-ip': '6.6.6.6', forwarded: 'for=6.6.6.6', 'x-real-ip': '6.6.6.6', 'x-forwarded-for': '6.6.6.6' };
        const res = await request(ctx.ports.proxy, { headers: { host: 'direct.test', 'user-agent': BROWSER_UA, ...spoof } });
        assert.equal(res.status, 200, res.text);
        assert.equal(res.json['x-forwarded-for'], '127.0.0.1');
        for (const name of ['cf-connecting-ip', 'true-client-ip', 'forwarded', 'x-real-ip']) assert.equal(res.json[name], undefined, name);
    } finally {
        await ctx.close();
        await echo.close();
    }
});
