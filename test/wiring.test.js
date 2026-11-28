'use strict';

// Ban store, rate limiter, CIDR whitelist, hot reload and forwarder fixes
// wired into the running app.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { startApp, startUpstream, request, cfHeaders } = require('./helpers');
const { writeFileAtomicSync } = require('../src/util/atomic-write');
const { createVhostStore } = require('../src/config/vhosts');
const { createLogger } = require('../src/logging/logger');
const { makeDataDir } = require('./helpers');

const until = async (fn, ms = 3000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
        if (await fn()) return true;
        await new Promise((r) => setTimeout(r, 50));
    }
    return false;
};

test('rate limit follows config and auto-bans are temporary', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { rateLimit: { limit: 5, window: 60000 }, rateLimitBanMultiplier: 2 },
        vhosts: { 'a.test': String(up.port) },
    });
    try {
        const codes = [];
        for (let i = 0; i < 12; i++) codes.push((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status);
        assert.deepEqual(codes.slice(0, 5), [200, 200, 200, 200, 200]);
        assert.equal(codes[5], 429);
        assert.equal(codes[11], 403); // banned after limit * multiplier
        await ctx.app.close();
        const saved = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'blacklist.json'), 'utf8'));
        assert.equal(saved.length, 1);
        assert.equal(saved[0].target, '198.51.100.20');
        assert.equal(saved[0].source, 'rateLimit');
        assert.ok(saved[0].expiresAt > Date.now());
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('a CIDR whitelist entry overrides a ban', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({
        config: { ipWhitelist: ['198.51.100.0/24'] },
        blacklist: ['198.51.100.20'],
        vhosts: { 'a.test': String(up.port) },
    });
    try {
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 200);
        const other = await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-connecting-ip': '203.0.113.9' }) });
        assert.equal(other.status, 200);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('vhosts.json edits reload after repeated atomic saves', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ config: { hotDomainDetect: true }, vhosts: {} });
    const file = path.join(ctx.dataDir, 'vhosts.json');
    const status = async (host) => (await request(ctx.ports.proxy, { headers: cfHeaders(host) })).status;
    try {
        writeFileAtomicSync(file, JSON.stringify({ 'one.test': String(up.port) }));
        assert.ok(await until(async () => (await status('one.test')) === 200), 'first save reloaded');
        writeFileAtomicSync(file, JSON.stringify({ 'one.test': String(up.port), 'two.test': String(up.port) }));
        assert.ok(await until(async () => (await status('two.test')) === 200), 'second save reloaded');
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('body limit still applies after the upstream answers early', async () => {
    let received = 0;
    const up = await startUpstream((req, res) => {
        res.writeHead(200);
        res.write('early');
        req.on('data', (c) => (received += c.length));
        req.on('end', () => res.end());
    });
    const ctx = await startApp({ vhosts: { 'small.test': { port: up.port, maxBodyBytes: 1024 } } });
    try {
        await new Promise((resolve) => {
            const req = http.request({
                host: '127.0.0.1',
                port: ctx.ports.proxy,
                method: 'POST',
                headers: { ...cfHeaders('small.test'), 'transfer-encoding': 'chunked' },
                agent: false,
            });
            let sent = 0;
            const pump = () => {
                if (sent >= 64 * 1024 || req.destroyed) return req.end();
                sent += 4096;
                req.write(Buffer.alloc(4096));
                setTimeout(pump, 5);
            };
            // A small first chunk; the rest only after the upstream answered.
            req.on('response', (res) => {
                assert.equal(res.statusCode, 200);
                res.resume();
                res.on('error', resolve);
                res.on('close', resolve);
                pump();
            });
            req.on('error', resolve);
            req.write(Buffer.alloc(100));
        });
        await new Promise((r) => setTimeout(r, 100));
        assert.ok(received <= 1024 + 4096, `upstream got ${received} bytes`);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('plain-text upstream errors are replaced; JSON passes through', async () => {
    const up = await startUpstream((req, res) => {
        const json = req.url === '/json';
        res.writeHead(500, { 'Content-Type': json ? 'application/json' : 'text/plain' });
        res.end(json ? '{"error":"x"}' : 'Traceback: secret.py line 3');
    });
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        const plain = await request(ctx.ports.proxy, { headers: cfHeaders('a.test') });
        assert.equal(plain.status, 500);
        assert.equal(plain.text.includes('secret.py'), false);
        const json = await request(ctx.ports.proxy, { path: '/json', headers: cfHeaders('a.test') });
        assert.equal(json.text, '{"error":"x"}');
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('vhosts.set without options keeps the existing route options', () => {
    const dir = makeDataDir();
    const store = createVhostStore({ file: path.join(dir, 'vhosts.json'), log: createLogger({ silent: true }) });
    store.set('a.test', 3000, { timeoutMs: 5000 });
    store.set('a.test', 3001);
    assert.equal(store.get('a.test').port, 3001);
    assert.equal(store.get('a.test').options.timeoutMs, 5000);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('access log writes daily files and prunes old ones', async () => {
    const { createAccessLog } = require('../src/logging/access-log');
    const dir = makeDataDir();
    fs.writeFileSync(path.join(dir, 'access-2020-01-01.log'), 'old\n');
    fs.writeFileSync(path.join(dir, 'other.log'), 'keep\n');
    const t = Date.parse('2026-03-10T12:00:00Z');
    const al = createAccessLog({ dir, log: createLogger({ silent: true }), getRetentionDays: () => 14, now: () => t });
    al.write('hello');
    await al.flush();
    assert.match(fs.readFileSync(path.join(dir, 'access-2026-03-10.log'), 'utf8'), /^\[2026-03-10 12:00:00\] hello\n$/);
    assert.ok(await until(() => !fs.existsSync(path.join(dir, 'access-2020-01-01.log'))));
    assert.ok(fs.existsSync(path.join(dir, 'other.log')));
    fs.rmSync(dir, { recursive: true, force: true });
});

test('blockAIBots blocks AI crawlers but not search engines', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ config: { blockAIBots: true }, vhosts: { 'a.test': String(up.port) } });
    const ua = async (agent) => (await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'user-agent': agent }) })).status;
    try {
        assert.equal(await ua('Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)'), 403);
        assert.equal(await ua('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'), 200);
        assert.equal(await ua('Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)'), 200);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('app.reload() picks up file edits when hot reload is off', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: {} });
    try {
        fs.writeFileSync(path.join(ctx.dataDir, 'vhosts.json'), JSON.stringify({ 'r.test': String(up.port) }));
        fs.writeFileSync(path.join(ctx.dataDir, 'blacklist.json'), JSON.stringify(['203.0.113.50']));
        ctx.app.reload();
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('r.test') })).status, 200);
        const banned = await request(ctx.ports.proxy, { headers: cfHeaders('r.test', { 'cf-connecting-ip': '203.0.113.50' }) });
        assert.equal(banned.status, 403);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('cheap rejection for banned clients; full page with request ID for others', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ blacklist: ['198.51.100.20'], vhosts: { 'a.test': String(up.port) } });
    try {
        const banned = await request(ctx.ports.proxy, { headers: cfHeaders('a.test') });
        assert.equal(banned.status, 403);
        assert.ok(banned.text.length < 200);
        assert.ok(banned.text.includes(banned.headers['x-request-id']));
        const waf = await request(ctx.ports.proxy, { path: '/x/../../etc/passwd', headers: cfHeaders('a.test', { 'cf-connecting-ip': '203.0.113.4' }) });
        assert.equal(waf.status, 403);
        assert.match(waf.headers['content-type'], /text\/html/);
        assert.ok(waf.text.includes(waf.headers['x-request-id']));
        assert.doesNotMatch(waf.text, /\{\{requestId\}\}/);
        assert.match(waf.headers['content-security-policy'], /default-src 'none'/);
    } finally {
        await ctx.close();
        await up.close();
    }
});
