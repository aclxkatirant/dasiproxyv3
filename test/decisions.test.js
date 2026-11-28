'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

test('decision traces explain blocks and the what-if tester changes nothing', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        const blocked = await request(ctx.ports.proxy, { path: '/x/../../etc/passwd', headers: cfHeaders('a.test') });
        assert.equal(blocked.status, 403);
        const id = blocked.headers['x-request-id'];
        const d = await admin(ctx, 'GET', `/api/decision?id=${id}`);
        assert.equal(d.status, 200);
        assert.equal(d.json.reason, 'waf.blocked');
        assert.equal(d.json.rule, 'traversal');
        assert.deepEqual(d.json.trace.at(-1), { check: 'waf', result: 'match', detail: 'traversal' });
        assert.equal((await admin(ctx, 'GET', '/api/decision?id=nope')).status, 404);

        const list = await admin(ctx, 'GET', '/api/decisions?blocked=1');
        assert.equal(list.json[0].id, id);

        const whatIf = await admin(ctx, 'POST', '/api/decisions/test', {
            ip: '203.0.113.77',
            host: 'a.test',
            url: '/wp-login.php',
            userAgent: 'Mozilla/5.0 test',
        });
        assert.equal(whatIf.json.reason, 'honeypot');
        // Dry run: no ban was created.
        const ok = await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-connecting-ip': '203.0.113.77' }) });
        assert.equal(ok.status, 200);
        assert.equal((await admin(ctx, 'POST', '/api/decisions/test', { ip: 'x', host: 'a.test' })).status, 400);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('a honeypot hit bans the client temporarily', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ config: { honeypotBanMinutes: 30 }, vhosts: { 'a.test': String(up.port) } });
    try {
        assert.equal((await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('a.test') })).status, 403);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 403);
        await ctx.app.close();
        const saved = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'blacklist.json'), 'utf8'));
        assert.equal(saved[0].source, 'honeypot');
        assert.ok(saved[0].expiresAt - Date.now() <= 30 * 60 * 1000);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('bot policy per category; fake search crawlers are refused once verified', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const verdicts = { '203.0.113.5': 'fake', '66.249.66.1': 'verified' };
    const botVerifier = { status: (ip) => verdicts[ip] || 'pending' };
    const ctx = await startApp({
        config: { botPolicy: { 'seo-tools': 'block' } },
        vhosts: { 'a.test': String(up.port) },
        appOptions: { botVerifier },
    });
    const get = async (ua, ip = '198.51.100.20') =>
        (await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'user-agent': ua, 'cf-connecting-ip': ip }) })).status;
    try {
        assert.equal(await get('Mozilla/5.0 (compatible; AhrefsBot/7.0)'), 403);
        assert.equal(await get('Mozilla/5.0 (compatible; GPTBot/1.1)'), 200);
        const gbot = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
        assert.equal(await get(gbot, '203.0.113.5'), 403);
        assert.equal(await get(gbot, '66.249.66.1'), 200);
        assert.equal(await get(gbot, '198.51.100.99'), 200); // pending: allowed while DNS runs
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('reverse DNS verifier confirms forward and reverse records', async () => {
    const { createVerifier } = require('../src/security/bots');
    const resolver = {
        reverse: async (ip) => (ip === '66.249.66.1' ? ['crawl-66-249-66-1.googlebot.com'] : ['evil.example.com']),
        lookup: async () => [{ address: '66.249.66.1' }],
    };
    const v = createVerifier({ resolver });
    assert.equal(v.status('66.249.66.1', 'Googlebot'), 'pending');
    assert.equal(v.status('203.0.113.5', 'Googlebot'), 'pending');
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(v.status('66.249.66.1', 'Googlebot'), 'verified');
    assert.equal(v.status('203.0.113.5', 'Googlebot'), 'fake');
    assert.equal(v.status('1.2.3.4', 'GPTBot'), 'unverifiable');
});

test('honeypot: no ban for browser sub-requests; a route can turn it off', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port), 'wp.test': { port: up.port, honeypot: false } } });
    try {
        const planted = await request(ctx.ports.proxy, {
            path: '/wp-login.php',
            headers: cfHeaders('a.test', { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image', 'sec-fetch-mode': 'no-cors' }),
        });
        assert.equal(planted.status, 403);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 200); // not banned
        // Repeated "sub-requests" are strikes: the third one bans.
        const sub = { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image', 'sec-fetch-mode': 'no-cors', 'cf-connecting-ip': '203.0.113.31' };
        for (let i = 0; i < 3; i++) await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('a.test', sub) });
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-connecting-ip': '203.0.113.31' }) })).status, 403);
        assert.equal((await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('wp.test') })).status, 200);
    } finally {
        await ctx.close();
        await up.close();
    }
});
