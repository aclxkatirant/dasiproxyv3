'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const { canonicalIp, parseCidr, createIpResolver, fetchCloudflareRanges } = require('../src/security/ip');
const { startApp, startUpstream, request, cfHeaders, BROWSER_UA } = require('./helpers');

const fakeReq = (remoteAddress, headers = {}) => ({ socket: { remoteAddress }, headers });

describe('canonicalIp', () => {
    test('accepts and normalizes valid addresses', () => {
        assert.equal(canonicalIp(' 1.2.3.4 '), '1.2.3.4');
        assert.equal(canonicalIp('::ffff:10.0.0.1'), '10.0.0.1');
        assert.equal(canonicalIp('::FFFF:0a00:0001'), '10.0.0.1');
        assert.equal(canonicalIp('2001:0DB8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
        assert.equal(canonicalIp('[2001:db8::1]'), '2001:db8::1');
    });
    test('rejects junk, lists and zone ids', () => {
        for (const bad of ['', 'abc', '1.2.3.4, 5.6.7.8', '1.2.3', '999.1.1.1', 'fe80::1%eth0', undefined, 42]) {
            assert.equal(canonicalIp(bad), null, String(bad));
        }
    });
    test('parseCidr validates prefixes', () => {
        assert.deepEqual(parseCidr('10.0.0.0/8'), { ip: '10.0.0.0', prefix: 8, family: 'ipv4' });
        assert.equal(parseCidr('10.0.0.0/33'), null);
        assert.equal(parseCidr('10.0.0.0/8/1'), null);
        assert.equal(parseCidr('2001:db8::/129'), null);
    });
});

describe('resolver', () => {
    const resolver = createIpResolver({ getSettings: () => ({}) });

    test('a spoofed CF-Connecting-IP from a non-Cloudflare peer is ignored', () => {
        const r = resolver.resolve(
            fakeReq('203.0.113.5', { 'cf-connecting-ip': '8.8.8.8', 'x-forwarded-for': '8.8.4.4', 'cf-ray': 'x' })
        );
        assert.deepEqual(r, { ip: '203.0.113.5', peer: '203.0.113.5', viaCloudflare: false });
    });
    test('a Cloudflare peer (IPv4, mapped IPv4, IPv6) is trusted', () => {
        assert.equal(resolver.resolve(fakeReq('173.245.48.10', { 'cf-connecting-ip': '8.8.8.8' })).ip, '8.8.8.8');
        assert.equal(resolver.resolve(fakeReq('::ffff:162.158.1.1', { 'cf-connecting-ip': '8.8.8.8' })).viaCloudflare, true);
        assert.equal(resolver.resolve(fakeReq('2606:4700::1', { 'cf-connecting-ip': '2001:DB8::5' })).ip, '2001:db8::5');
    });
    test('an invalid header from Cloudflare falls back to the peer', () => {
        const r = resolver.resolve(fakeReq('173.245.48.10', { 'cf-connecting-ip': '<script>' }));
        assert.equal(r.ip, '173.245.48.10');
    });
    test('a generic trusted proxy cannot pass a client-supplied CF-Connecting-IP', () => {
        const r3 = createIpResolver({ getSettings: () => ({ trustedProxies: ['10.0.0.1'] }) });
        // Client went straight to nginx (last hop is the client) and forged the header.
        const forged = r3.resolve(
            fakeReq('10.0.0.1', { 'cf-connecting-ip': '8.8.8.8', 'x-forwarded-for': '203.0.113.9' })
        );
        assert.deepEqual(forged, { ip: '203.0.113.9', peer: '10.0.0.1', viaCloudflare: false });
        // Cloudflare -> nginx: the last hop is a CF edge, so the header is genuine.
        const real = r3.resolve(
            fakeReq('10.0.0.1', { 'cf-connecting-ip': '8.8.8.8', 'x-forwarded-for': '1.1.1.1, 173.245.48.7' })
        );
        assert.deepEqual(real, { ip: '8.8.8.8', peer: '10.0.0.1', viaCloudflare: true });
    });
    test('tunnel proxies forward CF-Connecting-IP; overrides replace the CF list', () => {
        const r2 = createIpResolver({
            getSettings: () => ({ cloudflareTunnelProxies: ['10.0.0.0/8'], cloudflareRanges: ['192.0.2.0/24'] }),
        });
        assert.equal(r2.resolve(fakeReq('10.1.2.3', { 'cf-connecting-ip': '8.8.8.8' })).ip, '8.8.8.8');
        assert.equal(r2.resolve(fakeReq('192.0.2.9', { 'cf-connecting-ip': '8.8.8.8' })).viaCloudflare, true);
        assert.equal(r2.resolve(fakeReq('173.245.48.10', { 'cf-connecting-ip': '8.8.8.8' })).viaCloudflare, false);
    });
});

describe('range refresh', () => {
    test('valid lists are accepted, broken ones are refused', async () => {
        const good = (url) => Promise.resolve(url.endsWith('v4') ? '1.0.0.0/24\n2.0.0.0/16\n' : '2001:db8::/32\n');
        const r = await fetchCloudflareRanges(good);
        assert.deepEqual(r.ipv4, ['1.0.0.0/24', '2.0.0.0/16']);
        await assert.rejects(fetchCloudflareRanges(() => Promise.resolve('<html>oops</html>')));
        await assert.rejects(fetchCloudflareRanges((u) => Promise.resolve(u.endsWith('v4') ? '' : '2001:db8::/32')));
    });
    test('a failed refresh keeps the current list', async () => {
        const r = createIpResolver({ fetcher: () => Promise.reject(new Error('down')) });
        assert.equal(await r.refresh(), false);
        assert.equal(r.isCloudflareIp('173.245.48.1'), true);
    });
});

describe('proxy integration', () => {
    let upstream;
    let ctx;
    let strict;
    before(async () => {
        upstream = await startUpstream();
        const vhosts = { 'site.test': String(upstream.port) };
        // ctx trusts 127.0.0.1 as a proxy hop; strict trusts nothing local.
        ctx = await startApp({ vhosts, blacklist: ['198.51.100.66'] });
        strict = await startApp({ vhosts, config: { cloudflareTunnelProxies: [] } });
    });
    after(async () => {
        await ctx.close();
        await strict.close();
        await upstream.close();
    });

    test('spoofed cf-ray + CF-Connecting-IP from a non-Cloudflare peer is rejected', async () => {
        const res = await request(strict.ports.proxy, { headers: cfHeaders('site.test') });
        assert.equal(res.status, 403);
    });
    test('a trusted hop without CF-Connecting-IP is rejected while requireCloudflare is on', async () => {
        const res = await request(ctx.ports.proxy, {
            headers: { host: 'site.test', 'cf-ray': 'x', 'user-agent': BROWSER_UA },
        });
        assert.equal(res.status, 403);
    });
    test('the blacklist applies to the verified client IP', async () => {
        const res = await request(ctx.ports.proxy, {
            headers: cfHeaders('site.test', { 'cf-connecting-ip': '198.51.100.66' }),
        });
        assert.equal(res.status, 403);
    });
    test('requireCloudflare=false serves direct traffic and ignores forwarded headers', async () => {
        const open = await startApp({
            vhosts: { 'site.test': String(upstream.port) },
            config: { requireCloudflare: false, cloudflareTunnelProxies: [] },
            blacklist: ['127.0.0.1'],
        });
        try {
            // The header claims a clean IP, but the real peer 127.0.0.1 is banned.
            const res = await request(open.ports.proxy, {
                headers: cfHeaders('site.test', { 'cf-connecting-ip': '8.8.8.8' }),
            });
            assert.equal(res.status, 403);
        } finally {
            await open.close();
        }
    });
    test('a WebSocket upgrade from a non-Cloudflare peer is refused', async () => {
        const result = await new Promise((resolve) => {
            const req = http.request({
                host: '127.0.0.1',
                port: strict.ports.proxy,
                headers: { ...cfHeaders('site.test'), connection: 'Upgrade', upgrade: 'websocket' },
            });
            req.on('upgrade', () => resolve('upgraded'));
            req.on('response', (r) => resolve(r.statusCode));
            req.on('error', () => resolve('closed'));
            req.end();
        });
        assert.equal(result, 'closed');
    });
});
