'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { inspect } = require('../src/proxy/waf');
const { startApp, startUpstream, request, cfHeaders } = require('./helpers');

test('WAF blocks attacks, including double-encoded ones', () => {
    assert.equal(inspect('/x/../../etc/passwd'), 'traversal');
    assert.equal(inspect('/x/%252e%252e/secret'), 'traversal');
    assert.equal(inspect('/.env'), 'dotfile');
    assert.equal(inspect('/.env.local'), 'dotfile');
    assert.equal(inspect('/.git/config'), 'dotfile');
    assert.equal(inspect('/p?id=1%20UNION%20SELECT%20pass'), 'sqli');
    assert.equal(inspect("/p?id=1'%20or%20'1'='1"), 'sqli');
    assert.equal(inspect('/s?q=%3Cscript%3Ealert(1)'), 'xss');
    assert.equal(inspect('/a%00.php'), 'null-byte');
    assert.equal(inspect('/%E0%A4%A'), 'bad-encoding');
});

test('WAF does not flag normal URLs', () => {
    for (const url of [
        '/',
        '/docs/environment-variables',
        '/blog/the-union-of-select-teams',
        '/files/report..final.pdf',
        '/search?q=javascript+tutorial',
        '/api/items?select=name,price&from=2024',
        '/static/app.min.js',
        '/.well-known/acme-challenge/abc',
    ]) {
        assert.equal(inspect(url), null, url);
    }
});

test('wafMode monitor lets requests through; off disables checks', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    for (const [mode, expected] of [['block', 403], ['monitor', 200], ['off', 200]]) {
        const ctx = await startApp({ config: { wafMode: mode }, vhosts: { 'a.test': String(up.port) } });
        try {
            const res = await request(ctx.ports.proxy, { path: '/.env', headers: cfHeaders('a.test') });
            assert.equal(res.status, expected, mode);
        } finally {
            await ctx.close();
        }
    }
    await up.close();
});
