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
            const res = await request(ctx.ports.proxy, { path: '/app/.env', headers: cfHeaders('a.test') });
            assert.equal(res.status, expected, mode);
        } finally {
            await ctx.close();
        }
    }
    await up.close();
});

test('WAF: traversal in query values, stray % cannot skip the second decode', () => {
    assert.equal(inspect('/download?file=../../etc/hosts'), 'traversal');
    assert.equal(inspect('/x?a=1&f=..%2fsecret'), 'traversal');
    assert.equal(inspect('/x/%252e%252e%252f%25'), 'traversal');
    assert.equal(inspect('/search?q=100%25'), null);
});

test('WAF: long hostile URLs are rejected or scanned in linear time', () => {
    assert.equal(inspect('/' + 'a'.repeat(9000)), 'too-long');
    const hostile = [
        '/?q=' + 'select '.repeat(1100),
        '/?q=<svg' + ' x'.repeat(4000),
        "/?q='" + ' or 1'.repeat(1600),
        '/?q=union' + ' '.repeat(8000),
    ];
    for (const url of hostile) {
        const t = process.hrtime.bigint();
        inspect(url.slice(0, 8192));
        assert.ok(Number(process.hrtime.bigint() - t) / 1e6 < 50, url.slice(0, 20));
    }
});

test('WAF: padding and SQL comments do not hide a match', () => {
    assert.equal(inspect('/?id=1' + '%20'.repeat(50) + 'UNION' + '%20'.repeat(50) + 'SELECT%201'), 'sqli');
    assert.equal(inspect('/?id=1+UNION/**/SELECT+1'), 'sqli');
    assert.equal(inspect('/?id=1%20UNION/*x*/%20ALL/*y*/SELECT%201'), 'sqli');
    assert.equal(inspect('/?q=%3Cimg%20' + 'a'.repeat(300) + '%20onerror=alert(1)%3E'), 'xss');
    assert.equal(inspect('/?q=' + '/*'.repeat(3000)), null);
    assert.equal(inspect('/x/*/../*/etc/passwd'), 'traversal');
    assert.equal(inspect('/a/*/etc/passwd'), 'system-file');
});
