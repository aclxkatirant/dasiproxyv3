'use strict';

// Cloudflare DNS adapter against a local mock of the v4 API (tests only).
// The mock implements just what the adapter uses: list by name, create,
// patch content, delete, and bearer-token checks.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const { createCloudflareClient, COMMENT } = require('../src/integrations/cloudflare');
const { createLogger } = require('../src/logging/logger');

const ZONE = 'a'.repeat(32);
const TOKEN = 'test-token-0123456789abcdef';
const id = (n) => String(n).padStart(32, '0');

async function mockCloudflare({ failOn } = {}) {
    const records = [];
    const calls = [];
    let next = 1;
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            const url = new URL(req.url, 'http://x');
            calls.push(`${req.method} ${url.pathname}`);
            const send = (status, obj) => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(obj));
            };
            if (req.headers.authorization !== `Bearer ${TOKEN}`) return send(403, { success: false, errors: [{ code: 9109 }] });
            if (failOn && failOn(req.method)) return send(500, { success: false });
            const prefix = `/client/v4/zones/${ZONE}/dns_records`;
            if (!url.pathname.startsWith(prefix)) return send(404, { success: false });
            const recId = url.pathname.slice(prefix.length + 1);
            if (req.method === 'GET') return send(200, { success: true, result: records.filter((r) => r.name === url.searchParams.get('name')) });
            if (req.method === 'POST') {
                const rec = { id: id(next++), ...JSON.parse(body) };
                records.push(rec);
                return send(200, { success: true, result: rec });
            }
            const rec = records.find((r) => r.id === recId);
            if (!rec) return send(404, { success: false });
            if (req.method === 'PATCH') {
                Object.assign(rec, JSON.parse(body));
                return send(200, { success: true, result: rec });
            }
            if (req.method === 'DELETE') {
                records.splice(records.indexOf(rec), 1);
                return send(200, { success: true, result: { id: recId } });
            }
            return send(405, { success: false });
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return { records, calls, baseUrl: `http://127.0.0.1:${server.address().port}/client/v4`, close: () => new Promise((r) => server.close(r)) };
}

const log = createLogger({ silent: true });
const config = (extra = {}) => ({ enableCloudflare: true, cfApiToken: TOKEN, cfZoneId: ZONE, serverPublicIp: '203.0.113.10', ...extra });

test('create, keep, update and delete records dasiiproxy owns', async () => {
    const cf = await mockCloudflare();
    let c = config({ serverPublicIpv6: '2001:db8::10' });
    const client = createCloudflareClient({ getConfig: () => c, log, baseUrl: cf.baseUrl });
    try {
        assert.deepEqual((await client.ensureRecords('a.test')).map((r) => `${r.type}:${r.action}`), ['A:created', 'AAAA:created']);
        assert.equal(cf.records.length, 2);
        assert.ok(cf.records.every((r) => r.proxied === true && r.comment === COMMENT));
        // Same state again: nothing changes, nothing is duplicated.
        assert.deepEqual((await client.ensureRecords('a.test')).map((r) => r.action), ['kept', 'kept']);
        assert.equal(cf.records.length, 2);
        // The server IP changed: the owned record is updated in place.
        c = config({ serverPublicIp: '203.0.113.99' });
        assert.deepEqual((await client.ensureRecords('a.test')).map((r) => `${r.type}:${r.action}`), ['A:updated']);
        assert.equal(cf.records.find((r) => r.type === 'A').content, '203.0.113.99');
        assert.deepEqual((await client.deleteRecords('a.test')).map((r) => r.action), ['deleted', 'deleted']);
        assert.equal(cf.records.length, 0);
    } finally {
        await cf.close();
    }
});

test('hand-made records are never changed or deleted', async () => {
    const cf = await mockCloudflare();
    cf.records.push({ id: id(900), type: 'A', name: 'own.test', content: '198.51.100.1', comment: 'made by hand' });
    cf.records.push({ id: id(901), type: 'CNAME', name: 'alias.test', content: 'x.example.net' });
    const client = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
    try {
        assert.deepEqual((await client.ensureRecords('own.test')).map((r) => r.action), ['foreign']);
        assert.deepEqual((await client.ensureRecords('alias.test')).map((r) => r.action), ['foreign']);
        assert.deepEqual((await client.deleteRecords('own.test')).map((r) => r.action), ['foreign']);
        assert.equal(cf.records.length, 2);
        assert.equal(cf.records[0].content, '198.51.100.1');
        assert.ok(!cf.calls.some((c) => /^(POST|PATCH|DELETE)/.test(c)));
    } finally {
        await cf.close();
    }
});

test('failures are reported, never thrown; disabled config makes no calls', async () => {
    const cf = await mockCloudflare({ failOn: (m) => m === 'POST' });
    try {
        const bad = createCloudflareClient({ getConfig: () => config({ cfApiToken: 'wrong-token' }), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await bad.ensureRecords('a.test'), [{ type: '*', action: 'failed', status: 403 }]);
        const failing = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await failing.ensureRecords('a.test'), [{ type: 'A', action: 'failed', status: 500 }]);
        const before = cf.calls.length;
        const off = createCloudflareClient({ getConfig: () => config({ enableCloudflare: false }), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await off.ensureRecords('a.test'), []);
        assert.deepEqual(await off.deleteRecords('a.test'), []);
        assert.equal(cf.calls.length, before);
        const down = createCloudflareClient({ getConfig: () => config(), log, baseUrl: 'http://127.0.0.1:1/client/v4', timeoutMs: 500 });
        assert.deepEqual(await down.ensureRecords('a.test'), [{ type: '*', action: 'failed', status: 0 }]);
    } finally {
        await cf.close();
    }
});
