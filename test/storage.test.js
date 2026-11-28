'use strict';

// Storage adapter: JSON and node:sqlite backends, migration both ways,
// the app on sqlite across a restart, the CLI command and the setting.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { createStorage, migrateStorage, sqliteAvailable } = require('../src/storage');
const { createSettings } = require('../src/config/settings');
const { startApp, startUpstream, request, cfHeaders, makeDataDir } = require('./helpers');

const HAS_SQLITE = sqliteAvailable();
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-store-'));

test('json storage: read missing, debounced writer, flush', async () => {
    const dir = tmp();
    try {
        const s = createStorage({ dataDir: dir, kind: 'json' });
        assert.deepEqual(s.read('stats'), { value: undefined, error: null });
        let n = 0;
        const w = s.writer('stats', () => JSON.stringify({ n: ++n }), { delayMs: 10 });
        w.schedule();
        w.schedule();
        await w.flush();
        assert.equal(s.read('stats').value.n, 1);
        fs.writeFileSync(path.join(dir, 'stats.json'), '{broken');
        assert.ok(s.read('stats').error);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('sqlite storage: round trip, debounced writes, survives reopen', { skip: !HAS_SQLITE && 'node:sqlite not available' }, async () => {
    const dir = tmp();
    try {
        const s = createStorage({ dataDir: dir, kind: 'sqlite' });
        assert.equal(s.kind, 'sqlite');
        assert.equal(s.read('dpsessions').value, undefined);
        const data = { 'a|b|c': '11111111-2222-3333-4444-555555555555' };
        const w = s.writer('dpsessions', () => JSON.stringify(data), { delayMs: 5 });
        w.schedule();
        await new Promise((r) => setTimeout(r, 30));
        assert.deepEqual(s.read('dpsessions').value, data);
        data.x = 'y';
        w.schedule();
        await w.flush();
        s.close();
        const again = createStorage({ dataDir: dir, kind: 'sqlite' });
        assert.equal(again.read('dpsessions').value.x, 'y');
        again.close();
        assert.ok(fs.existsSync(path.join(dir, 'dasiiproxy.db')));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('migrate-storage: json to sqlite and back keeps the documents', { skip: !HAS_SQLITE && 'node:sqlite not available' }, () => {
    const dir = tmp();
    try {
        fs.writeFileSync(path.join(dir, 'dpsessions.json'), JSON.stringify({ k: 'v' }));
        fs.writeFileSync(path.join(dir, 'stats.json'), JSON.stringify({ totals: { requests: 5 } }));
        assert.deepEqual(migrateStorage({ dataDir: dir, to: 'sqlite' }).copied, ['dpsessions', 'stats']);
        fs.rmSync(path.join(dir, 'dpsessions.json'));
        fs.rmSync(path.join(dir, 'stats.json'));
        assert.deepEqual(migrateStorage({ dataDir: dir, to: 'json' }).copied, ['dpsessions', 'stats']);
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, 'dpsessions.json'), 'utf8')), { k: 'v' });
        assert.throws(() => migrateStorage({ dataDir: dir, to: 'redis' }), /storage.kind/);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('app on sqlite: sessions and statistics survive a restart; no JSON files written', { skip: !HAS_SQLITE && 'node:sqlite not available' }, async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const dir = makeDataDir({ config: { storage: 'sqlite' }, vhosts: { 'a.test': String(up.port) } });
    const { createApp } = require('../src/app');
    const run = async (fn) => {
        const app = createApp({ dataDir: dir, silent: true, detectPublicIp: false, refreshCloudflareRanges: false, healthChecks: false });
        const ports = await app.start({ proxyPort: 0, proxyHost: '127.0.0.1', dashboardPort: 0, dashboardHost: '127.0.0.1', httpsPort: 0 });
        try {
            await fn(ports);
        } finally {
            await app.close();
        }
    };
    try {
        let first;
        await run(async (ports) => {
            first = await request(ports.proxy, { headers: cfHeaders('a.test') });
            assert.equal(first.status, 200);
        });
        assert.equal(fs.existsSync(path.join(dir, 'dpsessions.json')), false);
        assert.equal(fs.existsSync(path.join(dir, 'stats.json')), false);
        const s = createStorage({ dataDir: dir, kind: 'sqlite' });
        assert.equal(Object.keys(s.read('dpsessions').value).length, 1);
        assert.equal(typeof s.read('stats').value, 'object');
        s.close();
        await run(async (ports) => {
            assert.equal((await request(ports.proxy, { headers: cfHeaders('a.test') })).status, 200);
        });
    } finally {
        await up.close();
        try {
            fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        } catch {
            // Windows may hold the database file briefly; the temp dir is disposable.
        }
    }
});

test('CLI migrate-storage and the storage setting', { skip: !HAS_SQLITE && 'node:sqlite not available' }, () => {
    const dir = makeDataDir({ files: { 'dpsessions.json': { a: 'b' } } });
    const cli = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
    const run = (args) => spawnSync(process.execPath, [cli, ...args], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
    try {
        assert.equal(run(['migrate-storage', '--to', 'mongo']).status, 1);
        const r = run(['migrate-storage', '--to', 'sqlite']);
        assert.equal(r.status, 0, r.stdout + r.stderr);
        assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'config.json'), 'utf8')).storage, 'sqlite');
        const s = createSettings({ dataDir: dir });
        assert.throws(() => s.update({ storage: 'mongo' }));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
