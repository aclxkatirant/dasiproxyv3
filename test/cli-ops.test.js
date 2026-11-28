'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { makeDataDir } = require('./helpers');
const { verifyPassword } = require('../src/admin/password');

const CLI = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
const run = (dir, args, input) =>
    spawnSync(process.execPath, [CLI, ...args], { input, env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
const readJson = (dir, f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));

test('add, remove, ban, unban and status', () => {
    const dir = makeDataDir();
    try {
        assert.equal(run(dir, ['add', 'Shop.Example.com.', '3000']).status, 0);
        assert.equal(readJson(dir, 'vhosts.json')['shop.example.com'], '3000');
        assert.equal(run(dir, ['add', 'bad host', '3000']).status, 1);
        assert.equal(run(dir, ['add', 'x.test', '80@evil.com']).status, 1);
        assert.equal(run(dir, ['ban', '203.0.113.0/24', '--minutes', '30', '--reason', 'scan']).status, 0);
        const ban = readJson(dir, 'blacklist.json')[0];
        assert.equal(ban.target, '203.0.113.0/24');
        assert.equal(ban.reason, 'scan');
        assert.ok(ban.expiresAt > Date.now());
        const st = run(dir, ['status']);
        assert.equal(st.status, 0);
        assert.match(st.stdout, /Rotalar: 1 {2}Yasaklar: 1/);
        assert.equal(run(dir, ['unban', '203.0.113.0/24']).status, 0);
        assert.equal(run(dir, ['unban', '203.0.113.0/24']).status, 1);
        assert.equal(run(dir, ['remove', 'shop.example.com']).status, 0);
        assert.deepEqual(readJson(dir, 'vhosts.json'), {});
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('encrypted backup and restore round-trip; wrong passphrase fails', () => {
    const dir = makeDataDir({ vhosts: { 'a.test': '3000' } });
    try {
        const out = path.join(dir, 'b.json');
        assert.equal(run(dir, ['backup', '--out', out, '--passphrase-stdin'], 'correct horse\n').status, 0);
        assert.doesNotMatch(fs.readFileSync(out, 'utf8'), /a\.test/);
        fs.writeFileSync(path.join(dir, 'vhosts.json'), '{}');
        assert.equal(run(dir, ['restore', out, '--passphrase-stdin'], 'wrong\n').status, 1);
        assert.equal(run(dir, ['restore', out]).status, 1);
        const r = run(dir, ['restore', out, '--passphrase-stdin'], 'correct horse\n');
        assert.equal(r.status, 0, r.stdout);
        assert.equal(readJson(dir, 'vhosts.json')['a.test'], '3000');
        assert.ok(fs.readdirSync(path.join(dir, 'backups')).some((f) => f.startsWith('before-restore-')));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('migrate converts a real-looking v2 install without data loss', async () => {
    const v2 = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-v2-'));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-v3-'));
    try {
        // A v2 install: plaintext password and secrets in config.json, ATR keys,
        // string ports, a bogus route, a plain IP blacklist and sessions.
        fs.writeFileSync(
            path.join(v2, 'config.json'),
            JSON.stringify({
                dashboardPassword: 'eski-sifre-2024!',
                dpSessionApiKey: 'k'.repeat(48),
                discordWebhook: '',
                enablePriorityByTraffic: false,
                priorityTopCount: 10,
                rateLimit: { limit: 200, window: 60000 },
                version: '2.0.0',
            })
        );
        fs.writeFileSync(path.join(v2, 'vhosts.json'), JSON.stringify({ 'site.test': '3000', 'old.test': 'maintenance', 'evil.test': '80@evil.com' }));
        fs.writeFileSync(path.join(v2, 'blacklist.json'), JSON.stringify(['198.51.100.7', '::ffff:203.0.113.9', 'junk']));
        fs.writeFileSync(path.join(v2, 'dpsessions.json'), JSON.stringify({ 'a|b|c': '11111111-2222-3333-4444-555555555555' }));
        fs.writeFileSync(path.join(v2, 'visit_stats.json'), '{}');

        const dry = run(dir, ['migrate', '--from', v2, '--dry-run']);
        assert.equal(dry.status, 0, dry.stdout);
        assert.equal(fs.existsSync(path.join(dir, 'vhosts.json')), false);

        const r = run(dir, ['migrate', '--from', v2]);
        assert.equal(r.status, 0, r.stdout + r.stderr);
        assert.match(r.stdout, /Geçersiz rota atlandı: evil\.test/);
        assert.deepEqual(readJson(dir, 'vhosts.json'), { 'site.test': '3000', 'old.test': 'maintenance' });
        assert.deepEqual(readJson(dir, 'blacklist.json').map((b) => b.target), ['198.51.100.7', '203.0.113.9']);
        assert.deepEqual(readJson(dir, 'dpsessions.json'), { 'a|b|c': '11111111-2222-3333-4444-555555555555' });
        const config = readJson(dir, 'config.json');
        assert.equal(config.dashboardPassword, undefined);
        assert.equal(config.dpSessionApiKey, undefined);
        assert.deepEqual(config.rateLimit, { limit: 200, window: 60000 });
        const secrets = readJson(dir, 'secrets.json');
        assert.equal(await verifyPassword('eski-sifre-2024!', secrets.dashboardPasswordHash), true);
        assert.equal(secrets.dpSessionApiKey, 'k'.repeat(48));
        assert.ok(fs.readdirSync(dir).some((f) => f.startsWith('migration-report-')));
        // v2 files are left untouched.
        assert.equal(JSON.parse(fs.readFileSync(path.join(v2, 'config.json'), 'utf8')).dashboardPassword, 'eski-sifre-2024!');
    } finally {
        fs.rmSync(v2, { recursive: true, force: true });
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
