'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { makeDataDir } = require('./helpers');
const { verifyPassword } = require('../src/admin/password');

const SETUP = path.join(__dirname, '..', 'setup.js');
const run = (dir, args, input, env = {}) =>
    spawnSync(process.execPath, [SETUP, ...args], {
        input,
        encoding: 'utf8',
        env: { ...process.env, DASIIPROXY_DATA_DIR: dir, ...env },
        timeout: 30000,
    });

test('non-interactive setup writes settings and a hashed password, never plaintext', async () => {
    const dir = makeDataDir({ config: { dashboardPassword: '', serverPublicIp: '203.0.113.10' } });
    const r = run(dir, ['--non-interactive', '--password-stdin', '--block-ai-bots', '--whitelist', '198.51.100.1,bad-ip', '--gen-key'], 'Kurulum-Parola-2026\n');
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /Geçersiz IP atlandı: bad-ip/);
    const config = JSON.parse(fs.readFileSync(path.join(dir, 'config.json'), 'utf8'));
    const secrets = JSON.parse(fs.readFileSync(path.join(dir, 'secrets.json'), 'utf8'));
    assert.equal(config.blockAIBots, true);
    assert.deepEqual(config.ipWhitelist, ['198.51.100.1']);
    assert.equal(await verifyPassword('Kurulum-Parola-2026', secrets.dashboardPasswordHash), true);
    assert.ok(secrets.dpSessionApiKey.length >= 43);
    assert.equal(JSON.stringify(config).includes('Kurulum-Parola'), false);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('a weak password is refused and an invalid webhook is rejected', () => {
    const dir = makeDataDir({ config: { serverPublicIp: '203.0.113.10' } });
    const weak = run(dir, ['--non-interactive', '--password-stdin'], '123\n');
    assert.equal(weak.status, 1);
    const hook = run(dir, ['--non-interactive', '--webhook', 'http://evil.example/x']);
    assert.equal(hook.status, 1);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('--help prints Turkish usage', () => {
    const r = run(makeDataDir(), ['--help']);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /Kullanım: node setup\.js/);
});
