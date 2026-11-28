'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { makeDataDir } = require('./helpers');
const { verifyPassword } = require('../src/admin/password');
const { isStrongKey } = require('../src/sessions/api');

const CLI = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
const run = (dir, args, input) =>
    spawnSync(process.execPath, [CLI, ...args], { input, env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });

test('set-password --stdin stores a scrypt hash, never the plaintext', async () => {
    const dir = makeDataDir({ config: { dashboardPassword: '' } });
    const r = run(dir, ['set-password', '--stdin'], 'Mavi-Deniz-Kale-2026\n');
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const secrets = JSON.parse(fs.readFileSync(path.join(dir, 'secrets.json'), 'utf8'));
    assert.equal(await verifyPassword('Mavi-Deniz-Kale-2026', secrets.dashboardPasswordHash), true);
    assert.equal(fs.readFileSync(path.join(dir, 'config.json'), 'utf8').includes('Mavi-Deniz'), false);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('set-password rejects a weak password', () => {
    const dir = makeDataDir();
    const r = run(dir, ['set-password', '--stdin'], '123\n');
    assert.equal(r.status, 1);
    assert.match(r.stdout, /zayıf/);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('gen-key prints a strong key once and stores it', () => {
    const dir = makeDataDir();
    const r = run(dir, ['gen-key']);
    assert.equal(r.status, 0);
    const secrets = JSON.parse(fs.readFileSync(path.join(dir, 'secrets.json'), 'utf8'));
    assert.equal(isStrongKey(secrets.dpSessionApiKey), true);
    assert.ok(r.stdout.includes(secrets.dpSessionApiKey));
    fs.rmSync(dir, { recursive: true, force: true });
});
