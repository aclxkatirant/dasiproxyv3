'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { makeDataDir } = require('./helpers');
const { createLogger } = require('../src/logging/logger');
const { createBanStore } = require('../src/security/bans');
const { createRateLimiter, BAN_STEPS_MS } = require('../src/security/ratelimit');

const log = createLogger({ silent: true });

test('ban store: v2 list loads as permanent; CIDR and expiry work', async () => {
    const dir = makeDataDir({ blacklist: ['198.51.100.1', 'junk'] });
    let t = 1000;
    const store = createBanStore({ file: path.join(dir, 'blacklist.json'), log, now: () => t });
    store.load();
    assert.equal(store.isBanned('198.51.100.1'), true);
    store.ban('10.0.0.0/8', { reason: 'test' });
    assert.equal(store.isBanned('10.20.30.40'), true);
    store.ban('203.0.113.5', { source: 'rateLimit', durationMs: 60000 });
    assert.equal(store.isBanned('203.0.113.5'), true);
    t += 61000;
    assert.equal(store.isBanned('203.0.113.5'), false);
    assert.equal(store.remove('10.0.0.0/8'), true);
    assert.equal(store.isBanned('10.20.30.40'), false);
    await store.flush();
    const saved = JSON.parse(fs.readFileSync(path.join(dir, 'blacklist.json'), 'utf8'));
    assert.deepEqual(saved.map((e) => e.target), ['198.51.100.1']);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('ban store never shortens a permanent ban', () => {
    const dir = makeDataDir();
    const store = createBanStore({ file: path.join(dir, 'blacklist.json'), log });
    store.ban('198.51.100.9');
    const e = store.ban('198.51.100.9', { source: 'rateLimit', durationMs: 1000 });
    assert.equal(e.expiresAt, null);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('rate limiter uses config limits, groups IPv6 /64 and escalates bans', () => {
    let t = 0;
    const bans = [];
    const rl = createRateLimiter({
        getSettings: () => ({ rateLimit: { limit: 10, window: 1000 } }),
        onBan: (ip, key, ms) => bans.push(ms),
        now: () => t,
    });
    for (let i = 0; i < 10; i++) assert.equal(rl.hit('198.51.100.1').limited, false);
    assert.equal(rl.hit('198.51.100.1').limited, true);
    for (let i = 0; i < 12; i++) rl.hit(`2001:db8:1:2::${i + 1}`);
    assert.equal(rl.hit('2001:db8:1:2::ffff').limited, true);
    for (let i = 0; i < 60; i++) rl.hit('203.0.113.7');
    assert.deepEqual(bans, [BAN_STEPS_MS[0]]);
    t += 5000;
    for (let i = 0; i < 60; i++) rl.hit('203.0.113.7');
    assert.deepEqual(bans, [BAN_STEPS_MS[0], BAN_STEPS_MS[1]]);
});

test('a full table evicts old keys instead of clearing everything', () => {
    const rl = createRateLimiter({ getSettings: () => ({ rateLimit: { limit: 5, window: 60000 } }), maxKeys: 100 });
    for (let i = 0; i < 6; i++) rl.hit('198.51.100.200');
    for (let i = 0; i < 150; i++) rl.hit(`10.0.${i >> 8}.${i & 255}`);
    assert.ok(rl.size() <= 100);
});

test('a permanent ban replaces a temporary one; a covering range does not block an exact ban', () => {
    const dir = makeDataDir();
    const store = createBanStore({ file: path.join(dir, 'blacklist.json'), log });
    store.ban('198.51.100.9', { source: 'rateLimit', durationMs: 60000 });
    const before = store.get('198.51.100.9');
    const after = store.ban('198.51.100.9');
    assert.notEqual(after, before);
    assert.equal(after.expiresAt, null);
    store.ban('10.0.0.0/8');
    assert.equal(store.get('10.1.2.3'), null);
    assert.ok(store.ban('10.1.2.3'));
    store.remove('10.0.0.0/8');
    assert.equal(store.isBanned('10.1.2.3'), true);
    fs.rmSync(dir, { recursive: true, force: true });
});
