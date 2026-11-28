'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createLogger, redact } = require('../src/logging/logger');

test('secrets are masked in logs and in the dashboard ring buffer', () => {
    const lines = [];
    const sink = { log: (l) => lines.push(l), warn: (l) => lines.push(l), error: (l) => lines.push(l) };
    const log = createLogger({ sink });
    log.info('auth header Bearer abcdefghijklmnop1234 and https://discord.com/api/webhooks/123/SECRETTOKEN');
    log.warn({ password: 'hunter2-long', note: 'x' }, 'scrypt$32768$8$1$salt$hash');
    const all = lines.join('\n') + JSON.stringify(log.recent());
    assert.doesNotMatch(all, /abcdefghijklmnop1234|SECRETTOKEN|hunter2|salt\$hash/);
    assert.match(all, /Bearer \[redacted\]/);
    assert.equal(redact('token=abc123'), 'token=[redacted]');
});

test('json format and level filter', () => {
    const lines = [];
    const sink = { log: (l) => lines.push(l), warn: (l) => lines.push(l), error: (l) => lines.push(l) };
    const log = createLogger({ sink, format: 'json', level: 'warn' });
    log.info('hidden');
    log.warn('[HEALTH]', 'a.test', 'down');
    assert.equal(lines.length, 1);
    const obj = JSON.parse(lines[0]);
    assert.equal(obj.level, 'warn');
    assert.equal(obj.msg, '[HEALTH] a.test down');
    assert.equal(log.recent().length, 2); // the dashboard still sees info
});

test('a request value cannot forge an extra log line', () => {
    const lines = [];
    const sink = { log: (l) => lines.push(l), warn: (l) => lines.push(l), error: (l) => lines.push(l) };
    const log = createLogger({ sink });
    log.warn('[BLOCK]', 'host\n[LOGIN] success from 1.2.3.4');
    assert.equal(lines.length, 1);
    assert.doesNotMatch(lines[0], /\n/);
});

test('a secret split by a line break is still redacted', () => {
    const lines = [];
    const sink = { log: (l) => lines.push(l), warn: (l) => lines.push(l), error: (l) => lines.push(l) };
    const log = createLogger({ sink });
    log.info('Bearer\nabcdefghijklmnop1234 token=\nzzzsecret');
    assert.doesNotMatch(lines[0], /abcdefghijklmnop1234|zzzsecret/);
});
