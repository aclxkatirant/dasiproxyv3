'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { writeJsonAtomic, writeFileAtomic, createDebouncedWriter } = require('../src/util/atomic-write');

const posix = process.platform !== 'win32';
const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-aw-'));

test('writes replace content and leave no temp files', async () => {
    const dir = tmpDir();
    const file = path.join(dir, 'a.json');
    writeJsonAtomic(file, { a: 1 });
    await writeFileAtomic(file, '{"a":2}');
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { a: 2 });
    assert.deepEqual(fs.readdirSync(dir), ['a.json']);
    fs.rmSync(dir, { recursive: true });
});

test('an existing 0600 file stays 0600 after a rewrite', { skip: !posix && 'POSIX modes only' }, async () => {
    const dir = tmpDir();
    const file = path.join(dir, 'secret.json');
    fs.writeFileSync(file, '{}');
    fs.chmodSync(file, 0o600);
    writeJsonAtomic(file, { b: 1 });
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    await writeFileAtomic(file, '{}');
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    fs.rmSync(dir, { recursive: true });
});

test('new files default to 0600', { skip: !posix && 'POSIX modes only' }, () => {
    const dir = tmpDir();
    const file = path.join(dir, 'new.json');
    writeJsonAtomic(file, {});
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    fs.rmSync(dir, { recursive: true });
});

test('the debounced writer coalesces saves and flush() writes pending data', async () => {
    const dir = tmpDir();
    const file = path.join(dir, 'd.json');
    let value = 0;
    const w = createDebouncedWriter(file, () => String(value), { delayMs: 10000 });
    for (value = 1; value <= 100; value++) w.schedule();
    assert.equal(fs.existsSync(file), false);
    await w.flush();
    assert.equal(fs.readFileSync(file, 'utf8'), '101');
    fs.rmSync(dir, { recursive: true });
});
