'use strict';

// Enforces the language policy and the DOM-sink ban as part of npm test.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { spawnSync } = require('child_process');

test('npm run lint passes (language policy, no HTML sinks, syntax)', () => {
    const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'lint.js')], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
});
