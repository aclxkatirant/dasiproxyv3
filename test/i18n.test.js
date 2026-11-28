'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { t, has } = require('../src/i18n');

test('t() resolves nested keys and fills variables', () => {
    assert.equal(t('errors.ipInvalid', { ip: '1.2.3.4' }), 'Geçersiz IP adresi: 1.2.3.4');
});

test('t() returns the key for a missing string so gaps are visible', () => {
    assert.equal(t('does.not.exist'), 'does.not.exist');
    assert.equal(has('does.not.exist'), false);
});

test('tr.json is valid and every value is a non-empty string', () => {
    const { loadLocale } = require('../src/i18n');
    const walk = (node, prefix) => {
        for (const [k, v] of Object.entries(node)) {
            const key = prefix ? `${prefix}.${k}` : k;
            if (typeof v === 'object') walk(v, key);
            else assert.ok(typeof v === 'string' && v.length > 0, `empty string at ${key}`);
        }
    };
    walk(loadLocale('tr'), '');
});
