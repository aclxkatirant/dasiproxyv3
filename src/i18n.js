'use strict';

// Key-based lookup for every user-visible string (language policy: UI text is
// Turkish and lives in locales/tr.json; code only references keys).

const fs = require('fs');
const path = require('path');

const LOCALES_DIR = path.join(__dirname, '..', 'locales');
const cache = new Map();

function loadLocale(locale) {
    if (!cache.has(locale)) {
        cache.set(locale, JSON.parse(fs.readFileSync(path.join(LOCALES_DIR, `${locale}.json`), 'utf8')));
    }
    return cache.get(locale);
}

function lookup(dict, key) {
    let node = dict;
    for (const part of key.split('.')) {
        if (node === null || typeof node !== 'object' || !(part in node)) return undefined;
        node = node[part];
    }
    return typeof node === 'string' ? node : undefined;
}

// t('security.waf.blocked', { ip: '1.2.3.4' }) -> string with {{ip}} filled in.
// Unknown keys return the key itself so a missing string is visible, not empty.
function t(key, vars = {}, locale = 'tr') {
    const template = lookup(loadLocale(locale), key);
    if (template === undefined) return key;
    return template.replace(/\{\{(\w+)\}\}/g, (m, name) => (name in vars ? String(vars[name]) : m));
}

function has(key, locale = 'tr') {
    return lookup(loadLocale(locale), key) !== undefined;
}

module.exports = { t, has, loadLocale };
