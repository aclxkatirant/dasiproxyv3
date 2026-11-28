'use strict';

// Config as code: one JSON document with the settings (no secrets), the
// routes and the rule set, to keep in git and apply on other servers.
//
//   { "dasiiproxy": "config", "version": 1,
//     "settings": { ... },          optional; only the keys given change
//     "vhosts":   { ... },          optional; replaces all routes
//     "rules":    { rules, builtinPriority }  optional; replaces the set }
//
// validate() reports every problem with a path; diff() lists what apply()
// would change; apply() backs up the current files first, then writes the
// settings (all or nothing), routes and rules.

const fs = require('fs');
const path = require('path');
const { WRITABLE, SECRET_KEYS, ValidationError } = require('./settings');
const { normalizeHost, parseEntry } = require('./vhosts');
const { writeFileAtomicSync } = require('../util/atomic-write');

const DOC_VERSION = 1;
// Settings that describe this machine rather than the site: not exported.
const LOCAL_ONLY = new Set(['serverPublicIp', 'serverPublicIpv6', 'workers', 'multiUser', 'workspaces']); // lint-allow: setting names, not paths

function exportDoc({ settings, vhostsFile, ruleStore, now = () => Date.now() }) {
    const view = settings.publicView();
    const out = {};
    for (const key of Object.keys(WRITABLE).sort()) {
        if (SECRET_KEYS.includes(key) || LOCAL_ONLY.has(key) || view[key] === undefined) continue;
        out[key] = view[key];
    }
    let vhosts = {};
    try {
        vhosts = JSON.parse(fs.readFileSync(vhostsFile, 'utf8'));
    } catch {
        vhosts = {};
    }
    const r = ruleStore.get();
    return { dasiiproxy: 'config', version: DOC_VERSION, exportedAt: new Date(now()).toISOString(), settings: out, vhosts, rules: { rules: r.rules, builtinPriority: r.builtinPriority } };
}

// Returns { ok, errors: [{ path, code }], clean } (clean: normalized parts).
function validateDoc(doc, { ruleStore }) {
    const errors = [];
    const clean = {};
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.dasiiproxy !== 'config') return { ok: false, errors: [{ path: 'dasiiproxy', code: 'ascode.format' }], clean };
    if (doc.version !== DOC_VERSION) errors.push({ path: 'version', code: 'ascode.version' });
    for (const k of Object.keys(doc)) if (!['dasiiproxy', 'version', 'exportedAt', 'settings', 'vhosts', 'rules'].includes(k)) errors.push({ path: k, code: 'ascode.unknown' });
    if (doc.settings !== undefined) {
        if (!doc.settings || typeof doc.settings !== 'object' || Array.isArray(doc.settings)) errors.push({ path: 'settings', code: 'ascode.settings' });
        else {
            // Collected in a Map (keys come from the document) and turned into
            // an object once every key has passed the allow-list.
            const settingsOut = new Map();
            for (const [key, value] of Object.entries(doc.settings)) {
                if (SECRET_KEYS.includes(key)) {
                    errors.push({ path: `settings.${key}`, code: 'ascode.secret' });
                    continue;
                }
                if (!Object.prototype.hasOwnProperty.call(WRITABLE, key)) {
                    errors.push({ path: `settings.${key}`, code: 'ascode.unknown' });
                    continue;
                }
                try {
                    settingsOut.set(key, WRITABLE[key](key, value));
                } catch (e) {
                    errors.push({ path: `settings.${e instanceof ValidationError ? e.field || key : key}`, code: 'ascode.invalid' });
                }
            }
            clean.settings = Object.fromEntries(settingsOut);
        }
    }
    if (doc.vhosts !== undefined) {
        if (!doc.vhosts || typeof doc.vhosts !== 'object' || Array.isArray(doc.vhosts)) errors.push({ path: 'vhosts', code: 'ascode.vhosts' });
        else {
            const vhostsOut = new Map();
            for (const [domain, value] of Object.entries(doc.vhosts)) {
                const host = normalizeHost(domain);
                if (!host) errors.push({ path: `vhosts.${domain}`, code: 'ascode.domain' });
                else if (!parseEntry(value)) errors.push({ path: `vhosts.${domain}`, code: 'ascode.invalid' });
                else if (vhostsOut.has(host)) errors.push({ path: `vhosts.${domain}`, code: 'ascode.duplicate' });
                else vhostsOut.set(host, value);
            }
            clean.vhosts = Object.fromEntries(vhostsOut);
        }
    }
    if (doc.rules !== undefined) {
        try {
            clean.rules = ruleStore.validate((doc.rules && doc.rules.rules) || [], (doc.rules && doc.rules.builtinPriority) || {});
        } catch (e) {
            errors.push({ path: `rules.${e.path || ''}`.replace(/\.$/, ''), code: e.code || 'ascode.invalid' });
        }
    }
    return { ok: errors.length === 0, errors, clean };
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// What apply() would change: [{ section, key, change: added|removed|changed }].
function diffDoc(current, clean) {
    const changes = [];
    if (clean.settings) {
        for (const [k, v] of Object.entries(clean.settings)) {
            if (current.settings[k] === undefined) changes.push({ section: 'settings', key: k, change: 'added' });
            else if (!same(current.settings[k], v)) changes.push({ section: 'settings', key: k, change: 'changed' });
        }
    }
    if (clean.vhosts) {
        for (const d of Object.keys(clean.vhosts)) {
            if (!(d in current.vhosts)) changes.push({ section: 'vhosts', key: d, change: 'added' });
            else if (!same(current.vhosts[d], clean.vhosts[d])) changes.push({ section: 'vhosts', key: d, change: 'changed' });
        }
        for (const d of Object.keys(current.vhosts)) if (!(d in clean.vhosts)) changes.push({ section: 'vhosts', key: d, change: 'removed' });
    }
    if (clean.rules) {
        const cur = new Map(current.rules.rules.map((r) => [r.id, r]));
        const next = new Map(clean.rules.rules.map((r) => [r.id, r]));
        for (const [id, r] of next) {
            if (!cur.has(id)) changes.push({ section: 'rules', key: id, change: 'added' });
            else if (!same(cur.get(id), r)) changes.push({ section: 'rules', key: id, change: 'changed' });
        }
        for (const id of cur.keys()) if (!next.has(id)) changes.push({ section: 'rules', key: id, change: 'removed' });
        if (!same(current.rules.builtinPriority, clean.rules.builtinPriority)) changes.push({ section: 'rules', key: 'builtinPriority', change: 'changed' });
    }
    return changes;
}

// Copies the files apply() replaces to backups/before-apply-<time>/.
function backup(dataDir, files, now) {
    const dir = path.join(dataDir, 'backups', `before-apply-${new Date(now).toISOString().replace(/[:.]/g, '-')}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (const f of files) {
        const src = path.join(dataDir, f);
        if (fs.existsSync(src)) fs.copyFileSync(src, path.join(dir, f));
    }
    return dir;
}

function apply({ clean, settings, vhostsFile, ruleStore, dataDir, author = 'config-apply', now = () => Date.now() }) {
    const backupDir = backup(dataDir, ['config.json', path.basename(vhostsFile), 'rules.json'], now());
    if (clean.settings && Object.keys(clean.settings).length) settings.update(clean.settings);
    if (clean.vhosts) writeFileAtomicSync(vhostsFile, JSON.stringify(clean.vhosts, null, 2));
    if (clean.rules) ruleStore.replace(clean.rules, author);
    return { backupDir };
}

module.exports = { exportDoc, validateDoc, diffDoc, apply, DOC_VERSION, LOCAL_ONLY };
