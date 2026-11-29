'use strict';

// Export and restore of one workspace. An export is always encrypted with a
// passphrase (scrypt + AES-256-GCM, the same construction as `dasiiproxy
// backup`), because it holds the workspace's secrets in the clear inside.
// Everything is read and written through the workspace's runtime, so an
// export can only ever contain that workspace.

const crypto = require('crypto');

const MAGIC = 'dasiiproxy-workspace-export';
const KDF = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const MIN_PASSPHRASE = 12;

function seal(plain, passphrase, random = crypto.randomBytes) {
    const salt = random(16);
    const iv = random(12);
    const key = crypto.scryptSync(passphrase, salt, 32, KDF);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    return JSON.stringify({ magic: MAGIC, encrypted: true, kdf: 'scrypt', salt: salt.toString('base64'), iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') });
}

function unseal(text, passphrase) {
    let obj;
    try {
        obj = JSON.parse(text);
    } catch {
        obj = null;
    }
    if (!obj || obj.magic !== MAGIC || obj.encrypted !== true) throw Object.assign(new Error('export.invalid'), { code: 'export.invalid' });
    try {
        const key = crypto.scryptSync(String(passphrase), Buffer.from(obj.salt, 'base64'), 32, KDF);
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(obj.iv, 'base64'));
        decipher.setAuthTag(Buffer.from(obj.tag, 'base64'));
        return JSON.parse(Buffer.concat([decipher.update(Buffer.from(obj.data, 'base64')), decipher.final()]).toString('utf8'));
    } catch {
        throw Object.assign(new Error('export.decrypt'), { code: 'export.decrypt' });
    }
}

const passphraseOk = (p) => typeof p === 'string' && [...p].length >= MIN_PASSPHRASE && p.length <= 1024;

// The sealed export of a workspace runtime. Secrets (the Cloudflare token,
// notification keys) are only included for the platform owner, who restores
// exports; a workspace owner's export never carries them in plain text, so a
// co-owner cannot read a token that the dashboard only shows as last4.
function exportWorkspace(rt, passphrase, { now = () => Date.now(), includeSecrets = false } = {}) {
    if (!passphraseOk(passphrase)) throw Object.assign(new Error('export.passphrase'), { code: 'export.passphrase' });
    const settings = rt.settings.publicView();
    delete settings.secrets;
    delete settings.timezone;
    const live = rt.settings.get();
    const secrets = {};
    if (includeSecrets) for (const name of Object.keys(rt.settings.publicView().secrets)) if (typeof live[name] === 'string' && live[name]) secrets[name] = live[name];
    const set = rt.ruleStore.get();
    const doc = {
        workspace: { id: rt.id, name: rt.meta.name, slug: rt.meta.slug, quotas: rt.meta.quotas },
        exportedAt: new Date(now()).toISOString(),
        settings,
        secrets,
        routes: rt.vhosts.toJSON(),
        bans: rt.bans.list(),
        rules: set.rules,
    };
    return seal(JSON.stringify(doc), passphrase);
}

// Restores settings, secrets, bans and rules into a workspace. Routes are
// returned, not applied: assigning hosts is the platform owner's step and
// goes through the uniqueness check.
function restoreWorkspace(rt, text, passphrase) {
    const doc = unseal(text, passphrase);
    const settings = doc.settings && typeof doc.settings === 'object' ? doc.settings : {};
    const done = { settings: 0, secrets: 0, bans: 0, rules: 0, routes: doc.routes && typeof doc.routes === 'object' ? doc.routes : {} };
    for (const [k, v] of Object.entries(settings)) {
        try {
            rt.settings.update({ [k]: v });
            done.settings++;
        } catch {
            // a setting that no longer validates (or is above today's quota) is left out
        }
    }
    for (const [k, v] of Object.entries(doc.secrets && typeof doc.secrets === 'object' ? doc.secrets : {})) {
        try {
            rt.settings.setSecret(k, v);
            done.secrets++;
        } catch {
            // unknown or invalid secret
        }
    }
    for (const e of Array.isArray(doc.bans) ? doc.bans : []) {
        if (!e || typeof e.target !== 'string') continue;
        const left = Number.isFinite(e.expiresAt) ? e.expiresAt - Date.now() : null;
        if (left !== null && left <= 0) continue;
        if (rt.bans.ban(e.target, { reason: String(e.reason || 'import').slice(0, 200), source: 'manual', durationMs: left })) done.bans++;
    }
    if (Array.isArray(doc.rules) && doc.rules.length) {
        // Rules that name hosts the workspace does not own (yet) are refused by validation.
        try {
            rt.ruleStore.replace({ rules: doc.rules, builtinPriority: {} }, 'import');
            done.rules = doc.rules.length;
        } catch (e) {
            done.rulesError = e.code || 'rule.invalid';
        }
    }
    return done;
}

module.exports = { exportWorkspace, restoreWorkspace, seal, unseal, passphraseOk, MAGIC, MIN_PASSPHRASE };
