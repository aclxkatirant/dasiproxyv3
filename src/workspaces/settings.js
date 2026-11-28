'use strict';

// Settings and secrets of one workspace (never of the default workspace,
// whose settings are the platform's config.json).
//
//   workspace.json           non-secret settings, validated with the same
//                            validators as the platform settings
//   workspace-secrets.json   secrets, each sealed with AES-256-GCM. The key
//                            is derived (HKDF-SHA256) from the platform
//                            secret and the workspace id, so a sealed value
//                            copied into another workspace does not open.
//
// A secret value is never returned: the public view has { set, last4 }.
// get() is the effective configuration handed to this workspace's notifier,
// Cloudflare client and ban sync; it holds the opened secrets in memory, as
// the platform settings do.

const crypto = require('crypto');
const { WRITABLE, ValidationError } = require('../config/settings');

// Settings a workspace may hold. Each is validated by the platform validator
// of the same name; the extra ones are defined below.
const SHARED_KEYS = ['ipWhitelist', 'rateLimit', 'rateLimitBanMultiplier', 'enableAccessLogs', 'notifications', 'enableCloudflare', 'cfZoneId', 'cloudflareBanSync', 'statusPage', 'webhooks'];
const SECRET_KEYS = ['cfApiToken', 'discordWebhook', 'telegramBotToken', 'notifyWebhookSecret'];
// Who may change what: 'editor' keys are day-to-day protection settings,
// the rest belongs to the workspace owner.
const EDITOR_KEYS = new Set(['ipWhitelist', 'notifications']);

const DEFAULTS = Object.freeze({
    ipWhitelist: [],
    rateLimit: { limit: 120, window: 60000 },
    rateLimitBanMultiplier: 5,
    enableAccessLogs: true,
    enableCloudflare: false,
    cfZoneId: '',
    cfZones: {},
    cloudflareBanSync: { enabled: false, mode: 'dry-run' },
    statusPage: { enabled: false },
    webhooks: [],
    // Cloudflare "Under Attack" level while the platform is in attack mode.
    attackCloudflare: false,
    // Tell the owner's channels when the platform owner opens this workspace's logs.
    notifyAdminAccess: true,
    customErrorPages: false,
});

const bool = (field, v) => {
    if (typeof v !== 'boolean') throw new ValidationError(field);
    return v;
};
const EXTRA = {
    attackCloudflare: bool,
    notifyAdminAccess: bool,
    customErrorPages: bool,
    // Zone per domain, for workspaces whose domains live in several zones:
    // { "example.com": "<32 hex>" }. The longest matching suffix wins;
    // cfZoneId is the fallback.
    cfZones: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const names = Object.keys(v);
        if (names.length > 50) throw new ValidationError(field);
        const out = {};
        for (const name of names) {
            const host = String(name).toLowerCase();
            if (!/^(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})+$/.test(host) || host.length > 253) throw new ValidationError(`${field}.${host.slice(0, 60)}`);
            if (typeof v[name] !== 'string' || !/^[a-f0-9]{32}$/.test(v[name])) throw new ValidationError(`${field}.${host}`);
            out[host] = v[name];
        }
        return out;
    },
};
const VALIDATORS = { ...Object.fromEntries(SHARED_KEYS.map((k) => [k, WRITABLE[k]])), ...EXTRA };
const SECRET_VALIDATORS = Object.fromEntries(SECRET_KEYS.map((k) => [k, WRITABLE[k]]));

function deriveKey(platformSecret, workspaceId) {
    if (typeof platformSecret !== 'string' || platformSecret.length < 32) throw Object.assign(new Error('workspace.secret.key'), { code: 'workspace.secret.key' });
    return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(platformSecret, 'utf8'), Buffer.from(workspaceId, 'utf8'), Buffer.from('dasiiproxy workspace secrets v1', 'utf8'), 32));
}

// { v: 1, iv, tag, data } (base64url). The secret's name is authenticated
// with it, so one sealed value cannot be moved to another key.
function seal(key, name, plain, random = crypto.randomBytes) {
    const iv = random(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(name, 'utf8'));
    const data = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
    return { v: 1, iv: iv.toString('base64url'), tag: cipher.getAuthTag().toString('base64url'), data: data.toString('base64url') };
}

function open(key, name, sealed) {
    if (!sealed || sealed.v !== 1 || typeof sealed.iv !== 'string' || typeof sealed.tag !== 'string' || typeof sealed.data !== 'string') return null;
    try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64url'));
        decipher.setAAD(Buffer.from(name, 'utf8'));
        decipher.setAuthTag(Buffer.from(sealed.tag, 'base64url'));
        return Buffer.concat([decipher.update(Buffer.from(sealed.data, 'base64url')), decipher.final()]).toString('utf8');
    } catch {
        return null; // wrong key, wrong name or a damaged file
    }
}

const last4 = (value) => (String(value).length >= 12 ? String(value).slice(-4) : '');

// guard(cleanPatch): extra checks on values that name hosts (status page);
// it runs for every writer (API, config document, import) and throws
// ValidationError.
function createWorkspaceSettings({ repo, ctx, getPlatformConfig, getPlatformSecret, getQuotas = () => ({}), guard = null, log, readOnly = false, random }) {
    if (ctx.isDefault) throw new Error('the default workspace uses the platform settings');
    let file = {};
    let sealed = {}; // name -> { v, iv, tag, data, last4, updatedAt }
    let opened = {};
    let effective = null;

    function rebuild() {
        const p = getPlatformConfig() || {};
        const quotas = getQuotas() || {};
        const merged = { ...DEFAULTS, ...file };
        // The per-client limit can never exceed the quota.
        if (quotas.rateLimitMax > 0 && merged.rateLimit.limit > quotas.rateLimitMax) merged.rateLimit = { ...merged.rateLimit, limit: quotas.rateLimitMax };
        effective = {
            ...merged,
            ...opened,
            // Read-only facts a workspace's integrations need from the platform.
            serverPublicIp: p.serverPublicIp || '',
            serverPublicIpv6: p.serverPublicIpv6 || '',
            timezone: p.timezone || 'Europe/Istanbul',
        };
    }

    function key() {
        return deriveKey(getPlatformSecret(), ctx.id);
    }

    function load() {
        let rawFile;
        let rawSecrets;
        try {
            rawFile = repo.readJson(ctx, 'settings', {});
            rawSecrets = repo.readJson(ctx, 'secrets', {});
        } catch (e) {
            if (log) log.error('[WORKSPACE]', ctx.id, 'settings could not be read:', e.message);
            if (!effective) rebuild();
            return false;
        }
        const next = {};
        for (const k of Object.keys(VALIDATORS)) {
            if (!rawFile || !Object.prototype.hasOwnProperty.call(rawFile, k)) continue;
            try {
                next[k] = VALIDATORS[k](k, rawFile[k]);
            } catch {
                if (log) log.warn('[WORKSPACE]', ctx.id, 'ignoring invalid setting', k);
            }
        }
        file = next;
        sealed = {};
        opened = {};
        let k32 = null;
        for (const name of SECRET_KEYS) {
            const s = rawSecrets && rawSecrets[name];
            if (!s || typeof s !== 'object') continue;
            sealed[name] = s;
            try {
                k32 = k32 || key();
            } catch {
                continue; // no platform secret yet: nothing can be opened
            }
            const plain = open(k32, name, s);
            if (plain === null) {
                if (log) log.error('[WORKSPACE]', ctx.id, 'secret could not be opened:', name);
                continue;
            }
            opened[name] = plain;
        }
        rebuild();
        return true;
    }

    const save = () => !readOnly && repo.writeJson(ctx, 'settings', file);
    const saveSecrets = () => !readOnly && repo.writeJson(ctx, 'secrets', sealed);

    // role: 'editor' may only touch EDITOR_KEYS. All keys are validated
    // before any is applied. Returns the changed key names.
    function update(patch, { role = 'owner' } = {}) {
        if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new ValidationError('body');
        const clean = {};
        const cleanSecrets = {};
        for (const k of Object.keys(patch)) {
            if (Object.prototype.hasOwnProperty.call(SECRET_VALIDATORS, k)) {
                if (role === 'editor') throw Object.assign(new ValidationError(k), { forbidden: true });
                cleanSecrets[k] = SECRET_VALIDATORS[k](k, patch[k]);
            } else if (Object.prototype.hasOwnProperty.call(VALIDATORS, k)) {
                if (role === 'editor' && !EDITOR_KEYS.has(k)) throw Object.assign(new ValidationError(k), { forbidden: true });
                clean[k] = VALIDATORS[k](k, patch[k]);
            } else throw new ValidationError(String(k).slice(0, 60));
        }
        if (guard) guard(clean);
        const quotas = getQuotas() || {};
        if (clean.rateLimit && quotas.rateLimitMax > 0 && clean.rateLimit.limit > quotas.rateLimitMax) throw Object.assign(new ValidationError('rateLimit.limit'), { quota: true });
        if (Object.keys(clean).length) {
            file = { ...file, ...clean };
            save();
        }
        for (const [k, v] of Object.entries(cleanSecrets)) setSecret(k, v, { rebuildNow: false });
        rebuild();
        return [...Object.keys(clean), ...Object.keys(cleanSecrets)];
    }

    // Stores (or, with an empty value, removes) one secret. Rotation is
    // calling this again with the new value.
    function setSecret(name, value, { rebuildNow = true } = {}) {
        if (!SECRET_KEYS.includes(name)) throw new ValidationError(String(name).slice(0, 60));
        if (value === undefined || value === null || value === '') {
            delete sealed[name];
            delete opened[name];
        } else {
            const clean = SECRET_VALIDATORS[name](name, value);
            sealed[name] = { ...seal(key(), name, clean, random), last4: last4(clean), updatedAt: Date.now() };
            opened[name] = clean;
        }
        saveSecrets();
        if (rebuildNow) rebuild();
    }

    // What the workspace's members may see. No secret values, ever.
    function publicView() {
        const out = { ...DEFAULTS, ...file };
        // Read-only here: the dashboard shows times in the platform's zone.
        out.timezone = effective.timezone;
        out.secrets = {};
        for (const name of SECRET_KEYS) {
            const s = sealed[name];
            out.secrets[name] = s ? { set: true, source: 'workspace', last4: typeof s.last4 === 'string' ? s.last4.slice(-4) : '', updatedAt: Number.isFinite(s.updatedAt) ? s.updatedAt : null, usable: name in opened } : { set: false, source: null };
        }
        return out;
    }

    // The zone a domain lives in: longest matching cfZones suffix, else cfZoneId.
    function zoneFor(domain) {
        const zones = effective.cfZones || {};
        let best = '';
        for (const suffix of Object.keys(zones)) {
            if ((domain === suffix || domain.endsWith(`.${suffix}`)) && suffix.length > best.length) best = suffix;
        }
        return best ? zones[best] : effective.cfZoneId || '';
    }

    rebuild();
    return {
        load,
        update,
        setSecret,
        publicView,
        zoneFor,
        // Platform settings can change under us (server IP, time zone, quota).
        refresh: rebuild,
        get: () => effective,
    };
}

module.exports = { createWorkspaceSettings, deriveKey, seal, open, DEFAULTS, SECRET_KEYS, EDITOR_KEYS, VALIDATORS };
