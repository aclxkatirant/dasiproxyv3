'use strict';

// Scoped API tokens for automation (Authorization: Bearer dsp_<id>_<secret>).
// Only a SHA-256 hash of the secret is stored (api-tokens.json, 0600); the
// full token is shown once at creation. Tokens never manage tokens, change
// the password or 2FA, or log in; see NEVER_BY_TOKEN.
//
// Scopes:
//   read          every GET under /api/
//   bans:write    bans and session bans
//   routes:write  routes, upstreams, canary, DNS fixes
//   rules:write   Kural Motoru
//   cache:write   cache purge
//   attack:write  Saldiri Modu override
//   config:write  settings, reload, config-as-code apply
//   admin         everything above and all other write endpoints

const crypto = require('crypto');
const fs = require('fs');
const { createDebouncedWriter } = require('../util/atomic-write');

const SCOPES = ['read', 'bans:write', 'routes:write', 'rules:write', 'cache:write', 'attack:write', 'config:write', 'admin'];
const TOKEN_RE = /^dsp_([a-f0-9]{12})_([A-Za-z0-9_-]{43})$/;
const MAX_TOKENS = 50;

// Endpoints a token can never call, whatever its scopes.
const NEVER_BY_TOKEN = new Set(['POST /api/login', 'POST /api/logout', 'GET /api/session', 'POST /api/password', 'POST /api/2fa/setup', 'POST /api/2fa/enable', 'POST /api/2fa/disable', 'POST /api/dpsession/key']);

// Scope a request needs; null when tokens may not call it at all.
function scopeFor(key) {
    if (NEVER_BY_TOKEN.has(key) || key.includes(' /api/v1/tokens')) return null;
    const [method, path] = key.split(' ');
    if (method === 'GET' || method === 'HEAD') return 'read';
    if (path.startsWith('/api/bans/') || path.startsWith('/api/sessions/')) return 'bans:write';
    if (path.startsWith('/api/vhosts/') || path.startsWith('/api/v1/routes') || path === '/api/v1/cloudflare/dns/sync') return 'routes:write';
    if (path.startsWith('/api/v1/rules')) return 'rules:write';
    if (path === '/api/v1/cache/purge') return 'cache:write';
    if (path === '/api/v1/attack') return 'attack:write';
    if (path === '/api/config' || path === '/api/reload' || path.startsWith('/api/v1/config/')) return 'config:write';
    return 'admin';
}

const sha = (s) => crypto.createHash('sha256').update(s).digest();

// Settings that can send data out, run code, open the proxy, change TLS or
// decide where Cloudflare points the sites (server IPs, zones: the next DNS
// sync writes them into the records of every route): only an admin token may
// change them (POST /api/config, config apply).
const ADMIN_SETTINGS = new Set(['serverPublicIp', 'serverPublicIpv6', 'enableCloudflare', 'cfZoneId', 'cfZones', 'multiUser', 'workspaces', 'webhooks', 'plugins', 'notifications', 'ipWhitelist', 'https', 'acme', 'workers', 'cloudflareBanSync', 'statusPage', 'trustedProxies', 'cloudflareTunnelProxies', 'requireCloudflare', 'maintenanceMode', 'enableDpSessionApi', 'dpSessionApiDomain']); // lint-allow: setting names, not paths

// Extra scopes a config document needs besides config:write.
function scopesForDoc(doc) {
    const need = new Set(['config:write']);
    if (!doc || typeof doc !== 'object') return need;
    if (doc.vhosts !== undefined) need.add('routes:write');
    if (doc.rules !== undefined) need.add('rules:write');
    if (doc.settings && typeof doc.settings === 'object' && Object.keys(doc.settings).some((k) => ADMIN_SETTINGS.has(k))) need.add('admin');
    return need;
}

function createTokenStore({ file, log, now = () => Date.now() }) {
    let tokens = [];
    const writer = createDebouncedWriter(file, () => JSON.stringify(tokens, null, 2), { delayMs: 2000, mode: 0o600, onError: (e) => log.error('[TOKENS] save failed:', e.message) });

    function load() {
        try {
            const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
            tokens = Array.isArray(raw) ? raw.filter((x) => x && typeof x.id === 'string' && typeof x.hash === 'string' && Array.isArray(x.scopes)) : [];
        } catch (e) {
            if (e.code !== 'ENOENT') log.error('[TOKENS] api-tokens.json could not be read:', e.message);
            tokens = [];
        }
    }

    // role (workspace tokens): the most the token may do in its workspace,
    // whatever its scopes: 'viewer', 'editor' or 'owner'.
    function create({ name, scopes, expiresDays, role }) {
        if (role !== undefined && !['viewer', 'editor', 'owner'].includes(role)) throw Object.assign(new Error('tokens.role'), { code: 'tokens.role' });
        const label = String(name || '').trim();
        if (!label || label.length > 64) throw Object.assign(new Error('tokens.name'), { code: 'tokens.name' });
        if (!Array.isArray(scopes) || !scopes.length || !scopes.every((s) => SCOPES.includes(s))) throw Object.assign(new Error('tokens.scopes'), { code: 'tokens.scopes' });
        if (expiresDays !== undefined && expiresDays !== null && (!Number.isInteger(expiresDays) || expiresDays < 1 || expiresDays > 3650)) throw Object.assign(new Error('tokens.expires'), { code: 'tokens.expires' });
        if (tokens.length >= MAX_TOKENS) throw Object.assign(new Error('tokens.limit'), { code: 'tokens.limit' });
        const id = crypto.randomBytes(6).toString('hex');
        const secret = crypto.randomBytes(32).toString('base64url');
        const record = { id, name: label, scopes: [...new Set(scopes)], hash: sha(secret).toString('hex'), createdAt: now(), expiresAt: expiresDays ? now() + expiresDays * 86400000 : null, lastUsedAt: null, ...(role ? { role } : {}) };
        tokens.push(record);
        writer.schedule();
        return { token: `dsp_${id}_${secret}`, record: view(record) };
    }

    // Returns the token record for a valid, unexpired bearer value, or null.
    function verify(header) {
        const m = /^Bearer\s+(\S+)$/i.exec(String(header || ''));
        if (!m) return null;
        const parts = TOKEN_RE.exec(m[1]);
        if (!parts) return null;
        const record = tokens.find((x) => x.id === parts[1]);
        // Always hash and compare, so timing does not reveal valid ids.
        const want = record ? Buffer.from(record.hash, 'hex') : Buffer.alloc(32);
        const ok = crypto.timingSafeEqual(want, sha(parts[2])) && Boolean(record);
        if (!ok) return null;
        if (record.expiresAt !== null && record.expiresAt <= now()) return null;
        const t0 = now();
        if (!record.lastUsedAt || t0 - record.lastUsedAt > 60000) {
            record.lastUsedAt = t0;
            writer.schedule();
        }
        return record;
    }

    const allows = (record, scope) => scope !== null && (record.scopes.includes('admin') || record.scopes.includes(scope));

    function revoke(id) {
        const before = tokens.length;
        tokens = tokens.filter((x) => x.id !== id);
        if (tokens.length !== before) writer.schedule();
        return tokens.length !== before;
    }

    const view = (x) => ({ id: x.id, name: x.name, scopes: x.scopes, ...(x.role ? { role: x.role } : {}), createdAt: x.createdAt, expiresAt: x.expiresAt, lastUsedAt: x.lastUsedAt, expired: x.expiresAt !== null && x.expiresAt <= now() });
    const list = () => tokens.map(view);

    load();
    return { create, verify, allows, revoke, list, load, flush: () => writer.flush() };
}

module.exports = { createTokenStore, scopeFor, scopesForDoc, ADMIN_SETTINGS, SCOPES, NEVER_BY_TOKEN };
