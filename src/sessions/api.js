'use strict';

// dpsession REST API: ban or unban every IP seen with a given session UUID.
//   GET|POST https://<dpSessionApiDomain>/dpsession/api/?ban=<uuid>
//   Authorization: Bearer <dpSessionApiKey>
// The API stays off unless a strong key (>= 32 random bytes) and a domain
// are configured. The key is never accepted in the query string.

const crypto = require('crypto');
const { t } = require('../i18n');

const MIN_KEY_LENGTH = 43; // base64url of 32 bytes
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RATE_LIMIT = 30; // requests per IP per minute
const RATE_WINDOW_MS = 60 * 1000;

function generateApiKey() {
    return crypto.randomBytes(32).toString('base64url');
}

function isStrongKey(key) {
    return typeof key === 'string' && key.length >= MIN_KEY_LENGTH;
}

// Constant-time comparison of two tokens. A length mismatch returns early:
// key lengths are fixed and public (base64url of 32 bytes), only the content
// is secret, and the equal-length comparison runs in constant time.
function safeEqual(a, b) {
    const ba = Buffer.from(String(a));
    const bb = Buffer.from(String(b));
    if (ba.length !== bb.length) {
        crypto.timingSafeEqual(ba, ba); // same work either way
        return false;
    }
    return crypto.timingSafeEqual(ba, bb);
}

function bearerToken(req) {
    const h = req.headers.authorization;
    if (typeof h !== 'string') return null;
    const m = /^Bearer\s+(\S+)$/i.exec(h.trim());
    return m ? m[1] : null;
}

function createDpSessionApi({ getConfig, findIpsForSession, ban, unban, log }) {
    const hits = new Map();
    let warned = false;

    function enabled() {
        const c = getConfig();
        if (!c.enableDpSessionApi) return false;
        const ok = isStrongKey(c.dpSessionApiKey) && typeof c.dpSessionApiDomain === 'string' && c.dpSessionApiDomain.length > 0;
        if (!ok && !warned) {
            warned = true;
            log.error('[dpSession API] disabled: needs dpSessionApiDomain and a dpSessionApiKey of at least 32 random bytes');
        }
        if (ok) warned = false;
        return ok;
    }

    function matches(req, host) {
        return enabled() && host === getConfig().dpSessionApiDomain.toLowerCase() && req.url.startsWith('/dpsession/api/');
    }

    function rateLimited(ip) {
        const now = Date.now();
        let rec = hits.get(ip);
        if (!rec || now - rec.start > RATE_WINDOW_MS) {
            rec = { start: now, count: 0 };
            hits.set(ip, rec);
        }
        rec.count++;
        if (hits.size > 10000) {
            for (const [k, v] of hits) if (now - v.start > RATE_WINDOW_MS) hits.delete(k);
        }
        return rec.count > RATE_LIMIT;
    }

    function send(res, status, key, vars, extra = {}) {
        res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...extra });
        res.end(t(key, vars));
    }

    function handle(req, res, ip) {
        if (rateLimited(ip)) return send(res, 429, 'dpsession.rateLimited', {}, { 'Retry-After': '60' });
        const token = bearerToken(req);
        if (!token || !safeEqual(token, getConfig().dpSessionApiKey)) {
            log.warn('[dpSession API] auth failed from', ip);
            return send(res, 401, 'dpsession.authMismatch', {}, { 'WWW-Authenticate': 'Bearer' });
        }
        const params = new URL(req.url, 'http://localhost').searchParams;
        const banId = params.get('ban');
        const unbanId = params.get('unban');
        const sid = banId || unbanId;
        if (!sid || !UUID.test(sid) || (banId && unbanId)) return send(res, 400, 'dpsession.missingParam');

        const ips = findIpsForSession(sid.toLowerCase());
        const changed = banId ? ban(ips) : unban(ips);
        log.info('[dpSession API]', banId ? 'ban' : 'unban', sid, changed.join(','));
        return send(res, 200, banId ? 'dpsession.banned' : 'dpsession.unbanned', { sid, ips: changed.join(', ') });
    }

    return { matches, handle, enabled };
}

module.exports = { createDpSessionApi, generateApiKey, isStrongKey, safeEqual, MIN_KEY_LENGTH };
