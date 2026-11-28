'use strict';

// Dashboard sessions, CSRF protection and login throttling.
// - Session tokens are 32 random bytes in an HttpOnly, SameSite=Strict cookie;
//   only their SHA-256 is kept in memory.
// - Each session has its own CSRF token, required on every state-changing
//   request in the X-CSRF-Token header.
// - Failed logins are limited per IP and for the whole account.

const crypto = require('crypto');

const COOKIE = 'dasii_sid';
const IDLE_MS = 30 * 60 * 1000;
const ABSOLUTE_MS = 12 * 60 * 60 * 1000;
const MAX_SESSIONS = 100;

const IP_MAX_FAILS = 5;
const ACCOUNT_MAX_FAILS = 20;
const FAIL_WINDOW_MS = 15 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function parseCookies(header) {
    const out = {};
    if (typeof header !== 'string') return out;
    for (const part of header.split(';')) {
        const i = part.indexOf('=');
        if (i === -1) continue;
        const k = part.slice(0, i).trim();
        if (k && !(k in out)) out[k] = part.slice(i + 1).trim();
    }
    return out;
}

function createAuth({ now = () => Date.now() } = {}) {
    const sessions = new Map(); // sha256(token) -> { csrf, created, lastSeen, pendingTotp }
    const fails = new Map(); // ip -> { count, first, lockedUntil }
    let account = { count: 0, first: 0, lockedUntil: 0 };

    function createSession() {
        const token = crypto.randomBytes(32).toString('base64url');
        const t = now();
        if (sessions.size >= MAX_SESSIONS) {
            const oldest = [...sessions.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)[0];
            sessions.delete(oldest[0]);
        }
        const session = { csrf: crypto.randomBytes(32).toString('base64url'), created: t, lastSeen: t };
        sessions.set(sha256(token), session);
        return { token, session };
    }

    function getSession(req) {
        const token = parseCookies(req.headers.cookie)[COOKIE];
        if (!token || token.length > 100) return null;
        const id = sha256(token);
        const s = sessions.get(id);
        if (!s) return null;
        const t = now();
        if (t - s.lastSeen > IDLE_MS || t - s.created > ABSOLUTE_MS) {
            sessions.delete(id);
            return null;
        }
        s.lastSeen = t;
        s.id = id;
        return s;
    }

    function destroySession(session) {
        if (session && session.id) sessions.delete(session.id);
    }

    function destroyAll() {
        sessions.clear();
    }

    function checkCsrf(req, session) {
        const sent = req.headers['x-csrf-token'];
        if (!session || typeof sent !== 'string' || sent.length !== session.csrf.length) return false;
        return crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(session.csrf));
    }

    function cookieHeader(token, { secure }) {
        const attrs = [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${ABSOLUTE_MS / 1000}`];
        if (secure) attrs.push('Secure');
        return attrs.join('; ');
    }

    function clearCookieHeader({ secure }) {
        const attrs = [`${COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'];
        if (secure) attrs.push('Secure');
        return attrs.join('; ');
    }

    // Returns 0 when login may be attempted, else milliseconds until it may.
    // The account-wide lock never applies to exempt (whitelisted/loopback)
    // IPs, nor to an IP's first attempt, so a distributed attacker cannot
    // lock the real admin out; each new IP still gets only one try.
    function lockedFor(ip, { exempt = false } = {}) {
        const t = now();
        const rec = fails.get(ip);
        const ipWait = rec && rec.lockedUntil > t ? rec.lockedUntil - t : 0;
        const accountApplies = !exempt && Boolean(rec);
        const accWait = accountApplies && account.lockedUntil > t ? account.lockedUntil - t : 0;
        return Math.max(ipWait, accWait);
    }

    // Counts the attempt before any async work so parallel requests cannot
    // slip past the limit; releaseAttempt() undoes it after a success.
    function reserveAttempt(ip) {
        recordFailure(ip);
    }

    function releaseAttempt(ip) {
        fails.delete(ip);
        account.count = Math.max(0, account.count - 1);
    }

    // TOTP replay protection: a code's time step can be used only once.
    let lastTotpCounter = -1;
    function acceptTotpCounter(counter) {
        if (counter === null || counter <= lastTotpCounter) return false;
        lastTotpCounter = counter;
        return true;
    }

    function recordFailure(ip) {
        const t = now();
        let rec = fails.get(ip);
        if (!rec || t - rec.first > FAIL_WINDOW_MS) rec = { count: 0, first: t, lockedUntil: 0 };
        rec.count++;
        if (rec.count >= IP_MAX_FAILS) rec.lockedUntil = t + LOCK_MS;
        fails.set(ip, rec);

        if (t - account.first > FAIL_WINDOW_MS) account = { count: 0, first: t, lockedUntil: account.lockedUntil };
        account.count++;
        if (account.count >= ACCOUNT_MAX_FAILS) account.lockedUntil = t + LOCK_MS;
    }

    function recordSuccess(ip) {
        fails.delete(ip);
    }

    // Drops expired sessions and stale throttle records; call periodically.
    function sweep() {
        const t = now();
        for (const [id, s] of sessions) {
            if (t - s.lastSeen > IDLE_MS || t - s.created > ABSOLUTE_MS) sessions.delete(id);
        }
        for (const [ip, rec] of fails) {
            if (rec.lockedUntil < t && t - rec.first > FAIL_WINDOW_MS) fails.delete(ip);
        }
    }

    return {
        createSession,
        getSession,
        destroySession,
        destroyAll,
        checkCsrf,
        cookieHeader,
        clearCookieHeader,
        lockedFor,
        reserveAttempt,
        releaseAttempt,
        acceptTotpCounter,
        recordFailure,
        recordSuccess,
        sweep,
        stats: () => ({ sessions: sessions.size, throttled: fails.size }),
    };
}

module.exports = { createAuth, parseCookies, COOKIE, IP_MAX_FAILS, ACCOUNT_MAX_FAILS, LOCK_MS, IDLE_MS };
