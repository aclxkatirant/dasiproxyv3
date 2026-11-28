'use strict';

// Dashboard sessions, CSRF protection and login throttling.
// - Session tokens are 32 random bytes in an HttpOnly, SameSite=Strict cookie;
//   only their SHA-256 is kept in memory.
// - Each session has its own CSRF token, required on every state-changing
//   request in the X-CSRF-Token header.
// - Failed logins are limited per IP and for the whole account.

const crypto = require('crypto');
const { subnetKey } = require('../security/ip');

const COOKIE = 'dasii_sid';
const IDLE_MS = 30 * 60 * 1000;
const ABSOLUTE_MS = 12 * 60 * 60 * 1000;
const MAX_SESSIONS = 100;

const IP_MAX_FAILS = 5;
const ACCOUNT_MAX_FAILS = 20;
const FAIL_WINDOW_MS = 15 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Throttle key: IPv4 as is, IPv6 grouped by /64.
const bucket = subnetKey;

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
    const sessions = new Map(); // sha256(token) -> { csrf, created, lastSeen, userId, pendingTotp }
    const fails = new Map(); // ip -> { count, first, lockedUntil }
    let account = { count: 0, first: 0, lockedUntil: 0 };

    // userId: 'owner' (the platform owner, the only account in single-user
    // mode) or a user id from the workspace registry.
    function createSession({ userId = 'owner', mustChangePassword = false } = {}) {
        const token = crypto.randomBytes(32).toString('base64url');
        const t = now();
        if (sessions.size >= MAX_SESSIONS) {
            const oldest = [...sessions.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)[0];
            sessions.delete(oldest[0]);
        }
        const session = { csrf: crypto.randomBytes(32).toString('base64url'), created: t, lastSeen: t, userId, mustChangePassword: Boolean(mustChangePassword) };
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

    // Ends every session of one user (password change, reset, disable,
    // "log out everywhere"); returns how many ended.
    function destroyUser(userId) {
        let n = 0;
        for (const [id, s] of sessions) {
            if (s.userId === userId) {
                sessions.delete(id);
                n++;
            }
        }
        return n;
    }

    // Open sessions of one user, newest first; never the tokens.
    function sessionsOf(userId, current) {
        const t = now();
        const out = [];
        for (const s of sessions.values()) {
            if (s.userId !== userId || t - s.lastSeen > IDLE_MS || t - s.created > ABSOLUTE_MS) continue;
            out.push({ created: s.created, lastSeen: s.lastSeen, current: s === current });
        }
        return out.sort((a, b) => b.lastSeen - a.lastSeen);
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
    // The account-wide lock applies to every IP except exempt ones
    // (whitelisted or loopback), which is the admin's way back in during an
    // attack: log in from the server itself (SSH tunnel) or a whitelisted IP.
    function lockedFor(ip, { exempt = false } = {}) {
        const t = now();
        const rec = fails.get(bucket(ip));
        const ipWait = rec && rec.lockedUntil > t ? rec.lockedUntil - t : 0;
        const accWait = !exempt && account.lockedUntil > t ? account.lockedUntil - t : 0;
        return Math.max(ipWait, accWait);
    }

    // Counts the attempt before any async work so parallel requests cannot
    // slip past the limit. Returns a ticket; releaseAttempt(ticket) undoes
    // exactly this one attempt (and only the locks it caused).
    function reserveAttempt(ip, opts) {
        return recordFailure(ip, opts);
    }

    function releaseAttempt(ticket) {
        if (!ticket || ticket.released) return;
        ticket.released = true;
        const rec = fails.get(ticket.key);
        if (rec && rec === ticket.rec) {
            rec.count = Math.max(0, rec.count - 1);
            if (ticket.lockedIp) rec.lockedUntil = 0;
        }
        if (account === ticket.account) {
            account.count = Math.max(0, account.count - 1);
            if (ticket.lockedAccount) account.lockedUntil = 0;
        }
    }

    // TOTP replay protection: a code's time step can be used only once.
    // Kept per user.
    const lastTotpCounter = new Map();
    function acceptTotpCounter(counter, userId = 'owner') {
        const last = lastTotpCounter.has(userId) ? lastTotpCounter.get(userId) : -1;
        if (counter === null || counter <= last) return false;
        lastTotpCounter.set(userId, counter);
        return true;
    }

    // account: false leaves the installation-wide counter alone (multi-user
    // mode counts per user name instead, see src/workspaces/accounts.js).
    function recordFailure(ip, { account: countAccount = true } = {}) {
        const t = now();
        const key = bucket(ip);
        let rec = fails.get(key);
        if (!rec || t - rec.first > FAIL_WINDOW_MS) rec = { count: 0, first: t, lockedUntil: rec ? rec.lockedUntil : 0 };
        rec.count++;
        const lockedIp = rec.count >= IP_MAX_FAILS && rec.lockedUntil <= t;
        if (rec.count >= IP_MAX_FAILS) rec.lockedUntil = Math.max(rec.lockedUntil, t + LOCK_MS);
        fails.set(key, rec);

        if (!countAccount) return { key, rec, account: null, lockedIp, lockedAccount: false, released: false };
        if (t - account.first > FAIL_WINDOW_MS) account = { count: 0, first: t, lockedUntil: account.lockedUntil };
        account.count++;
        const lockedAccount = account.count >= ACCOUNT_MAX_FAILS && account.lockedUntil <= t;
        if (account.count >= ACCOUNT_MAX_FAILS) account.lockedUntil = Math.max(account.lockedUntil, t + LOCK_MS);
        return { key, rec, account, lockedIp, lockedAccount, released: false };
    }

    // Full success (password and, if enabled, TOTP): forget this IP's failures.
    function recordSuccess(ip) {
        fails.delete(bucket(ip));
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
        destroyUser,
        sessionsOf,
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

module.exports = { createAuth, parseCookies, bucket, COOKIE, IP_MAX_FAILS, ACCOUNT_MAX_FAILS, LOCK_MS, IDLE_MS };
