'use strict';

// Login for user accounts (multi-user mode).
//
// - One answer for every failure: unknown user, wrong password, disabled
//   account and locked account are indistinguishable to the caller.
// - Unknown and disabled users cost the same scrypt work as real ones (a
//   dummy hash is verified), so response time does not reveal which user
//   names exist.
// - Failures are counted per user name (known or not), in addition to the
//   per-IP throttle of src/admin/auth.js.
// - The platform owner's credentials are the existing dashboard password
//   and TOTP secret in secrets.json.

const crypto = require('crypto');
const { OWNER_USER } = require('./ids');
const { normalizeUsername } = require('./registry');

const USER_MAX_FAILS = 8;
const FAIL_WINDOW_MS = 15 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;
const MAX_TRACKED = 10000;

function createAccounts({ registry, getConfig, verifyPassword, hashPasswordSync, now = () => Date.now() }) {
    const fails = new Map(); // key -> { count, first, lockedUntil }
    let dummy = null;
    // Hashed once, on first use, with the same parameters as real passwords.
    const dummyHash = () => dummy || (dummy = hashPasswordSync(crypto.randomBytes(24).toString('base64url')));

    // Any string is a key, also names that could never be valid, so probing
    // with junk is throttled like everything else. Bounded by hashing.
    const keyOf = (raw) => normalizeUsername(raw) || `#${crypto.createHash('sha256').update(String(raw).slice(0, 256)).digest('hex').slice(0, 16)}`;

    function lockedFor(raw) {
        const rec = fails.get(keyOf(raw));
        const t = now();
        return rec && rec.lockedUntil > t ? rec.lockedUntil - t : 0;
    }

    function fail(raw) {
        const key = keyOf(raw);
        const t = now();
        let rec = fails.get(key);
        if (!rec || t - rec.first > FAIL_WINDOW_MS) rec = { count: 0, first: t, lockedUntil: rec ? rec.lockedUntil : 0 };
        rec.count++;
        if (rec.count >= USER_MAX_FAILS) rec.lockedUntil = Math.max(rec.lockedUntil, t + LOCK_MS);
        if (!fails.has(key) && fails.size >= MAX_TRACKED) fails.delete(fails.keys().next().value);
        fails.set(key, rec);
    }

    const ownerName = () => registry.getUser(OWNER_USER).username;

    // Resolves to { ok: true, userId, totpSecret, mustChangePassword } or
    // { ok: false }. Never says why it failed. exempt: the caller connected
    // directly from the machine itself (the way back in when somebody keeps
    // an account locked from outside).
    // track: false neither counts failures nor honours a per-user lock
    // (single-user mode, where the v3.1 counters apply instead).
    async function verify(rawUsername, password, { exempt = false, track = true } = {}) {
        const username = normalizeUsername(rawUsername);
        const locked = track && !exempt && lockedFor(rawUsername) > 0;
        let hash = dummyHash();
        let found = null;
        if (username && username === ownerName()) {
            const c = getConfig();
            if (c.dashboardPasswordHash) {
                hash = c.dashboardPasswordHash;
                found = { userId: OWNER_USER, totpSecret: c.totpSecret || null, mustChangePassword: false };
            }
        } else if (username) {
            const user = registry.findUser(username);
            const cred = user && user.status === 'active' ? registry.credentials(user.id) : null;
            if (cred && cred.passwordHash) {
                hash = cred.passwordHash;
                found = { userId: user.id, totpSecret: cred.totpSecret, mustChangePassword: user.mustChangePassword };
            }
        }
        // Always one verification, whatever was found.
        const okPassword = await verifyPassword(typeof password === 'string' ? password : '', hash);
        if (!found || !okPassword || locked) {
            if (track) fail(rawUsername);
            return { ok: false };
        }
        return { ok: true, ...found };
    }

    function success(raw) {
        fails.delete(keyOf(raw));
    }

    function sweep() {
        const t = now();
        for (const [key, rec] of fails) if (rec.lockedUntil < t && t - rec.first > FAIL_WINDOW_MS) fails.delete(key);
    }

    return { verify, success, lockedFor, sweep, ownerName, tracked: () => fails.size };
}

// A password for an account made without a browser (CLI): 20 characters
// from an alphabet without look-alikes, chosen with rejection sampling so
// every character is equally likely. public/password-gen.js is the browser
// twin of this function.
const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
function generatePassword(length = 20, randomBytes = crypto.randomBytes) {
    const n = PASSWORD_ALPHABET.length;
    const limit = 256 - (256 % n); // bytes at or above this would favour the first characters
    let out = '';
    while (out.length < length) {
        for (const b of randomBytes(length * 2)) {
            if (b >= limit) continue;
            out += PASSWORD_ALPHABET[b % n];
            if (out.length === length) break;
        }
    }
    return out;
}

module.exports = { createAccounts, generatePassword, PASSWORD_ALPHABET, USER_MAX_FAILS, LOCK_MS };
