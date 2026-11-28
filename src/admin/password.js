'use strict';

// Dashboard password hashing with scrypt (built-in, memory-hard).
// Stored format: scrypt$N$r$p$<salt b64url>$<hash b64url>

const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);
const PARAMS = { N: 2 ** 15, r: 8, p: 1 };
const KEY_LEN = 64;
const MAXMEM = 128 * PARAMS.N * PARAMS.r * 2;

function encode(params, salt, hash) {
    return ['scrypt', params.N, params.r, params.p, salt.toString('base64url'), hash.toString('base64url')].join('$');
}

function decode(stored) {
    if (typeof stored !== 'string') return null;
    const parts = stored.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return null;
    const [N, r, p] = parts.slice(1, 4).map(Number);
    if (![N, r, p].every(Number.isInteger) || N > 2 ** 20 || r > 32 || p > 16) return null;
    return { params: { N, r, p }, salt: Buffer.from(parts[4], 'base64url'), hash: Buffer.from(parts[5], 'base64url') };
}

async function hashPassword(password) {
    const salt = crypto.randomBytes(16);
    const hash = await scrypt(String(password), salt, KEY_LEN, { ...PARAMS, maxmem: MAXMEM });
    return encode(PARAMS, salt, hash);
}

function hashPasswordSync(password) {
    const salt = crypto.randomBytes(16);
    const hash = crypto.scryptSync(String(password), salt, KEY_LEN, { ...PARAMS, maxmem: MAXMEM });
    return encode(PARAMS, salt, hash);
}

async function verifyPassword(password, stored) {
    const d = decode(stored);
    if (!d || typeof password !== 'string' || password.length > 1024) return false;
    const maxmem = 128 * d.params.N * d.params.r * 2;
    const hash = await scrypt(password, d.salt, d.hash.length, { ...d.params, maxmem });
    return crypto.timingSafeEqual(hash, d.hash);
}

const COMMON = new Set([
    'password', 'password1', 'password123', '123456789012', 'qwertyuiop12', 'administrator',
    'dasiiproxy', 'dasiproxy', 'sifre123456', 'şifre123456', 'admin1234567', 'letmein12345', // lint-allow: common-password data, not UI text
]);

// Returns null when acceptable, or a locale key explaining the problem.
function passwordProblem(password) {
    if (typeof password !== 'string' || [...password].length < 12) return 'password.tooShort';
    if (COMMON.has(password.toLowerCase())) return 'password.tooCommon';
    const classes = [/\p{L}/u, /\p{N}/u, /[^\p{L}\p{N}]/u].filter((re) => re.test(password)).length;
    // Long passphrases are fine with one class; shorter ones need variety.
    if ([...password].length < 16 && classes < 2) return 'password.lowVariety';
    if (new Set(password).size < 5) return 'password.lowVariety';
    return null;
}

module.exports = { hashPassword, hashPasswordSync, verifyPassword, passwordProblem };
