'use strict';

// TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30 s) with built-in crypto.

const crypto = require('crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
    let bits = 0;
    let value = 0;
    let out = '';
    for (const byte of buf) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            out += ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
    return out;
}

function base32Decode(str) {
    const clean = String(str).toUpperCase().replace(/[\s=]/g, '');
    let bits = 0;
    let value = 0;
    const out = [];
    for (const ch of clean) {
        const idx = ALPHABET.indexOf(ch);
        if (idx === -1) throw new Error('invalid base32');
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 255);
            bits -= 8;
        }
    }
    return Buffer.from(out);
}

function generateSecret() {
    return base32Encode(crypto.randomBytes(20));
}

function hotp(key, counter, digits = 6) {
    const msg = Buffer.alloc(8);
    msg.writeBigUInt64BE(BigInt(counter));
    const mac = crypto.createHmac('sha1', key).update(msg).digest();
    const offset = mac[mac.length - 1] & 15;
    const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
    return String(code).padStart(digits, '0');
}

function totp(secret, time = Date.now(), step = 30) {
    return hotp(base32Decode(secret), Math.floor(time / 1000 / step));
}

// Accepts the current step and one step either side (clock drift).
// Returns the matched counter so callers can block replays.
function verifyTotp(secret, code, time = Date.now(), step = 30) {
    if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
    const key = base32Decode(secret);
    const now = Math.floor(time / 1000 / step);
    for (const c of [now - 1, now, now + 1]) {
        const expected = Buffer.from(hotp(key, c));
        if (crypto.timingSafeEqual(expected, Buffer.from(code))) return c;
    }
    return null;
}

function otpauthUrl(secret, label = 'dasiiproxy', issuer = 'dasiiproxy') {
    const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
    return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(label)}?${params}`;
}

module.exports = { generateSecret, totp, verifyTotp, otpauthUrl, base32Encode, base32Decode, hotp };
