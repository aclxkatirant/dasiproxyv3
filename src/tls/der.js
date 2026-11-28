'use strict';

// Minimal DER (ASN.1) encoder/reader for what dasiiproxy needs without a
// dependency: certificate signing requests for ACME, and self-signed
// certificates (a fallback certificate for the HTTPS listener, and tests).
// Keys are EC P-256; signatures are ecdsa-with-SHA256.

const crypto = require('crypto');

function len(n) {
    if (n < 0x80) return Buffer.from([n]);
    const bytes = [];
    while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), len(body.length), body]);
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const set = (...items) => tlv(0x31, Buffer.concat(items));
const ctx = (n, body) => tlv(0xa0 + n, body);

function int(value) {
    let b = Buffer.isBuffer(value) ? value : Buffer.from([value]);
    let i = 0;
    while (i < b.length - 1 && b[i] === 0 && !(b[i + 1] & 0x80)) i++;
    b = b.subarray(i);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return tlv(0x02, b);
}

function oid(str) {
    const parts = str.split('.').map(Number);
    const out = [40 * parts[0] + parts[1]];
    for (const p of parts.slice(2)) {
        const stack = [p & 0x7f];
        let v = Math.floor(p / 128);
        while (v > 0) {
            stack.unshift(0x80 | (v & 0x7f));
            v = Math.floor(v / 128);
        }
        out.push(...stack);
    }
    return tlv(0x06, Buffer.from(out));
}

const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const bitString = (b) => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const octets = (b) => tlv(0x04, b);

function time(ms) {
    const d = new Date(ms);
    const p = (n, w = 2) => String(n).padStart(w, '0');
    const rest = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
    const y = d.getUTCFullYear();
    return y < 2050 ? tlv(0x17, Buffer.from(`${p(y % 100)}${rest}`)) : tlv(0x18, Buffer.from(`${p(y, 4)}${rest}`));
}

const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const name = (cn) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));
const sanExtension = (names) => seq(oid('2.5.29.17'), octets(seq(...names.map((n) => tlv(0x82, Buffer.from(n, 'ascii'))))));
const spki = (key) => (key.type === 'public' ? key : crypto.createPublicKey(key)).export({ type: 'spki', format: 'der' });

// Certificate signing request (PKCS#10) for the given names, DER.
function buildCsr(privateKey, names) {
    const info = seq(int(0), name(names[0]), spki(privateKey), ctx(0, seq(oid('1.2.840.113549.1.9.14'), set(seq(sanExtension(names))))));
    const sig = crypto.sign('sha256', info, privateKey);
    return seq(info, ECDSA_SHA256, bitString(sig));
}

// X.509 v3 certificate, DER. subjectKey: public key of the subject;
// issuerKey: private key that signs (the same key for self-signed).
function buildCertificate({ subjectKey, issuerKey, names, issuerName = names[0], notBefore, notAfter, serial = crypto.randomBytes(12), ca = false }) {
    // basicConstraints CA:TRUE (critical) for CA certificates.
    const exts = ca ? [seq(oid('2.5.29.19'), tlv(0x01, Buffer.from([0xff])), octets(seq(tlv(0x01, Buffer.from([0xff]))))), sanExtension(names)] : [sanExtension(names)];
    const tbs = seq(ctx(0, int(2)), int(serial), ECDSA_SHA256, name(issuerName), seq(time(notBefore), time(notAfter)), name(names[0]), spki(subjectKey), tlv(0xa3, seq(...exts)));
    const sig = crypto.sign('sha256', tbs, issuerKey);
    return seq(tbs, ECDSA_SHA256, bitString(sig));
}

const toPem = (der, label) => `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

// Self-signed certificate + key as PEM strings.
function selfSigned(names, { now = Date.now(), days = 365 } = {}) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const der = buildCertificate({ subjectKey: publicKey, issuerKey: privateKey, names, notBefore: now - 60000, notAfter: now + days * 86400000 });
    return { cert: toPem(der, 'CERTIFICATE'), key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

// Reader: returns { tag, body, end } for the element at offset.
function read(buf, offset = 0) {
    const tag = buf[offset];
    let l = buf[offset + 1];
    let p = offset + 2;
    if (l & 0x80) {
        const n = l & 0x7f;
        if (n < 1 || n > 3) throw new Error('der.length');
        l = 0;
        for (let i = 0; i < n; i++) l = (l << 8) | buf[p++];
    }
    if (p + l > buf.length) throw new Error('der.truncated');
    return { tag, body: buf.subarray(p, p + l), start: offset, end: p + l };
}
function children(body) {
    const out = [];
    for (let o = 0; o < body.length; ) {
        const el = read(body, o);
        out.push(el);
        o = el.end;
    }
    return out;
}

// Public key and DNS names of a CSR; throws when its signature is wrong.
function parseCsr(der) {
    const outer = read(der);
    const top = children(outer.body); // info, algorithm, signature
    if (top.length !== 3 || top[0].tag !== 0x30 || top[2].tag !== 0x03) throw new Error('csr.format');
    const infoTlv = outer.body.subarray(top[0].start, top[0].end);
    const info = children(top[0].body); // version, subject, spki, [0] attributes
    if (info.length < 3) throw new Error('csr.format');
    const publicKey = crypto.createPublicKey({ key: Buffer.from(top[0].body.subarray(info[2].start, info[2].end)), format: 'der', type: 'spki' });
    if (!crypto.verify('sha256', infoTlv, publicKey, top[2].body.subarray(1))) throw new Error('csr.signature');
    const names = [];
    const walk = (buf, depth) => {
        if (depth > 8) return;
        for (const el of children(buf)) {
            if (el.tag === 0x82) names.push(el.body.toString('ascii'));
            else if (el.tag & 0x20) walk(el.body, depth + 1);
            else if (el.tag === 0x04) {
                try {
                    walk(el.body, depth + 1);
                } catch {
                    // an octet string that is not nested DER
                }
            }
        }
    };
    if (info[3]) walk(info[3].body, 0);
    return { publicKey, names };
}

module.exports = { buildCsr, buildCertificate, selfSigned, parseCsr, toPem };
