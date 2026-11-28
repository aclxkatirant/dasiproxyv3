'use strict';

// Minimal ACME (RFC 8555) client for HTTP-01: account, order, challenge,
// finalize, download. ES256 account and certificate keys; JWS built with
// node:crypto, CSR with src/tls/der.js; HTTP via the global fetch.
//
// Verified only against the mock in test/acme.test.js, not against a real
// CA (see docs/v3.1-report.md, Unverified).
//
// challenges: an object with set(token, keyAuthorization) and
// delete(token); the proxy answers /.well-known/acme-challenge/<token>.

const crypto = require('crypto');
const { buildCsr } = require('./der');

const b64u = (buf) => Buffer.from(buf).toString('base64url');

function thumbprint(publicKey) {
    const jwk = publicKey.export({ format: 'jwk' });
    // RFC 7638: required members in lexicographic order.
    return b64u(crypto.createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest());
}

function createAcmeClient({ directoryUrl, accountKey, email = '', challenges, fetchImpl = fetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), pollMs = 2000, maxPolls = 30 }) {
    const publicKey = crypto.createPublicKey(accountKey);
    const jwk = (({ crv, kty, x, y }) => ({ crv, kty, x, y }))(publicKey.export({ format: 'jwk' }));
    const thumb = thumbprint(publicKey);
    let dir = null;
    let nonce = null;
    let kid = null;

    async function http(url, init) {
        const res = await fetchImpl(url, init);
        const n = res.headers.get('replay-nonce');
        if (n) nonce = n;
        const text = await res.text();
        let json = null;
        if ((res.headers.get('content-type') || '').includes('json')) {
            try {
                json = JSON.parse(text);
            } catch {
                json = null;
            }
        }
        return { status: res.status, headers: res.headers, text, json };
    }

    async function directory() {
        if (!dir) {
            const r = await http(directoryUrl, { method: 'GET' });
            if (r.status !== 200 || !r.json || !r.json.newNonce) throw acmeError('acme.directory', r);
            dir = r.json;
        }
        return dir;
    }

    async function freshNonce() {
        if (nonce) {
            const n = nonce;
            nonce = null;
            return n;
        }
        const r = await http((await directory()).newNonce, { method: 'HEAD' });
        if (!nonce) throw acmeError('acme.nonce', r);
        const n = nonce;
        nonce = null;
        return n;
    }

    // Signed POST; payload null means POST-as-GET. Retries once on badNonce.
    async function post(url, payload, retry = true) {
        const header = { alg: 'ES256', nonce: await freshNonce(), url, ...(kid ? { kid } : { jwk }) };
        const p = b64u(JSON.stringify(header));
        const pl = payload === null ? '' : b64u(JSON.stringify(payload));
        const sig = crypto.sign('sha256', Buffer.from(`${p}.${pl}`), { key: accountKey, dsaEncoding: 'ieee-p1363' });
        const r = await http(url, { method: 'POST', headers: { 'content-type': 'application/jose+json' }, body: JSON.stringify({ protected: p, payload: pl, signature: b64u(sig) }) });
        if (r.status === 400 && retry && r.json && r.json.type === 'urn:ietf:params:acme:error:badNonce') return post(url, payload, false);
        if (r.status >= 400) throw acmeError('acme.request', r);
        return r;
    }

    async function account() {
        if (kid) return kid;
        const d = await directory();
        const r = await post(d.newAccount, { termsOfServiceAgreed: true, ...(email ? { contact: [`mailto:${email}`] } : {}) });
        kid = r.headers.get('location');
        if (!kid) throw acmeError('acme.account', r);
        return kid;
    }

    async function poll(url, done) {
        for (let i = 0; i < maxPolls; i++) {
            const r = await post(url, null);
            if (r.json && r.json.status === 'invalid') throw acmeError('acme.invalid', r);
            if (r.json && done(r.json.status)) return r.json;
            await sleep(pollMs);
        }
        throw new Error('acme.timeout');
    }

    // Issues a certificate for the domains; returns { cert, key } PEM.
    async function issue(domains) {
        await account();
        const d = await directory();
        const orderRes = await post(d.newOrder, { identifiers: domains.map((value) => ({ type: 'dns', value })) });
        const orderUrl = orderRes.headers.get('location');
        const order = orderRes.json;
        const tokens = [];
        try {
            for (const authzUrl of order.authorizations) {
                const authz = (await post(authzUrl, null)).json;
                if (authz.status === 'valid') continue;
                const ch = (authz.challenges || []).find((c) => c.type === 'http-01');
                if (!ch) throw new Error('acme.noHttp01');
                challenges.set(ch.token, `${ch.token}.${thumb}`);
                tokens.push(ch.token);
                await post(ch.url, {});
                await poll(authzUrl, (s) => s === 'valid');
            }
            const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
            await post(order.finalize, { csr: b64u(buildCsr(privateKey, domains)) });
            const done = await poll(orderUrl, (s) => s === 'valid');
            const cert = (await post(done.certificate, null)).text;
            return { cert, key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
        } finally {
            for (const t of tokens) challenges.delete(t);
        }
    }

    return { issue, account, thumbprint: thumb };
}

function acmeError(code, r) {
    const detail = r && r.json && (r.json.detail || r.json.type);
    return Object.assign(new Error(detail ? `${code}: ${String(detail).slice(0, 200)}` : code), { code, status: r && r.status });
}

module.exports = { createAcmeClient, thumbprint };
