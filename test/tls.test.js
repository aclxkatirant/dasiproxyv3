'use strict';

// HTTPS listener: certificate store and SNI, hot reload, self-signed
// fallback, Authenticated Origin Pulls (mTLS), certificate API, settings,
// and ACME HTTP-01 against an in-process mock CA.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const tls = require('tls');
const { selfSigned, buildCertificate, parseCsr, toPem, buildCsr } = require('../src/tls/der');
const { createCertStore, inspect } = require('../src/tls/certs');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');
const { createSettings } = require('../src/config/settings');

const quiet = { info() {}, warn() {}, error() {} };

// Connects with SNI, trusting only the given certificates, and returns the
// presented certificate's SAN list (or the TLS error code).
function peerNames(port, servername, ca, extra = {}) {
    return new Promise((resolve) => {
        const s = tls.connect({ host: '127.0.0.1', port, servername, ca, ...extra }, () => {
            const san = s.getPeerCertificate().subjectaltname || '';
            s.end();
            resolve(san);
        });
        s.on('error', (e) => resolve(e.code || e.message));
    });
}

function httpsGet(port, host, ca, p = '/', extra = {}) {
    return new Promise((resolve, reject) => {
        const req = https.request({ host: '127.0.0.1', port, path: p, servername: host, headers: cfHeaders(host), ca, agent: false, ...extra }, (res) => {
            let body = '';
            res.on('data', (d) => (body += d));
            res.on('end', () => resolve({ status: res.statusCode, body }));
        });
        req.on('error', reject);
        req.end();
    });
}

test('DER: self-signed certificates and CSRs parse; tampered CSRs are refused', () => {
    const s = selfSigned(['a.test', 'www.a.test'], { days: 30 });
    const x = new crypto.X509Certificate(s.cert);
    assert.equal(x.subjectAltName, 'DNS:a.test, DNS:www.a.test');
    assert.equal(x.checkPrivateKey(crypto.createPrivateKey(s.key)), true);
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const csr = buildCsr(privateKey, ['x.test', 'y.test']);
    assert.deepEqual(parseCsr(csr).names, ['x.test', 'y.test']);
    const bad = Buffer.from(csr);
    bad[bad.length - 5] ^= 0xff;
    assert.throws(() => parseCsr(bad));
});

test('inspect: mismatched keys, garbage and expired certificates', () => {
    const a = selfSigned(['a.test']);
    const b = selfSigned(['b.test']);
    assert.equal(inspect(a.cert, b.key).error, 'certs.keyMismatch');
    assert.equal(inspect('nope', a.key).error, 'certs.badCert');
    assert.equal(inspect(a.cert, 'nope').error, 'certs.badKey');
    const old = selfSigned(['old.test'], { now: Date.now() - 400 * 86400000, days: 30 });
    assert.equal(inspect(old.cert, old.key).info.expired, true);
});

test('store: SNI picks exact, then wildcard, then the default; expired and broken pairs are skipped', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-certs-'));
    try {
        const store = createCertStore({ dir, log: quiet, getDefaultName: () => 'main' });
        store.put('main', ...Object.values(selfSigned(['main.test'])));
        store.put('wild', ...Object.values(selfSigned(['*.shop.test'])));
        store.put('exact', ...Object.values(selfSigned(['a.shop.test'])));
        const old = selfSigned(['old.test'], { now: Date.now() - 400 * 86400000, days: 30 });
        fs.writeFileSync(path.join(dir, 'old.crt'), old.cert);
        fs.writeFileSync(path.join(dir, 'old.key'), old.key);
        fs.writeFileSync(path.join(dir, 'broken.crt'), 'x');
        store.load();
        assert.equal(store.match('a.shop.test').name, 'exact');
        assert.equal(store.match('b.shop.test').name, 'wild');
        assert.equal(store.match('x.y.shop.test').name, 'main'); // wildcards cover one label
        assert.equal(store.match('unknown.test').name, 'main');
        assert.equal(store.match('old.test').name, 'main');
        assert.ok(store.list().every((c) => !('key' in c)));
        assert.throws(() => store.put('../evil', 'a', 'b'), /certs.name/);
        assert.equal(store.remove('exact'), true);
        assert.equal(store.match('a.shop.test').name, 'wild');
        assert.equal(fs.statSync(path.join(dir, 'main.key')).mode & 0o077, process.platform === 'win32' ? fs.statSync(path.join(dir, 'main.key')).mode & 0o077 : 0);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('HTTPS listener: SNI certificates, fallback, hot reload through the API, proxying', async () => {
    const up = await startUpstream((req, res) => res.end(`ok ${req.headers.host}`));
    const ctx = await startApp({ config: { https: { enabled: true } }, vhosts: { 'a.test': String(up.port), 'b.test': String(up.port) }, appOptions: { healthChecks: false } });
    try {
        assert.ok(ctx.ports.https > 0);
        const a = selfSigned(['a.test']);
        // No certificate yet: a self-signed fallback that is not ours.
        assert.equal(await peerNames(ctx.ports.https, 'a.test', [a.cert]), 'DEPTH_ZERO_SELF_SIGNED_CERT');
        const imp = await admin(ctx, 'POST', '/api/v1/certs', { name: 'a', cert: a.cert, key: a.key });
        assert.equal(imp.status, 200, imp.text);
        assert.match(await peerNames(ctx.ports.https, 'a.test', [a.cert]), /DNS:a\.test/);
        const r = await httpsGet(ctx.ports.https, 'a.test', [a.cert]);
        assert.equal(r.status, 200);
        assert.equal(r.body, 'ok a.test');
        const list = (await admin(ctx, 'GET', '/api/v1/certs')).json;
        assert.equal(list.https.listening, true);
        assert.deepEqual(list.certs.map((c) => c.name), ['a']);
        assert.equal(JSON.stringify(list).includes('PRIVATE KEY'), false);
        const b = selfSigned(['b.test']);
        assert.equal((await admin(ctx, 'POST', '/api/v1/certs', { name: 'b', cert: b.cert, key: a.key })).json.code, 'certs.keyMismatch');
        assert.equal((await admin(ctx, 'POST', '/api/v1/certs', { name: '../x', cert: b.cert, key: b.key })).status, 400);
        assert.equal((await admin(ctx, 'POST', '/api/v1/certs/delete', { name: 'a' })).status, 200);
        assert.equal(await peerNames(ctx.ports.https, 'a.test', [a.cert]), 'DEPTH_ZERO_SELF_SIGNED_CERT');
        assert.equal((await admin(ctx, 'POST', '/api/v1/certs/delete', { name: 'a' })).status, 404);
    } finally {
        await ctx.close();
        await up.close();
    }
});

function makeCa(caName = 'origin-pull-ca.test') {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const now = Date.now();
    const der = buildCertificate({ subjectKey: publicKey, issuerKey: privateKey, names: [caName], notBefore: now - 60000, notAfter: now + 86400000, ca: true });
    const issue = (names) => {
        const k = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const cert = toPem(buildCertificate({ subjectKey: k.publicKey, issuerKey: privateKey, issuerName: caName, names, notBefore: now - 60000, notAfter: now + 86400000 }), 'CERTIFICATE');
        return { cert, key: k.privateKey.export({ type: 'pkcs8', format: 'pem' }) };
    };
    return { name: caName, privateKey, publicKey, pem: toPem(der, 'CERTIFICATE'), issue };
}

test('Authenticated Origin Pulls: only clients with a certificate from the stored CA get through; without a CA no listener', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    // Origin pulls on but no CA stored: fail closed.
    const closed = await startApp({ config: { https: { enabled: true, originPull: true } }, appOptions: { healthChecks: false } });
    try {
        assert.equal(closed.ports.https, undefined);
        // A self-signed leaf certificate is not a CA.
        assert.equal((await admin(closed, 'POST', '/api/v1/certs/origin-pull-ca', { pem: selfSigned(['x.test']).cert })).status, 400);
    } finally {
        await closed.close();
    }
    const ca = makeCa();
    const server = selfSigned(['a.test']);
    // Client certificate issued by the CA (what Cloudflare presents).
    const client = ca.issue(['client.test']);
    const stranger = selfSigned(['stranger.test']);
    // Issued by another CA: must fail also when SNI selects a stored certificate.
    const other = makeCa('other-ca.test').issue(['client.test']);
    const ctx = await startApp({
        config: { https: { enabled: true, originPull: true } },
        vhosts: { 'a.test': String(up.port) },
        files: { 'certs/origin-pull-ca.pem': ca.pem, 'certs/a.crt': server.cert, 'certs/a.key': server.key },
        appOptions: { healthChecks: false },
    });
    try {
        assert.ok(ctx.ports.https > 0);
        assert.match(await peerNames(ctx.ports.https, 'a.test', [server.cert], { cert: client.cert, key: client.key }), /DNS:a\.test/);
        const ok = await httpsGet(ctx.ports.https, 'a.test', [server.cert], '/', { cert: client.cert, key: client.key });
        assert.equal(ok.status, 200);
        await assert.rejects(httpsGet(ctx.ports.https, 'a.test', [server.cert], '/', { cert: other.cert, key: other.key }));
        await assert.rejects(httpsGet(ctx.ports.https, 'a.test', [server.cert], '/', { cert: stranger.cert, key: stranger.key }));
        assert.equal((await admin(ctx, 'POST', '/api/v1/certs/origin-pull-ca', { pem: ca.pem })).status, 200);
        const noCert = await peerNames(ctx.ports.https, 'a.test', [server.cert]);
        const wrong = await peerNames(ctx.ports.https, 'a.test', [server.cert], { cert: stranger.cert, key: stranger.key });
        // TLS 1.3 reports the refusal after the handshake: no successful request either way.
        for (const r of [noCert, wrong]) {
            if (/DNS:a\.test/.test(r)) {
                await assert.rejects(httpsGet(ctx.ports.https, 'a.test', [server.cert]));
            }
        }
        await assert.rejects(httpsGet(ctx.ports.https, 'a.test', [server.cert]));
        assert.equal((await admin(ctx, 'GET', '/api/v1/certs')).json.originPullCa, true);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('settings: https and acme validation', () => {
    const dir = makeDataDir();
    try {
        const s = createSettings({ dataDir: dir });
        assert.doesNotThrow(() => s.update({ https: { enabled: true, port: 8443, host: '127.0.0.1', minVersion: 'TLSv1.3', defaultCert: 'main', originPull: true } }));
        assert.doesNotThrow(() => s.update({ acme: { enabled: true, email: 'ops@example.com', domains: ['a.example.com'], renewDays: 20, directoryUrl: 'https://acme.example.com/dir' } }));
        for (const bad of [{ port: 0 }, { host: 'x' }, { minVersion: 'TLSv1' }, { defaultCert: '../x' }, { foo: 1 }]) assert.throws(() => s.update({ https: bad }), JSON.stringify(bad));
        for (const bad of [{ directoryUrl: 'http://x.test/dir' }, { email: 'nope' }, { domains: ['*.a.example.com'] }, { domains: ['bad domain'] }, { renewDays: 0 }]) assert.throws(() => s.update({ acme: bad }), JSON.stringify(bad));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ---- ACME mock CA: checks JWS signatures, nonces and the HTTP-01 answer ----
function startMockAcme({ validate }) {
    const ca = makeCa('mock-acme-ca.test');
    const state = { nonces: new Set(), accounts: new Map(), orders: new Map(), authz: new Map(), certs: new Map(), seq: 0, badNonceOnce: true };
    let base = '';
    const nonce = () => {
        const n = crypto.randomBytes(8).toString('hex');
        state.nonces.add(n);
        return n;
    };
    function verifyJws(body, url) {
        const { protected: p, payload, signature } = JSON.parse(body);
        const header = JSON.parse(Buffer.from(p, 'base64url').toString());
        if (header.url !== url) throw new Error('url');
        if (!state.nonces.delete(header.nonce)) return { badNonce: true };
        const jwk = header.jwk || state.accounts.get(header.kid);
        if (!jwk) throw new Error('account');
        const key = crypto.createPublicKey({ key: { ...jwk }, format: 'jwk' });
        if (!crypto.verify('sha256', Buffer.from(`${p}.${payload}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'))) throw new Error('signature');
        return { header, jwk, payload: payload ? JSON.parse(Buffer.from(payload, 'base64url').toString()) : null };
    }
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (d) => (body += d));
        req.on('end', async () => {
            const url = base + req.url;
            const send = (status, obj, headers = {}) => {
                res.writeHead(status, { 'Replay-Nonce': nonce(), 'Content-Type': typeof obj === 'string' ? 'application/pem-certificate-chain' : 'application/json', ...headers });
                res.end(typeof obj === 'string' ? obj : JSON.stringify(obj));
            };
            if (req.url === '/dir') return send(200, { newNonce: `${base}/nonce`, newAccount: `${base}/acct`, newOrder: `${base}/order` });
            if (req.url === '/nonce') return send(200, {});
            let jws;
            try {
                jws = verifyJws(body, url);
            } catch (e) {
                return send(403, { type: 'urn:ietf:params:acme:error:unauthorized', detail: e.message });
            }
            if (jws.badNonce || (state.badNonceOnce && req.url === '/order' && !(state.badNonceOnce = false))) return send(400, { type: 'urn:ietf:params:acme:error:badNonce' });
            if (req.url === '/acct') {
                const kid = `${base}/acct/${++state.seq}`;
                state.accounts.set(kid, jws.jwk);
                return send(201, { status: 'valid' }, { Location: kid });
            }
            if (req.url === '/order') {
                const id = ++state.seq;
                const names = jws.payload.identifiers.map((i) => i.value);
                const authzUrls = names.map((n) => {
                    const aid = ++state.seq;
                    state.authz.set(aid, { status: 'pending', name: n, token: crypto.randomBytes(16).toString('base64url'), jwk: state.accounts.get(jws.header.kid) });
                    return `${base}/authz/${aid}`;
                });
                state.orders.set(id, { status: 'pending', names, authorizations: authzUrls, finalize: `${base}/finalize/${id}` });
                return send(201, state.orders.get(id), { Location: `${base}/orders/${id}` });
            }
            let m;
            if ((m = /^\/authz\/(\d+)$/.exec(req.url))) {
                const a = state.authz.get(Number(m[1]));
                return send(200, { status: a.status, identifier: { type: 'dns', value: a.name }, challenges: [{ type: 'dns-01', url: `${base}/nope`, token: 'x' }, { type: 'http-01', url: `${base}/chall/${m[1]}`, token: a.token }] });
            }
            if ((m = /^\/chall\/(\d+)$/.exec(req.url))) {
                const a = state.authz.get(Number(m[1]));
                const jwk = a.jwk;
                const thumb = crypto.createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
                const got = await validate(a.name, a.token);
                a.status = got === `${a.token}.${thumb}` ? 'valid' : 'invalid';
                return send(200, { status: 'processing' });
            }
            if ((m = /^\/finalize\/(\d+)$/.exec(req.url))) {
                const o = state.orders.get(Number(m[1]));
                const csr = parseCsr(Buffer.from(jws.payload.csr, 'base64url'));
                if (csr.names.join() !== o.names.join()) return send(400, { type: 'urn:ietf:params:acme:error:badCSR' });
                const now = Date.now();
                const der = buildCertificate({ subjectKey: csr.publicKey, issuerKey: ca.privateKey, issuerName: ca.name, names: o.names, notBefore: now - 60000, notAfter: now + 90 * 86400000 });
                state.certs.set(Number(m[1]), toPem(der, 'CERTIFICATE') + ca.pem);
                o.status = 'valid';
                o.certificate = `${base}/cert/${m[1]}`;
                return send(200, o);
            }
            if ((m = /^\/orders\/(\d+)$/.exec(req.url))) {
                const o = state.orders.get(Number(m[1]));
                if (o.status === 'pending' && o.authorizations.every((u) => state.authz.get(Number(u.split('/').pop())).status === 'valid')) o.status = 'ready';
                return send(200, o);
            }
            if ((m = /^\/cert\/(\d+)$/.exec(req.url))) return send(200, state.certs.get(Number(m[1])));
            return send(404, { type: 'notFound' });
        });
    });
    return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
        base = `http://127.0.0.1:${server.address().port}`;
        resolve({ base, state, close: () => new Promise((r) => server.close(r)) });
    }));
}

test('ACME HTTP-01: the proxy answers the challenge, the certificate is stored and served by SNI', async () => {
    const up = await startUpstream((req, res) => res.end('upstream'));
    let ctx;
    const acme = await startMockAcme({
        // The CA fetches the challenge from the proxy's plain HTTP port.
        validate: async (name, token) => (await request(ctx.ports.proxy, { path: `/.well-known/acme-challenge/${token}`, headers: cfHeaders(name) })).text,
    });
    try {
        ctx = await startApp({
            config: { https: { enabled: true }, acme: { enabled: true, email: 'ops@example.com', domains: ['shop.example.com'], directoryUrl: 'https://acme.invalid/dir' } },
            vhosts: { 'shop.example.com': String(up.port) },
            // The mock is HTTP: rewrite the (https-only) directory URL.
            appOptions: { healthChecks: false, acmePollMs: 10, acmeFetch: (url, init) => fetch(String(url).replace('https://acme.invalid', acme.base), init) },
        });
        assert.equal((await admin(ctx, 'POST', '/api/v1/certs/acme', {})).status, 200);
        let st;
        for (let i = 0; i < 100; i++) {
            st = (await admin(ctx, 'GET', '/api/v1/certs')).json;
            if (!st.acme.running && st.acme.lastRun) break;
            await new Promise((r) => setTimeout(r, 50));
        }
        assert.equal(st.acme.lastError, null);
        assert.equal(st.acme.certificate, 'acme-shop.example.com');
        const issued = fs.readFileSync(path.join(ctx.dataDir, 'certs', 'acme-shop.example.com.crt'), 'utf8');
        const caPem = issued.slice(issued.indexOf('-----BEGIN CERTIFICATE-----', 10));
        assert.match(await peerNames(ctx.ports.https, 'shop.example.com', [caPem]), /DNS:shop\.example\.com/);
        // Challenges are gone after issuance; unknown tokens reach the upstream.
        assert.equal((await request(ctx.ports.proxy, { path: '/.well-known/acme-challenge/abcdefghijk', headers: cfHeaders('shop.example.com') })).text, 'upstream');
        assert.ok(fs.existsSync(path.join(ctx.dataDir, 'certs', 'acme-account.key')));
    } finally {
        if (ctx) await ctx.close();
        await acme.close();
        await up.close();
    }
});

test('ACME: a wrong challenge answer is reported, nothing is stored; disabled ACME is refused', async () => {
    let ctx;
    const acme = await startMockAcme({ validate: async () => 'wrong' });
    try {
        ctx = await startApp({
            config: { acme: { enabled: true, domains: ['shop.example.com'], directoryUrl: 'https://acme.invalid/dir' } },
            appOptions: { healthChecks: false, acmePollMs: 10, acmeFetch: (url, init) => fetch(String(url).replace('https://acme.invalid', acme.base), init) },
        });
        const s = await ctx.app.tls.issueNow({ force: true });
        assert.match(s.lastError, /acme.invalid/);
        assert.equal(ctx.app.tls.store.size(), 0);
    } finally {
        if (ctx) await ctx.close();
        await acme.close();
    }
    const off = await startApp({ appOptions: { healthChecks: false } });
    try {
        assert.equal((await admin(off, 'POST', '/api/v1/certs/acme', {})).status, 409);
    } finally {
        await off.close();
    }
});

test('dashboard: Sertifikalar page, strings exist', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    for (const s of ["{ id: 'certs', icon: 'key', render: renderCerts }", "'/api/v1/certs'", "'/api/v1/certs/acme'", "'/api/v1/certs/origin-pull-ca'"]) assert.ok(js.includes(s), s);
    assert.equal(dict.ui.titles.certs, 'Sertifikalar');
    for (const k of ['subtitle', 'listTitle', 'empty', 'importTitle', 'httpsTitle', 'acmeTitle', 'originPullTitle', 'acmeIssue', 'imported']) assert.equal(typeof dict.ui.certs[k], 'string', k);
    for (const k of ['certs_badCert', 'certs_keyMismatch', 'certs_notCa', 'acme_disabled']) assert.equal(typeof dict.errors[k], 'string', k);
});
