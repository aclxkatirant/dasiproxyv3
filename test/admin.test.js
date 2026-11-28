'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startApp, request, login, admin, TEST_PASSWORD } = require('./helpers');
const { createAuth } = require('../src/admin/auth');
const { hashPassword, verifyPassword, passwordProblem } = require('../src/admin/password');
const { totp, verifyTotp, hotp, base32Decode } = require('../src/admin/totp');

describe('password hashing', () => {
    test('scrypt hash verifies and rejects', async () => {
        const h = await hashPassword('correct horse battery staple');
        assert.match(h, /^scrypt\$32768\$8\$1\$/);
        assert.equal(await verifyPassword('correct horse battery staple', h), true);
        assert.equal(await verifyPassword('wrong', h), false);
        assert.equal(await verifyPassword('x', 'garbage'), false);
    });
    test('strength rules', () => {
        assert.equal(passwordProblem('short1!'), 'password.tooShort');
        assert.equal(passwordProblem('administrator'), 'password.tooCommon');
        assert.equal(passwordProblem('aaaaaaaaaaaaaaaa'), 'password.lowVariety');
        assert.equal(passwordProblem('abcdefghijkl'), 'password.lowVariety');
        assert.equal(passwordProblem('Kedi-Masa-42-Deniz'), null);
        assert.equal(passwordProblem('çok uzun bir türkçe parola cümlesi'), null);
    });
});

describe('totp', () => {
    test('RFC 6238 SHA1 test vector', () => {
        // RFC 6238 Appendix B: secret "12345678901234567890", T=59 -> 94287082 (8 digits)
        const key = Buffer.from('12345678901234567890');
        assert.equal(hotp(key, 1, 8), '94287082');
    });
    test('verify accepts +-1 step and rejects others', () => {
        const secret = 'JBSWY3DPEHPK3PXP';
        const now = 1_700_000_000_000;
        assert.notEqual(verifyTotp(secret, totp(secret, now), now), null);
        assert.notEqual(verifyTotp(secret, totp(secret, now - 30000), now), null);
        assert.equal(verifyTotp(secret, totp(secret, now - 90000), now), null);
        assert.equal(verifyTotp(secret, 'abcdef', now), null);
        assert.equal(base32Decode('JBSWY3DP').toString(), 'Hello');
    });
});

describe('session store', () => {
    test('idle sessions expire and throttling locks after 5 failures', () => {
        let t = 0;
        const auth = createAuth({ now: () => t });
        const { token } = auth.createSession();
        const req = { headers: { cookie: `dasii_sid=${token}` } };
        assert.ok(auth.getSession(req));
        t += 31 * 60 * 1000;
        assert.equal(auth.getSession(req), null);

        for (let i = 0; i < 5; i++) auth.recordFailure('1.1.1.1');
        assert.ok(auth.lockedFor('1.1.1.1') > 0);
        assert.equal(auth.lockedFor('2.2.2.2'), 0);
        t += 16 * 60 * 1000;
        assert.equal(auth.lockedFor('1.1.1.1'), 0);
        auth.sweep();
        assert.equal(auth.stats().throttled, 0);
    });
});

describe('dashboard auth', () => {
    let ctx;
    before(async () => {
        ctx = await startApp({ config: { cfApiToken: 'cf_token_abcdefghijklmnopqrstuvwxyz', discordWebhook: 'https://discord.com/api/webhooks/1/abc' } });
    });
    after(async () => ctx.close());

    test('the plaintext v2 password is migrated to a scrypt hash in secrets.json', () => {
        const config = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'config.json'), 'utf8'));
        const secrets = JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'secrets.json'), 'utf8'));
        assert.equal('dashboardPassword' in config, false);
        assert.equal('cfApiToken' in config, false);
        assert.match(secrets.dashboardPasswordHash, /^scrypt\$/);
        assert.equal(secrets.cfApiToken, 'cf_token_abcdefghijklmnopqrstuvwxyz');
        if (process.platform !== 'win32') {
            assert.equal(fs.statSync(path.join(ctx.dataDir, 'secrets.json')).mode & 0o777, 0o600);
        }
    });

    test('the old x-dashboard-password header no longer authenticates', async () => {
        const res = await request(ctx.ports.dashboard, { path: '/api/status', headers: { 'x-dashboard-password': TEST_PASSWORD } });
        assert.equal(res.status, 401);
    });

    test('login sets an HttpOnly SameSite=Strict cookie and no CORS wildcard', async () => {
        const res = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: TEST_PASSWORD } });
        assert.equal(res.status, 200);
        const cookie = res.headers['set-cookie'][0];
        assert.match(cookie, /HttpOnly/);
        assert.match(cookie, /SameSite=Strict/);
        assert.equal(res.headers['access-control-allow-origin'], undefined);
        assert.ok(res.json.csrfToken);
    });

    test('state-changing calls need the CSRF token; a foreign Origin is refused', async () => {
        const h = await login(ctx);
        const noCsrf = await request(ctx.ports.dashboard, {
            method: 'POST',
            path: '/api/config',
            headers: { cookie: h.cookie },
            body: { blockAIBots: true },
        });
        assert.equal(noCsrf.status, 403);
        const evil = await request(ctx.ports.dashboard, {
            method: 'POST',
            path: '/api/config',
            headers: { ...h, origin: 'https://evil.example' },
            body: { blockAIBots: true },
        });
        assert.equal(evil.status, 403);
        const ok = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/config', headers: h, body: { blockAIBots: true } });
        assert.equal(ok.status, 200);
    });

    test('logout invalidates the session server-side', async () => {
        const h = await login(ctx);
        assert.equal((await request(ctx.ports.dashboard, { path: '/api/status', headers: h })).status, 200);
        await request(ctx.ports.dashboard, { method: 'POST', path: '/api/logout', headers: h });
        assert.equal((await request(ctx.ports.dashboard, { path: '/api/status', headers: h })).status, 401);
    });

    test('GET /api/config never returns secrets', async () => {
        const res = await admin(ctx, 'GET', '/api/config');
        assert.equal(res.status, 200);
        const text = res.text;
        for (const leak of ['cf_token_abcdefghijklmnopqrstuvwxyz', 'discord.com/api/webhooks', 'scrypt$', TEST_PASSWORD]) {
            assert.equal(text.includes(leak), false, `leaked ${leak}`);
        }
        assert.deepEqual(res.json.secrets.cfApiToken, { set: true, source: 'file' });
        assert.deepEqual(res.json.secrets.dpSessionApiKey, { set: false, source: null });
    });

    test('POST /api/config rejects unknown keys, wrong types and secrets it must not touch', async () => {
        for (const raw of [
            '{"dashboardPasswordHash":"x"}',
            JSON.stringify({ dpSessionApiKey: 'x'.repeat(50) }),
            '{"__proto__":{"polluted":true},"blockAIBots":true}',
            '{"constructor":1}',
            '{"blockAIBots":"yes"}',
            '{"rateLimit":{"limit":-1,"window":1000}}',
            '{"discordWebhook":"http://discord.com/api/webhooks/1/a"}',
            '{"discordWebhook":"https://evil.example/api/webhooks/1/a"}',
            '{"ipWhitelist":["not-an-ip"]}',
            '{"dashboardHost":"0.0.0.0"}',
        ]) {
            const res = await request(ctx.ports.dashboard, {
                method: 'POST',
                path: '/api/config',
                headers: ctx.authHeaders,
                body: raw,
            });
            assert.equal(res.status, 400, raw);
        }
        assert.equal({}.polluted, undefined);
    });

    test('body size and content type are limited', async () => {
        const big = await admin(ctx, 'POST', '/api/config', JSON.stringify({ x: 'a'.repeat(70 * 1024) }));
        assert.equal(big.status, 413);
        const form = await request(ctx.ports.dashboard, {
            method: 'POST',
            path: '/api/config',
            headers: { ...ctx.authHeaders, 'content-type': 'text/plain' },
            body: '{"blockAIBots":true}',
        });
        assert.equal(form.status, 415);
    });

    test('unknown API routes return JSON 404', async () => {
        const res = await admin(ctx, 'GET', '/api/nope');
        assert.equal(res.status, 404);
        assert.equal(res.headers['content-type'], 'application/json; charset=utf-8');
    });

    test('changing the password ends other sessions and needs a strong new one', async () => {
        const other = await login(ctx);
        const weak = await admin(ctx, 'POST', '/api/password', { currentPassword: TEST_PASSWORD, newPassword: 'short' });
        assert.equal(weak.status, 400);
        const ok = await admin(ctx, 'POST', '/api/password', { currentPassword: TEST_PASSWORD, newPassword: 'Yeni-Guclu-Parola-77' });
        assert.equal(ok.status, 200);
        assert.equal((await request(ctx.ports.dashboard, { path: '/api/status', headers: other })).status, 401);
        await login(ctx, 'Yeni-Guclu-Parola-77');
    });
});

describe('login throttling and 2FA', () => {
    test('5 wrong passwords lock the IP out', async () => {
        const ctx = await startApp();
        try {
            for (let i = 0; i < 5; i++) {
                const r = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: 'wrong' } });
                assert.equal(r.status, 401);
            }
            const locked = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: TEST_PASSWORD } });
            assert.equal(locked.status, 429);
        } finally {
            await ctx.close();
        }
    });

    test('parallel wrong guesses cannot exceed the per-IP limit', async () => {
        const ctx = await startApp();
        try {
            const tries = await Promise.all(
                Array.from({ length: 20 }, () =>
                    request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: 'wrong' } })
                )
            );
            const checked = tries.filter((r) => r.status === 401).length;
            assert.ok(checked <= 5, `${checked} guesses were checked`);
        } finally {
            await ctx.close();
        }
    });

    test('the account-wide lock applies to every IP except exempt ones', () => {
        const auth = createAuth();
        for (let i = 0; i < 20; i++) auth.recordFailure(`203.0.113.${i}`);
        assert.ok(auth.lockedFor('198.51.100.5') > 0); // even a fresh IP
        assert.equal(auth.lockedFor('198.51.100.5', { exempt: true }), 0); // loopback/whitelist
    });

    test('releasing an attempt undoes only that attempt', () => {
        const auth = createAuth();
        for (let i = 0; i < 4; i++) auth.recordFailure('198.51.100.9');
        const ticket = auth.reserveAttempt('198.51.100.9'); // 5th: locks
        assert.ok(auth.lockedFor('198.51.100.9') > 0);
        auth.releaseAttempt(ticket);
        assert.equal(auth.lockedFor('198.51.100.9'), 0);
        auth.recordFailure('198.51.100.9'); // history kept: back to 5 -> locked
        assert.ok(auth.lockedFor('198.51.100.9') > 0);
    });

    test('IPv6 addresses in one /64 share a throttle bucket', () => {
        const auth = createAuth();
        for (let i = 1; i <= 5; i++) auth.recordFailure(`2001:db8:1:2::${i}`);
        assert.ok(auth.lockedFor('2001:db8:1:2:ffff::1') > 0);
        assert.equal(auth.lockedFor('2001:db8:1:3::1'), 0);
    });

    test('alternating "password only" and "wrong code" cannot reset the limit', async () => {
        const ctx = await startApp();
        try {
            const setup = await admin(ctx, 'POST', '/api/2fa/setup');
            await admin(ctx, 'POST', '/api/2fa/enable', { code: totp(setup.json.secret) });
            const statuses = [];
            for (let i = 0; i < 6; i++) {
                await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: TEST_PASSWORD } });
                const r = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: TEST_PASSWORD, totp: '000000' } });
                statuses.push(r.status);
            }
            assert.ok(statuses.includes(429), statuses.join(','));
        } finally {
            await ctx.close();
        }
    });

    test('once 2FA is on, login needs a valid TOTP code', async () => {
        const ctx = await startApp();
        try {
            const setup = await admin(ctx, 'POST', '/api/2fa/setup');
            const secret = setup.json.secret;
            assert.equal((await admin(ctx, 'POST', '/api/2fa/enable', { code: '000000' })).status, 400);
            // One code for enable and the replay attempt: computing it twice could
            // cross a 30 s step boundary on a slow machine.
            const t0 = Date.now();
            const used = totp(secret, t0);
            assert.equal((await admin(ctx, 'POST', '/api/2fa/enable', { code: used })).status, 200);

            const noCode = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: TEST_PASSWORD } });
            assert.equal(noCode.status, 401);
            assert.equal(noCode.json.code, 'auth.totpRequired');
            // The code used to enable 2FA cannot be replayed; the next step's code works once.
            const replay = await request(ctx.ports.dashboard, {
                method: 'POST',
                path: '/api/login',
                body: { password: TEST_PASSWORD, totp: used },
            });
            assert.equal(replay.status, 401);
            const next = totp(secret, t0 + 30000);
            const withCode = await request(ctx.ports.dashboard, {
                method: 'POST',
                path: '/api/login',
                body: { password: TEST_PASSWORD, totp: next },
            });
            assert.equal(withCode.status, 200);
            const again = await request(ctx.ports.dashboard, {
                method: 'POST',
                path: '/api/login',
                body: { password: TEST_PASSWORD, totp: next },
            });
            assert.equal(again.status, 401);
        } finally {
            await ctx.close();
        }
    });

    test('no password configured: login explains how to set one', async () => {
        const ctx = await startApp({ config: { dashboardPassword: '' } });
        try {
            const r = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: '' } });
            assert.equal(r.status, 409);
            assert.equal(r.json.code, 'auth.passwordNotSet');
        } finally {
            await ctx.close();
        }
    });
});
