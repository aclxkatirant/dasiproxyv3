'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

test('bans API: reason, duration, CIDR, remove; actions land in the audit log', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        const add = await admin(ctx, 'POST', '/api/bans/add', { target: '198.51.100.0/24', reason: 'scanner', durationMinutes: 30 });
        assert.equal(add.status, 200);
        const entry = add.json.bans.find((b) => b.target === '198.51.100.0/24');
        assert.equal(entry.reason, 'scanner');
        assert.ok(entry.expiresAt > Date.now());
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 403);
        assert.equal((await admin(ctx, 'POST', '/api/bans/add', { target: 'nope' })).status, 400);
        assert.equal((await admin(ctx, 'POST', '/api/bans/add', { target: '1.2.3.4', durationMinutes: -1 })).status, 400);
        assert.equal((await admin(ctx, 'POST', '/api/bans/remove', { target: '198.51.100.0/24' })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test') })).status, 200);
        await admin(ctx, 'POST', '/api/config', { wafMode: 'monitor' });

        const auditLog = (await admin(ctx, 'GET', '/api/audit')).json;
        const events = auditLog.map((e) => e.event);
        assert.ok(events.includes('auth.login'));
        assert.ok(events.includes('ban.created'));
        assert.ok(events.includes('ban.removed'));
        const cfgEvent = auditLog.find((e) => e.event === 'config.updated');
        assert.deepEqual(cfgEvent.detail, { keys: ['wafMode'] });
        await ctx.app.close();
        const onDisk = fs.readFileSync(path.join(ctx.dataDir, 'audit.log'), 'utf8');
        assert.doesNotMatch(onDisk, /test-password/);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('failed logins are audited without the password', async () => {
    const ctx = await startApp();
    try {
        await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password: 'wrong-password-xyz' } });
        const log = (await admin(ctx, 'GET', '/api/audit')).json;
        const failed = log.find((e) => e.event === 'auth.login.failed');
        assert.deepEqual(failed.detail, { code: 'auth.invalidPassword' });
        assert.doesNotMatch(JSON.stringify(log), /wrong-password/);
    } finally {
        await ctx.close();
    }
});

test('summary, posture and the SSE stream', async () => {
    const ctx = await startApp({ vhosts: { 'a.test': '3000' } });
    try {
        const s = await admin(ctx, 'GET', '/api/summary');
        assert.equal(s.status, 200);
        assert.equal(String(s.json.vhosts['a.test']), '3000');
        assert.ok(s.json.live.metrics);
        assert.equal(s.json.config.secrets.dpSessionApiKey.set, false);
        assert.doesNotMatch(JSON.stringify(s.json), /scrypt\$/);
        const p = (await admin(ctx, 'GET', '/api/posture')).json;
        assert.ok(p.score >= 0 && p.score <= 100);
        assert.equal(p.checks.find((c) => c.id === 'passwordSet').ok, true);
        assert.equal(p.checks.find((c) => c.id === 'twoFactor').ok, false);

        const first = await new Promise((resolve, reject) => {
            const req = http.get(
                { host: '127.0.0.1', port: ctx.ports.dashboard, path: '/api/events', headers: ctx.authHeaders },
                (res) => {
                    assert.equal(res.headers['content-type'], 'text/event-stream; charset=utf-8');
                    let buf = '';
                    res.on('data', (c) => {
                        buf += c;
                        if (buf.includes('\n\n')) {
                            req.destroy();
                            resolve(buf);
                        }
                    });
                }
            );
            req.on('error', reject);
        });
        assert.match(first, /^event: summary\ndata: \{/);
    } finally {
        await ctx.close();
    }
});
