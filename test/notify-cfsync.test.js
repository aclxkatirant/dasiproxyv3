'use strict';

// Notification center (routing, severity, dedup, quiet hours, digest,
// Telegram, signed webhooks, test button) and Cloudflare ban sync and DNS
// status against a local mock of the Cloudflare API.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const { createNotifier, matches, inQuiet } = require('../src/integrations/notifier');
const { createBanSync, cfTarget } = require('../src/integrations/cfbans');
const { createSettings } = require('../src/config/settings');
const { startApp, admin, makeDataDir } = require('./helpers');

const quiet = { info() {}, error() {}, warn() {} };
const DISCORD = 'https://discord.com/api/webhooks/1/x';
const TG = '123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc-123';

function notifierWith(config, clock = { t: Date.UTC(2026, 0, 1, 12) }) {
    const sent = [];
    const n = createNotifier({ getConfig: () => config, log: quiet, now: () => clock.t, timeZone: () => 'UTC', post: (url, body, headers) => sent.push({ url, body, headers }) });
    return { n, sent, clock };
}

test('event patterns and quiet-hour windows', () => {
    assert.equal(matches(['*'], 'attack.started'), true);
    assert.equal(matches(['attack.*'], 'attack.started'), true);
    assert.equal(matches(['attack.*'], 'upstream.down'), false);
    assert.equal(matches(['upstream.down'], 'upstream.down'), true);
    assert.equal(inQuiet({ enabled: true, start: 23, end: 7 }, 2), true);
    assert.equal(inQuiet({ enabled: true, start: 23, end: 7 }, 12), false);
    assert.equal(inQuiet({ enabled: true, start: 1, end: 5 }, 3), true);
    assert.equal(inQuiet({ enabled: false, start: 1, end: 5 }, 3), false);
});

test('routing by event and severity across Discord, Telegram and a signed webhook', () => {
    const config = {
        discordWebhook: DISCORD,
        telegramBotToken: TG,
        notifyWebhookSecret: 'a-very-long-shared-secret',
        notifications: {
            channels: [
                { id: 'discord', type: 'discord', events: ['*'], minSeverity: 'critical' },
                { id: 'tg', type: 'telegram', chatId: '-100123', events: ['attack.*'] },
                { id: 'hook', type: 'webhook', url: 'https://hooks.example.com/dasii', events: ['upstream.*'] },
            ],
        },
    };
    const { n, sent } = notifierWith(config);
    n.notify('attack.elevated', 'global', { peakRps: 10 }); // warning: tg only
    assert.deepEqual(sent.map((s) => new URL(s.url).hostname), ['api.telegram.org']);
    assert.equal(sent[0].body.chat_id, '-100123');
    assert.match(sent[0].body.text, /peakRps|10/);
    sent.length = 0;
    n.notify('upstream.down', 'a.test', 'ECONNREFUSED'); // critical: discord + hook
    assert.deepEqual(sent.map((s) => new URL(s.url).hostname).sort(), ['discord.com', 'hooks.example.com']);
    const hook = sent.find((s) => s.url.startsWith('https://hooks'));
    const expected = crypto.createHmac('sha256', 'a-very-long-shared-secret').update(`${hook.headers['X-Dasii-Timestamp']}.${hook.body}`).digest('hex');
    assert.equal(hook.headers['X-Dasii-Signature'], `sha256=${expected}`);
    assert.equal(JSON.parse(hook.body).event, 'upstream.down');
    assert.equal(sent.find((s) => s.url === DISCORD).body.content, '@here');
});

test('dedup cooldown, resolved only after an opener, and the v3.0 default channel', () => {
    const { n, sent, clock } = notifierWith({ discordWebhook: DISCORD, notifications: { cooldownMinutes: 5 } });
    assert.equal(n.notify('upstream.up', 'a.test'), false); // no opener yet
    assert.equal(n.notify('upstream.down', 'a.test', 'x'), true);
    assert.equal(n.notify('upstream.down', 'a.test', 'x'), false); // cooldown
    clock.t += 5 * 60000;
    assert.equal(n.notify('upstream.down', 'a.test', 'x'), true);
    assert.equal(n.notify('upstream.up', 'a.test'), true);
    assert.equal(sent.length, 3);
});

test('quiet hours hold non-critical alerts for the digest; critical ones go out', () => {
    const clock = { t: Date.UTC(2026, 0, 1, 2) }; // 02:00 UTC
    const { n, sent } = notifierWith({ discordWebhook: DISCORD, notifications: { quietHours: { enabled: true, start: 23, end: 7 }, digestMinutes: 0 } }, clock);
    assert.equal(n.notify('attack.elevated', 'global', {}), 'held');
    assert.equal(n.notify('upstream.down', 'a.test', 'x'), true);
    assert.equal(sent.length, 1);
    assert.equal(n.tick(), 0); // still quiet
    clock.t = Date.UTC(2026, 0, 1, 7, 1); // quiet hours over
    assert.equal(n.tick(), 1);
    assert.equal(sent.length, 2);
    assert.match(JSON.stringify(sent[1].body), /1/);
    assert.equal(n.status().heldNow, 0);
});

test('test messages: unknown and unconfigured channels are reported', () => {
    const { n, sent } = notifierWith({ discordWebhook: DISCORD, notifications: { channels: [{ id: 'discord', type: 'discord' }, { id: 'tg', type: 'telegram', chatId: '1' }] } });
    assert.deepEqual(n.test('discord'), { ok: true });
    assert.equal(sent.length, 1);
    assert.deepEqual(n.test('tg'), { ok: false, code: 'notify.notConfigured' }); // no bot token
    assert.deepEqual(n.test('nope'), { ok: false, code: 'notify.unknownChannel' });
});

test('settings: notifications, secrets and ban sync validation', () => {
    const dir = makeDataDir();
    try {
        const s = createSettings({ dataDir: dir });
        assert.doesNotThrow(() => s.update({ notifications: { cooldownMinutes: 10, digestMinutes: 30, quietHours: { enabled: true, start: 22, end: 6 }, channels: [{ id: 'tg', type: 'telegram', chatId: '-100123', events: ['attack.*'], minSeverity: 'warning' }, { id: 'hook', type: 'webhook', url: 'https://h.example.com/x' }] } }));
        assert.doesNotThrow(() => s.update({ telegramBotToken: TG, notifyWebhookSecret: 'x'.repeat(20), cloudflareBanSync: { enabled: true, mode: 'apply', minMinutes: 30, maxRules: 100, intervalMinutes: 5 } }));
        for (const bad of [
            { notifications: { channels: [{ id: 'a', type: 'sms' }] } },
            { notifications: { channels: [{ id: 'a', type: 'webhook', url: 'http://h.example.com' }] } },
            { notifications: { channels: [{ id: 'a', type: 'telegram', chatId: 'abc' }] } },
            { notifications: { channels: [{ id: 'a', type: 'discord' }, { id: 'a', type: 'discord' }] } },
            { notifications: { quietHours: { enabled: true, start: 25 } } },
            { notifications: { channels: [{ id: 'a', type: 'discord', extra: 1 }] } },
            { telegramBotToken: 'nope' },
            { notifyWebhookSecret: 'short' },
            { cloudflareBanSync: { mode: 'yolo' } },
        ]) assert.throws(() => s.update(bad), JSON.stringify(bad));
        assert.equal(JSON.parse(fs.readFileSync(`${dir}/config.json`, 'utf8')).telegramBotToken, undefined); // secrets file only
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('cfTarget: single IPs and the ranges Cloudflare accepts', () => {
    assert.deepEqual(cfTarget('203.0.113.9'), { target: 'ip', value: '203.0.113.9' });
    assert.deepEqual(cfTarget('2001:db8::1'), { target: 'ip6', value: '2001:db8::1' });
    assert.deepEqual(cfTarget('203.0.113.0/24'), { target: 'ip_range', value: '203.0.113.0/24' });
    assert.deepEqual(cfTarget('2001:db8::/64'), { target: 'ip_range', value: '2001:db8::/64' });
    assert.equal(cfTarget('203.0.113.0/25'), null);
});

// Mock of zone access rules and DNS records.
function mockCf() {
    const rules = new Map();
    let seq = 0;
    const id = () => crypto.createHash('md5').update(String(++seq)).digest('hex');
    // A hand-made rule that must never be touched.
    const handId = id();
    rules.set(handId, { id: handId, mode: 'block', configuration: { target: 'ip', value: '192.0.2.1' }, notes: 'by hand' });
    const calls = [];
    // Names looked up in dns_records (the query is not kept in calls).
    const dnsNames = [];
    const dns = [{ id: id(), type: 'A', name: 'a.test', content: '198.51.100.1', comment: 'Added via dasiiproxy', proxied: true }];
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (d) => (body += d));
        req.on('end', () => {
            calls.push(`${req.method} ${req.url.split('?')[0]}`);
            const send = (status, obj) => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(obj));
            };
            if (req.headers.authorization !== 'Bearer tok') return send(403, { success: false });
            const u = new URL(req.url, 'http://x');
            if (u.pathname === '/zones/z1/firewall/access_rules/rules' && req.method === 'GET') {
                const all = [...rules.values()];
                const page = Number(u.searchParams.get('page'));
                const per = 2; // small pages to exercise pagination
                return send(200, { success: true, result: all.slice((page - 1) * per, page * per), result_info: { page, total_pages: Math.ceil(all.length / per) || 1 } });
            }
            if (u.pathname === '/zones/z1/firewall/access_rules/rules' && req.method === 'POST') {
                const b = JSON.parse(body);
                const r = { id: id(), ...b };
                rules.set(r.id, r);
                return send(200, { success: true, result: r });
            }
            const m = /^\/zones\/z1\/firewall\/access_rules\/rules\/([a-f0-9]{32})$/.exec(u.pathname);
            if (m && req.method === 'DELETE') {
                rules.delete(m[1]);
                return send(200, { success: true, result: { id: m[1] } });
            }
            if (u.pathname === '/zones/z1/dns_records' && req.method === 'GET') dnsNames.push(u.searchParams.get('name'));
            if (u.pathname === '/zones/z1/dns_records' && req.method === 'GET') return send(200, { success: true, result: dns.filter((r) => r.name === u.searchParams.get('name')) });
            if (u.pathname === '/zones/z1/dns_records' && req.method === 'POST') {
                const b = JSON.parse(body);
                dns.push({ id: id(), ...b });
                return send(200, { success: true, result: b });
            }
            return send(404, { success: false });
        });
    });
    return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}`, rules, calls, dnsNames, handId, close: () => new Promise((r) => server.close(r)) })));
}

function cfRequest(base) {
    return (method, apiPath, payload) =>
        fetch(base + apiPath, { method, headers: { authorization: 'Bearer tok', 'content-type': 'application/json' }, body: payload ? JSON.stringify(payload) : undefined }).then(async (r) => ({ status: r.status, json: await r.json() }));
}

test('ban sync: dry-run plans without writes; apply creates missing, removes stale owned rules, never foreign ones', async () => {
    const cf = await mockCf();
    try {
        const t0 = Date.now();
        let bans = [
            { target: '203.0.113.9', source: 'manual', expiresAt: null },
            { target: '203.0.113.10', source: 'honeypot', expiresAt: t0 + 3 * 3600000 },
            { target: '203.0.113.11', source: 'rateLimit', expiresAt: t0 + 5 * 60000 }, // too short
            { target: '198.51.100.0/25', source: 'manual', expiresAt: null }, // range Cloudflare refuses
        ];
        const config = { cfApiToken: 'tok', cfZoneId: 'z1', cloudflareBanSync: { enabled: true, mode: 'dry-run', minMinutes: 60 } };
        const sync = createBanSync({ getConfig: () => config, request: cfRequest(cf.url), listBans: () => bans, log: quiet });
        let st = await sync.run({ apply: true }); // mode dry-run wins
        assert.equal(st.lastError, null);
        assert.equal(st.mode, 'dry-run');
        assert.deepEqual(st.plan.create.sort(), ['203.0.113.10', '203.0.113.9']);
        assert.deepEqual(st.plan.skipped, ['198.51.100.0/25']);
        assert.equal(st.plan.foreign, 1);
        assert.equal(cf.rules.size, 1);
        config.cloudflareBanSync.mode = 'apply';
        st = await sync.run({ apply: true });
        assert.equal(st.applied.created, 2);
        assert.equal(cf.rules.size, 3);
        assert.ok([...cf.rules.values()].filter((r) => r.notes.startsWith('dasiiproxy')).every((r) => r.mode === 'block'));
        // An unban locally: the owned rule goes, the hand-made one stays.
        bans = bans.filter((b) => b.target !== '203.0.113.9');
        st = await sync.run({ apply: true });
        assert.equal(st.applied.deleted, 1);
        assert.ok(cf.rules.has(cf.handId));
        assert.equal(cf.rules.size, 2);
        // Nothing left to do: no drift.
        st = await sync.run({ apply: false });
        assert.equal(st.plan.drift, 0);
    } finally {
        await cf.close();
    }
    const off = createBanSync({ getConfig: () => ({}), request: () => null, listBans: () => [], log: quiet });
    await assert.rejects(off.run(), /cloudflare.syncDisabled/);
});

test('API: ban sync, DNS status per route, notification test', async () => {
    const cf = await mockCf();
    const ctx = await startApp({
        config: { enableCloudflare: true, cfApiToken: 'tok', cfZoneId: 'z1', serverPublicIp: '198.51.100.1', discordWebhook: '', cloudflareBanSync: { enabled: true } },
        vhosts: { 'a.test': '3000', 'b.test': '3001' },
        appOptions: { healthChecks: false, cloudflareBaseUrl: cf.url },
    });
    try {
        const sync = await admin(ctx, 'POST', '/api/v1/cloudflare/bans/sync', { apply: true });
        assert.equal(sync.status, 200, sync.text);
        assert.equal(sync.json.mode, 'dry-run');
        assert.equal((await admin(ctx, 'GET', '/api/v1/cloudflare/bans')).json.ready, true);
        const dns = (await admin(ctx, 'GET', '/api/v1/cloudflare/dns')).json.routes;
        assert.deepEqual(dns.map((r) => [r.domain, r.state]).sort(), [['a.test', 'ok'], ['b.test', 'missing']]);
        // A second look (a viewer refreshing) is served without calling Cloudflare again.
        const before = cf.calls.length;
        assert.equal((await admin(ctx, 'GET', '/api/v1/cloudflare/dns')).status, 200);
        assert.equal(cf.calls.length, before, 'DNS status is shared for a short while');
        const fix = await admin(ctx, 'POST', '/api/v1/cloudflare/dns/sync', { domain: 'b.test' });
        assert.equal(fix.json.status.state, 'ok');
        // A sync drops the shared answer.
        const fresh = (await admin(ctx, 'GET', '/api/v1/cloudflare/dns')).json.routes;
        assert.deepEqual(fresh.map((r) => [r.domain, r.state]).sort(), [['a.test', 'ok'], ['b.test', 'ok']]);
        // Removing a route written with a trailing dot and capitals cleans the record of the stored host.
        cf.dnsNames.length = 0;
        assert.equal((await admin(ctx, 'POST', '/api/vhosts/delete', { domain: 'B.TEST.' })).status, 200);
        await new Promise((r) => setTimeout(r, 100));
        assert.ok(cf.dnsNames.includes('b.test'), JSON.stringify(cf.dnsNames));
        assert.equal((await admin(ctx, 'POST', '/api/v1/cloudflare/dns/sync', { domain: 'nope.test' })).status, 404);
        const nt = await admin(ctx, 'POST', '/api/v1/notify/test', { channel: 'discord' });
        assert.equal(nt.status, 400); // no webhook configured
        assert.equal(nt.json.code, 'notify.notConfigured');
        assert.equal(typeof (await admin(ctx, 'GET', '/api/v1/notify')).json.total, 'number');
    } finally {
        await ctx.close();
        await cf.close();
    }
});

test('dashboard: notification center and Cloudflare sync panels; strings exist', () => {
    const path = require('path');
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    for (const s of ['function notifyChannels(', 'function notifyRules(', 'function banSyncBox(', 'function dnsBox(', "'/api/v1/notify/test'", "'/api/v1/cloudflare/bans/sync'", "'/api/v1/cloudflare/dns/sync'"]) assert.ok(js.includes(s), s);
    for (const k of ['title', 'channelsTitle', 'quiet', 'digest', 'telegramTitle', 'webhookTitle', 'test']) assert.equal(typeof dict.ui.notify[k], 'string', k);
    for (const k of ['title', 'bansTitle', 'dnsTitle', 'planLine', 'fix']) assert.equal(typeof dict.ui.cfsync[k], 'string', k);
    for (const e of ['test', 'cloudflare_drift', 'certs_expiring']) assert.equal(typeof dict.notify.events[e].title, 'string', e);
});
