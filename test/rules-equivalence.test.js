'use strict';

// Built-in rule packs must decide exactly like the v3.0 hard-coded checks.
// The frozen v3.0 pipeline (test/fixtures/legacy-pipeline.js) and the new
// one run on the same request matrix; decisions, traces and side effects
// (honeypot bans, WAF monitor calls) are compared.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const legacy = require('./fixtures/legacy-pipeline');
const current = require('../src/proxy/pipeline');
const { createRuleEngine } = require('../src/rules/engine');

const ROUTES = {
    'plain.test': { port: 3000, maintenance: false, methods: null, options: {} },
    'strict.test': { port: 3001, maintenance: false, methods: new Set(['GET', 'POST']), options: { minUserAgentLength: 0, honeypot: false } },
    'maint.test': { port: 'maintenance', maintenance: true, methods: null, options: {} },
};
const PATHS = ['/', '/shop?id=1', '/wp-login.php', '/WP-LOGIN.PHP?x', '/.env', '/app/.env', '/x/../../etc/passwd', '/?q=%3Cscript%3Ealert(1)', '/%E0%A4%A', '/' + 'a'.repeat(9000), '/p?id=1+UNION+SELECT+1'];
const AGENTS = [
    'Mozilla/5.0 (X11; Linux x86_64) Test',
    '',
    'x',
    'GPTBot/1.1',
    'Mozilla/5.0 (compatible; PerplexityBot/1.0)',
    'Mozilla/5.0 (compatible; AhrefsBot/7.0)',
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
];
const METHODS = ['GET', 'POST', 'DELETE', 'TRACE'];
const CONFIGS = [
    {},
    { wafMode: 'monitor' },
    { wafMode: 'off', honeypotEnabled: false },
    { blockAIBots: true },
    { botPolicy: { 'seo-tools': 'block', 'ai-training': 'allow' }, blockAIBots: true },
    { botPolicy: { 'search-engines': 'block' } },
    { verifySearchBots: false },
    { allowedMethods: ['GET'], minUserAgentLength: 0 },
    { honeypotPaths: ['/trap'], minUserAgentLength: 10 },
];
const CLIENTS = [
    { ip: '198.51.100.20', verdict: 'pending', whitelisted: false },
    { ip: '203.0.113.5', verdict: 'fake', whitelisted: false },
    { ip: '66.249.66.1', verdict: 'verified', whitelisted: false },
    { ip: '192.0.2.7', verdict: 'pending', whitelisted: true },
];

function build(kind, config, effects) {
    const deps = {
        ipResolver: { resolve: (req) => req.client, requireCloudflare: () => true },
        lists: { isWhitelisted: (ip) => ip === '192.0.2.7', isBlacklisted: () => false },
        vhosts: { get: (h) => ROUTES[h] },
        rateLimiter: { isLimited: () => false },
        getConfig: () => config,
        dashboardPort: () => 8081,
    };
    const botVerifier = { status: (ip) => CLIENTS.find((c) => c.ip === ip).verdict };
    const onHoneypot = (ip) => effects.push(`ban:${ip}`);
    const onWafMatch = (rule) => effects.push(`waf:${rule}`);
    if (kind === 'legacy') return legacy.createPipeline({ ...deps, botVerifier, onHoneypot, onWafMatch });
    const rules = createRuleEngine({ getConfig: () => config, getRuleSet: () => ({ version: 1, rules: [], builtinPriority: {} }), vhosts: deps.vhosts, botVerifier, onHoneypot, onWafMatch });
    return current.createPipeline({ ...deps, rules });
}

const view = (d) => ({ action: d.action, status: d.status, reason: d.reason, rule: d.rule, allow: d.allow, textKey: d.textKey, trace: d.ctx.trace });

test('built-in packs equal the v3.0 checks on the whole fixture matrix', () => {
    let compared = 0;
    for (const config of CONFIGS) {
        const oldFx = [];
        const newFx = [];
        const oldP = build('legacy', config, oldFx);
        const newP = build('current', config, newFx);
        for (const host of Object.keys(ROUTES)) {
            for (const url of PATHS) {
                for (const ua of AGENTS) {
                    for (const method of METHODS) {
                        for (const c of CLIENTS) {
                            for (const browser of [false, true]) {
                                for (const dryRun of [false, true]) {
                                    const headers = { host, 'user-agent': ua };
                                    if (browser) headers['sec-fetch-site'] = 'cross-site';
                                    const req = { url, method, headers, client: { ip: c.ip, peer: c.ip, viaCloudflare: true } };
                                    const a = view(oldP.evaluate(req, { dryRun }));
                                    const b = view(newP.evaluate(req, { dryRun }));
                                    assert.deepEqual(b, a, JSON.stringify({ config, host, url: url.slice(0, 40), ua, method, ip: c.ip, browser, dryRun }));
                                    compared++;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert.deepEqual(newFx, oldFx, `side effects for ${JSON.stringify(config)}`);
    }
    assert.ok(compared > 20000, String(compared));
});

test('the country pack blocks listed countries only through a trusted Cloudflare hop', () => {
    const fx = [];
    const p = build('current', { blockedCountries: ['RU', 'KP'] }, fx);
    const go = (country, viaCloudflare = true, ip = '198.51.100.20') =>
        p.evaluate({ url: '/', method: 'GET', headers: { host: 'plain.test', 'user-agent': AGENTS[0], 'cf-ipcountry': country }, client: { ip, peer: ip, viaCloudflare } });
    const blocked = go('ru');
    assert.equal(blocked.status, 403);
    assert.equal(blocked.reason, 'country.blocked');
    assert.equal(blocked.rule, 'RU');
    assert.equal(go('TR').action, 'proxy');
    assert.equal(go('RU', true, '192.0.2.7').action, 'proxy'); // whitelisted
    // No country pack step at all when the list is empty.
    const none = build('current', {}, fx).evaluate({ url: '/', method: 'GET', headers: { host: 'plain.test', 'user-agent': AGENTS[0], 'cf-ipcountry': 'RU' }, client: { ip: '198.51.100.20', viaCloudflare: true } });
    assert.equal(none.action, 'proxy');
    assert.equal(none.ctx.trace.some((s) => s.check === 'country'), false);
});
