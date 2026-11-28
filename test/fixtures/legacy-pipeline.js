'use strict';

// Frozen copy of the v3.0 pipeline (hard-coded honeypot, WAF, method, UA and
// bot checks). Reference for test/rules-equivalence.test.js only.

// One ordered check pipeline shared by HTTP requests and WebSocket upgrades,
// so both paths enforce exactly the same rules. Cheapest rejections first;
// nothing here touches the disk.
//
// Every decision carries a trace: the checks that ran, in order, each with
// a result ('pass', 'match', 'skip', 'monitor'). It answers "why was this
// request blocked?" in the dashboard. evaluate(req, { dryRun, client }) runs
// the same checks for the what-if tester without counting toward rate
// limits or banning anyone.

const { normalizeHost } = require('../../src/config/vhosts');
const waf = require('../../src/proxy/waf');
const bots = require('../../src/security/bots');

const DEFAULT_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const DEFAULT_HONEYPOTS = [
    '/wp-login.php',
    '/xmlrpc.php',
    '/wp-admin/setup-config.php',
    '/phpmyadmin',
    '/pma',
    '/.aws/credentials',
    '/.git/config',
    '/.env',
    '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
    '/cgi-bin/luci',
    '/boaform/admin/formLogin',
];

const reject = (status, reason, extra = {}) => ({ action: 'reject', status, reason, ...extra });

// Honeypot hits from browsers never ban: a link or <img src=".../wp-login.php">
// planted elsewhere must not get real visitors banned. Browsers always send
// Sec-Fetch-Site; scanners and scripts do not. A scanner that fakes the
// header still gets the 403 and still meets the WAF and rate limit; it only
// avoids the extra ban, which is the safer side of this trade-off.
const fromBrowser = (req) => req.headers['sec-fetch-site'] !== undefined;

// Lower-case path without query, for honeypot matching.
function pathOf(url) {
    const q = url.indexOf('?');
    return (q < 0 ? url : url.slice(0, q)).toLowerCase();
}

function createPipeline(deps) {
    const { ipResolver, lists, vhosts, rateLimiter, getConfig, dashboardPort, onBlock, onWafMatch, onHoneypot, botVerifier } = deps;

    let methodsKey = null;
    let methodsSet = new Set(DEFAULT_METHODS);
    function globalMethods(config) {
        const list = Array.isArray(config.allowedMethods) ? config.allowedMethods : DEFAULT_METHODS;
        const key = list.join(',');
        if (key !== methodsKey) {
            methodsKey = key;
            methodsSet = new Set(list);
        }
        return methodsSet;
    }

    let honeypotSource = null;
    let honeypotSet = new Set(DEFAULT_HONEYPOTS);
    function honeypots(config) {
        const list = Array.isArray(config.honeypotPaths) ? config.honeypotPaths : DEFAULT_HONEYPOTS;
        if (list !== honeypotSource) {
            honeypotSource = list;
            honeypotSet = new Set(list.map((p) => p.toLowerCase()));
        }
        return honeypotSet;
    }

    function evaluate(req, opts = {}) {
        const dryRun = Boolean(opts.dryRun);
        const config = getConfig();
        const client = opts.client || ipResolver.resolve(req);
        const ip = client.ip;
        const trace = [];
        const ctx = { client, ip, host: null, route: undefined, trace };
        const step = (check, result, detail) => trace.push(detail === undefined ? { check, result } : { check, result, detail });
        const done = (decision) => {
            if (decision.action === 'reject' && onBlock && !dryRun) onBlock(decision, ctx, req);
            decision.ctx = ctx;
            return decision;
        };

        if (!ip) {
            step('ip', 'match');
            return done(reject(400, 'ip.invalid'));
        }
        step('ip', 'pass', client.viaCloudflare ? 'cloudflare' : 'direct');
        const whitelisted = lists.isWhitelisted(ip);
        if (whitelisted) step('whitelist', 'match');

        if (!whitelisted && lists.isBlacklisted(ip)) {
            step('blacklist', 'match');
            return done(reject(403, 'blacklist'));
        }
        step('blacklist', 'pass');

        if (ipResolver.requireCloudflare() && !client.viaCloudflare) {
            step('cloudflare', 'match');
            return done(reject(403, 'origin.notCloudflare'));
        }
        step('cloudflare', 'pass');

        ctx.host = normalizeHost(req.headers.host);
        // Direct access by IP or a malformed Host header never reaches a route.
        if (!ctx.host) {
            step('host', 'match');
            return done(reject(403, 'host.invalid'));
        }
        step('host', 'pass', ctx.host);

        if (whitelisted || dryRun) step('rateLimit', 'skip');
        else if (rateLimiter.isLimited(ip)) {
            step('rateLimit', 'match');
            return done(reject(429, 'rateLimit'));
        } else step('rateLimit', 'pass');

        ctx.route = vhosts.get(ctx.host);
        const routeIsDashboard = ctx.route && ctx.route.port === dashboardPort();
        if (config.maintenanceMode && !whitelisted && !routeIsDashboard) {
            step('maintenance', 'match', 'global');
            return done(reject(503, 'maintenance.global'));
        }

        if (!ctx.route) {
            step('route', 'match');
            return done(reject(404, 'host.unknown'));
        }
        step('route', 'pass', ctx.route.maintenance ? 'maintenance' : String(ctx.route.port));

        const honeypotOn = config.honeypotEnabled !== false && ctx.route.options.honeypot !== false;
        if (!whitelisted && honeypotOn && honeypots(config).has(pathOf(req.url))) {
            step('honeypot', 'match', pathOf(req.url));
            // An admin's browser never trips this (fromBrowser), and admin IPs
            // belong on the whitelist, which skips the check entirely.
            if (onHoneypot && !dryRun && !fromBrowser(req)) onHoneypot(ip);
            return done(reject(403, 'honeypot'));
        }
        step('honeypot', honeypotOn ? 'pass' : 'skip');

        const wafMode = config.wafMode || 'block';
        if (wafMode === 'off') step('waf', 'skip');
        else {
            const rule = waf.inspect(req.url);
            if (rule === 'bad-encoding') {
                step('waf', 'match', rule);
                return done(reject(400, 'waf.badEncoding'));
            }
            if (rule === 'too-long') {
                step('waf', 'match', rule);
                return done(reject(414, 'waf.tooLong'));
            }
            if (rule && wafMode === 'block') {
                step('waf', 'match', rule);
                return done(reject(403, 'waf.blocked', { rule }));
            }
            if (rule) {
                step('waf', 'monitor', rule);
                if (onWafMatch && !dryRun) onWafMatch(rule, ctx, req);
            } else step('waf', 'pass');
        }

        // Methods and the minimum User-Agent length are per route, falling back
        // to the global settings (B11). 405 tells clients which methods work.
        const methods = ctx.route.methods || globalMethods(config);
        if (!methods.has(req.method)) {
            step('method', 'match', req.method);
            return done(reject(405, 'method.notAllowed', { allow: [...methods].join(', ') }));
        }
        step('method', 'pass');

        const ua = req.headers['user-agent'] || '';
        const minUa = ctx.route.options.minUserAgentLength ?? config.minUserAgentLength ?? 5;
        if (ua.length < minUa) {
            step('userAgent', 'match');
            return done(reject(403, 'ua.missing'));
        }
        step('userAgent', 'pass');

        const bot = bots.classify(ua);
        if (!bot) step('bot', 'pass');
        else {
            ctx.bot = bot;
            const policy = bots.policyFor(config, bot.category);
            if (policy === 'block') {
                step('bot', 'match', `${bot.category}:${bot.name}`);
                return done(reject(403, 'bot.blocked', { rule: bot.category, textKey: 'proxy.aiBlocked' }));
            }
            if (bot.category === 'search-engines' && botVerifier && config.verifySearchBots !== false) {
                // The first request of an unknown crawler IP passes while DNS
                // is checked in the background; later ones use the result.
                const verdict = botVerifier.status(ip, bot.name);
                if (verdict === 'fake') {
                    step('bot', 'match', `fake:${bot.name}`);
                    return done(reject(403, 'bot.fake', { rule: bot.name }));
                }
                step('bot', 'pass', `${bot.name}:${verdict}`);
            } else step('bot', 'pass', `${bot.category}:${bot.name}`);
        }

        if (ctx.route.maintenance) {
            step('maintenance', 'match', 'route');
            return done(reject(503, 'maintenance.route'));
        }

        return done({ action: 'proxy' });
    }

    return { evaluate };
}

module.exports = { createPipeline, DEFAULT_METHODS, DEFAULT_HONEYPOTS };
