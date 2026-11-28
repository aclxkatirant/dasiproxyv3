'use strict';

// One ordered check pipeline shared by HTTP requests and WebSocket upgrades,
// so both paths enforce exactly the same rules. Cheapest rejections first;
// nothing here touches the disk.
//
// Fixed checks run first (client IP, whitelist, blacklist, Cloudflare origin,
// Host, rate limit, global maintenance, route lookup). Everything after the
// route is known belongs to the rule engine (src/rules): the built-in packs
// (honeypot, WAF, method, User-Agent, bots, country) and the user's rules, in
// priority order. Route maintenance is checked last.
//
// Every decision carries a trace: the checks that ran, in order, each with
// a result ('pass', 'match', 'skip', 'monitor'). It answers "why was this
// request blocked?" in the dashboard. evaluate(req, { dryRun, client }) runs
// the same checks for the what-if tester without counting toward rate
// limits or banning anyone; { ruleSet } swaps in a candidate rule set.

const { normalizeHost } = require('../config/vhosts');
const { DEFAULT_METHODS, DEFAULT_HONEYPOTS } = require('../rules/builtin');

const reject = (status, reason, extra = {}) => ({ action: 'reject', status, reason, ...extra });

function createPipeline(deps) {
    const { ipResolver, lists, vhosts, rateLimiter, getConfig, dashboardPort, onBlock, rules, recordSample, scorePolicy } = deps;

    function evaluate(req, opts = {}) {
        const dryRun = Boolean(opts.dryRun);
        const config = getConfig();
        const client = opts.client || ipResolver.resolve(req);
        const ip = client.ip;
        const trace = [];
        const ctx = { client, ip, host: null, route: undefined, trace };
        const step = (check, result, detail) => trace.push(detail === undefined ? { check, result } : { check, result, detail });
        const done = (decision) => {
            if (decision.action !== 'proxy' && onBlock && !dryRun) onBlock(decision, ctx, req);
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

        if (recordSample && !dryRun) recordSample(req, ctx, whitelisted);

        const ruleOpts = { whitelisted, dryRun, matched: opts.matched };
        const decision = opts.ruleSet ? rules.evaluateWith(opts.ruleSet, req, ctx, ruleOpts, step) : rules.evaluate(req, ctx, ruleOpts, step);
        if (decision) return done(decision);

        // Threat score policy (whitelisted clients are exempt).
        if (scorePolicy && !whitelisted) {
            const p = scorePolicy(ip, req, !dryRun);
            if (p) {
                step('score', p.result, p.detail);
                if (p.decision) return done(p.decision);
            }
        }

        if ((ctx.routeOverride || ctx.route).maintenance) {
            step('maintenance', 'match', 'route');
            return done(reject(503, 'maintenance.route'));
        }

        return done({ action: 'proxy' });
    }

    return { evaluate };
}

module.exports = { createPipeline, DEFAULT_METHODS, DEFAULT_HONEYPOTS };
