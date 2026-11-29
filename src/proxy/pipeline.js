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
//
// Workspaces (multi-user mode): a host owned by a workspace other than the
// default one is checked against that workspace's whitelist, bans, rate
// limiter and rules, after the platform's global lists and before / after
// the platform's rules respectively. The default workspace and unknown
// hosts take exactly the v3.1 path. { workspace } confines a what-if run to
// one workspace (a runtime, or null for the default workspace): hosts of
// other workspaces then look unknown.

const { normalizeHost, catchAllParent } = require('../config/vhosts');
const { DEFAULT_METHODS, DEFAULT_HONEYPOTS } = require('../rules/builtin');

const reject = (status, reason, extra = {}) => ({ action: 'reject', status, reason, ...extra });

function createPipeline(deps) {
    const { ipResolver, lists, vhosts, rateLimiter, getConfig, dashboardPort, onBlock, rules, recordSample, scorePolicy, workspaces, globalLimiter, reservedHost } = deps;

    // The route key serving a host: the host, or a catch-all parent domain
    // (v3.3). A host that is a status page or another reserved name is never
    // taken by a catch-all.
    function matchHost(host) {
        const key = workspaces && workspaces.matchHost ? workspaces.matchHost(host) : vhosts.get(host) ? host : catchAllParent(host, (h) => vhosts.get(h));
        if (!key || key === host) return host;
        return reservedHost && reservedHost(host) ? host : key;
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
        // ctx.host stays the visitor's host (logs, Host header upstream);
        // ctx.matchHost names the route serving it.
        ctx.matchHost = matchHost(ctx.host);

        // The workspace that owns the host: one Map lookup. undefined for the
        // default workspace and for unknown hosts.
        const ws = workspaces ? workspaces.byHost(ctx.matchHost) : undefined;
        if (opts.workspace !== undefined && (ws || null) !== opts.workspace) {
            step('route', 'match');
            return done(reject(404, 'host.unknown'));
        }
        // A workspace's whitelist lifts only that workspace's own controls
        // (its bans, its limiter, its rules). The platform's gates (global
        // limiter, maintenance, quotas, platform rules and built-in packs,
        // score policy) answer to the platform whitelist alone.
        let wsWhitelisted = whitelisted;
        if (ws) {
            ctx.ws = ws;
            ctx.workspaceId = ws.id;
            if (!whitelisted && ws.isWhitelisted(ip)) {
                wsWhitelisted = true;
                step('whitelist', 'match', 'workspace');
            }
            if (!wsWhitelisted && ws.isBanned(ip)) {
                step('blacklist', 'match', 'workspace');
                return done(reject(403, 'blacklist'));
            }
        }

        if (whitelisted || dryRun) step('rateLimit', 'skip');
        else if (ws) {
            // Per workspace and client, under one high platform-wide limit.
            if (globalLimiter && globalLimiter.isLimited(ip)) {
                step('rateLimit', 'match', 'global');
                return done(reject(429, 'rateLimit'));
            }
            if (!wsWhitelisted && ws.limiter.hit(ip).limited) {
                step('rateLimit', 'match');
                return done(reject(429, 'rateLimit'));
            }
            step('rateLimit', wsWhitelisted ? 'skip' : 'pass');
        } else if (rateLimiter.isLimited(ip)) {
            step('rateLimit', 'match');
            return done(reject(429, 'rateLimit'));
        } else step('rateLimit', 'pass');

        ctx.route = ws ? ws.vhosts.get(ctx.matchHost) : vhosts.get(ctx.matchHost);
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

        if (ws) {
            if (ws.suspended()) {
                step('workspace', 'match', 'suspended');
                return done(reject(503, 'workspace.suspended'));
            }
            // Soft requests-per-second budget of the workspace (quota).
            if (!dryRun && !whitelisted && ws.overBudget()) {
                step('workspace', 'match', 'budget');
                return done(reject(503, 'workspace.busy'));
            }
            if (!dryRun) ws.recordSample(req, ctx, wsWhitelisted);
        } else if (recordSample && !dryRun) recordSample(req, ctx, whitelisted);

        // Platform rules and built-in packs first, on every host; then the
        // workspace's own rules. A candidate set ({ ruleSet }) replaces the
        // set of the level it was compiled for.
        const ruleOpts = { whitelisted, dryRun, matched: opts.matched };
        let decision = opts.ruleSet && !ws ? rules.evaluateWith(opts.ruleSet, req, ctx, ruleOpts, step) : rules.evaluate(req, ctx, ruleOpts, step);
        if (!decision && ws) {
            const wsOpts = wsWhitelisted === whitelisted ? ruleOpts : { ...ruleOpts, whitelisted: wsWhitelisted };
            decision = opts.ruleSet ? ws.ruleEngine.evaluateWith(opts.ruleSet, req, ctx, wsOpts, step) : ws.ruleEngine.evaluate(req, ctx, wsOpts, step);
        }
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
