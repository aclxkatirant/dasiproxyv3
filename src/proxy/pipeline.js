'use strict';

// One ordered check pipeline shared by HTTP requests and WebSocket upgrades,
// so both paths enforce exactly the same rules. Cheapest rejections first;
// nothing here touches the disk.

const { normalizeHost } = require('../config/vhosts');

const DEFAULT_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const waf = require('./waf');
// AI crawlers only. Search engine bots (Googlebot, Bingbot, Applebot) are
// not blocked: blocking them removes the site from search results.
const AI_BOT_PATTERN =
    /(claude|searchbot|gptbot|chatgpt|anthropic|bytespider|diffbot|applebot-extended|amazonbot|perplexity|meta-externalfetcher|meta-externalagent|oai-searchbot|google-cloudvertexbot|googleother|duckassistbot|petalbot|tiktokspider|ccbot)/i;

const reject = (status, reason, extra = {}) => ({ action: 'reject', status, reason, ...extra });

function createPipeline(deps) {
    const { ipResolver, lists, vhosts, rateLimiter, getConfig, dashboardPort, onBlock, onWafMatch } = deps;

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

    function evaluate(req) {
        const config = getConfig();
        const client = ipResolver.resolve(req);
        const ip = client.ip;
        const ctx = { client, ip, host: null, route: undefined };
        const done = (decision) => {
            if (decision.action === 'reject' && onBlock) onBlock(decision, ctx, req);
            decision.ctx = ctx;
            return decision;
        };

        if (!ip) return done(reject(400, 'ip.invalid'));
        const whitelisted = lists.isWhitelisted(ip);

        if (!whitelisted && lists.isBlacklisted(ip)) return done(reject(403, 'blacklist'));

        if (ipResolver.requireCloudflare() && !client.viaCloudflare) return done(reject(403, 'origin.notCloudflare'));

        ctx.host = normalizeHost(req.headers.host);
        // Direct access by IP or a malformed Host header never reaches a route.
        if (!ctx.host) return done(reject(403, 'host.invalid'));

        if (!whitelisted && rateLimiter.isLimited(ip)) {
            return done(reject(429, 'rateLimit'));
        }

        ctx.route = vhosts.get(ctx.host);
        const routeIsDashboard = ctx.route && ctx.route.port === dashboardPort();
        if (config.maintenanceMode && !whitelisted && !routeIsDashboard) return done(reject(503, 'maintenance.global'));

        if (!ctx.route) return done(reject(404, 'host.unknown'));

        const wafMode = config.wafMode || 'block';
        if (wafMode !== 'off') {
            const rule = waf.inspect(req.url);
            if (rule === 'bad-encoding') return done(reject(400, 'waf.badEncoding'));
            if (rule === 'too-long') return done(reject(414, 'waf.tooLong'));
            if (rule && wafMode === 'block') return done(reject(403, 'waf.blocked', { rule }));
            if (rule && onWafMatch) onWafMatch(rule, ctx, req);
        }

        // Methods and the minimum User-Agent length are per route, falling back
        // to the global settings (B11). 405 tells clients which methods work.
        const methods = ctx.route.methods || globalMethods(config);
        if (!methods.has(req.method)) return done(reject(405, 'method.notAllowed', { allow: [...methods].join(', ') }));

        const ua = req.headers['user-agent'] || '';
        const minUa = ctx.route.options.minUserAgentLength ?? config.minUserAgentLength ?? 5;
        if (ua.length < minUa) return done(reject(403, 'ua.missing'));

        if (config.blockAIBots && AI_BOT_PATTERN.test(ua)) {
            return done(reject(403, 'bot.ai', { textKey: 'proxy.aiBlocked' }));
        }

        if (ctx.route.maintenance) return done(reject(503, 'maintenance.route'));

        return done({ action: 'proxy' });
    }

    return { evaluate };
}

module.exports = { createPipeline, DEFAULT_METHODS };
