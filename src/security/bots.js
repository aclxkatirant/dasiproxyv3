'use strict';

// Bot classification (B12). User-Agents are sorted into categories with a
// policy per category:
//   ai-training     crawlers that collect model training data
//   ai-search       AI assistants fetching pages to answer a question
//   seo-tools       SEO/marketing crawlers
//   search-engines  classic search crawlers; claims are verified by reverse
//                   DNS so a fake "Googlebot" cannot use the allow rule
// Results are cached per UA string because UAs repeat heavily (P8).

const dns = require('dns').promises;

const CATEGORIES = ['ai-training', 'ai-search', 'seo-tools', 'search-engines'];

// [category, name, pattern]; first match wins, so specific names come first.
const SIGNATURES = [
    ['ai-training', 'GPTBot', /gptbot/i],
    ['ai-training', 'ClaudeBot', /claudebot|claude-web|anthropic-ai/i],
    ['ai-training', 'CCBot', /ccbot/i],
    ['ai-training', 'Bytespider', /bytespider/i],
    ['ai-training', 'Google-CloudVertexBot', /google-cloudvertexbot/i],
    ['ai-training', 'Applebot-Extended', /applebot-extended/i],
    ['ai-training', 'Meta-ExternalAgent', /meta-externalagent/i],
    ['ai-training', 'Amazonbot', /amazonbot/i],
    ['ai-training', 'Diffbot', /diffbot/i],
    ['ai-training', 'TikTokSpider', /tiktokspider/i],
    ['ai-search', 'OAI-SearchBot', /oai-searchbot/i],
    ['ai-search', 'ChatGPT-User', /chatgpt-user/i],
    ['ai-search', 'Claude-SearchBot', /claude-searchbot|claude-user/i],
    ['ai-search', 'PerplexityBot', /perplexity/i],
    ['ai-search', 'DuckAssistBot', /duckassistbot/i],
    ['ai-search', 'Meta-ExternalFetcher', /meta-externalfetcher/i],
    ['seo-tools', 'AhrefsBot', /ahrefsbot/i],
    ['seo-tools', 'SemrushBot', /semrushbot/i],
    ['seo-tools', 'MJ12bot', /mj12bot/i],
    ['seo-tools', 'DotBot', /dotbot/i],
    ['seo-tools', 'DataForSeoBot', /dataforseobot/i],
    ['search-engines', 'Googlebot', /googlebot|google-inspectiontool|googleother/i],
    ['search-engines', 'Bingbot', /bingbot|bingpreview/i],
    ['search-engines', 'Applebot', /applebot/i],
    ['search-engines', 'YandexBot', /yandex(bot|images)/i],
    ['search-engines', 'DuckDuckBot', /duckduckbot/i],
    ['search-engines', 'PetalBot', /petalbot/i],
];

// Reverse-DNS suffixes that prove a search crawler is genuine.
const VERIFY_DOMAINS = {
    Googlebot: ['.googlebot.com', '.google.com', '.googleusercontent.com'],
    Bingbot: ['.search.msn.com'],
    Applebot: ['.applebot.apple.com'],
    YandexBot: ['.yandex.ru', '.yandex.net', '.yandex.com'],
    PetalBot: ['.petalsearch.com'],
};

const UA_CACHE_MAX = 5000;
const uaCache = new Map();

// Returns { category, name } or null for a normal client.
function classify(ua) {
    if (!ua) return null;
    const key = ua.length > 512 ? ua.slice(0, 512) : ua;
    if (uaCache.has(key)) return uaCache.get(key);
    let result = null;
    for (const [category, name, re] of SIGNATURES) {
        if (re.test(key)) {
            result = { category, name };
            break;
        }
    }
    if (uaCache.size >= UA_CACHE_MAX) uaCache.delete(uaCache.keys().next().value);
    uaCache.set(key, result);
    return result;
}

// Effective policy: botPolicy wins; the v2 flag blockAIBots blocks both AI
// categories when no explicit policy is set for them.
function policyFor(config, category) {
    const p = (config.botPolicy || {})[category];
    if (p === 'block' || p === 'allow') return p;
    if (config.blockAIBots && (category === 'ai-training' || category === 'ai-search')) return 'block';
    return 'allow';
}

// Reverse DNS + forward confirmation, cached. status(ip, name) returns
// 'verified', 'fake', 'pending' or 'unverifiable' (no known domains). Lookups
// run in the background so the request path never waits on DNS.
function createVerifier({ resolver = dns, ttlMs = 24 * 60 * 60 * 1000, max = 10000, now = () => Date.now(), maxInFlight = 32 } = {}) {
    const cache = new Map(); // `${name}|${ip}` -> { status, at }
    let inFlight = 0;

    async function check(ip, name) {
        const domains = VERIFY_DOMAINS[name];
        const hosts = await resolver.reverse(ip);
        for (const host of hosts) {
            const h = host.toLowerCase();
            if (!domains.some((d) => h.endsWith(d))) continue;
            const addrs = await resolver.lookup(h, { all: true });
            if (addrs.some((a) => a.address === ip)) return 'verified';
        }
        return 'fake';
    }

    function store(key, status) {
        if (cache.size >= max) cache.delete(cache.keys().next().value);
        cache.set(key, { status, at: now() });
    }

    function status(ip, name) {
        if (!VERIFY_DOMAINS[name]) return 'unverifiable';
        const key = `${name}|${ip}`;
        const hit = cache.get(key);
        if (hit && now() - hit.at < ttlMs) return hit.status;
        if (hit && hit.status === 'pending') return 'pending';
        if (inFlight >= maxInFlight) return 'pending';
        store(key, 'pending');
        inFlight++;
        check(ip, name)
            .then((s) => store(key, s))
            .catch((e) => store(key, e && e.code === 'ENOTFOUND' ? 'fake' : 'unverifiable'))
            .finally(() => inFlight--);
        return 'pending';
    }

    return { status, size: () => cache.size };
}

module.exports = { classify, policyFor, createVerifier, CATEGORIES, SIGNATURES, VERIFY_DOMAINS };
