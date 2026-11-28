'use strict';

// Adaptive threat scoring ("dasiiShield"). Each client (IPv4 address or IPv6
// /64) and each session collects weighted signals; the score is their sum,
// capped, and it decays exponentially with a configurable half-life. All
// state is in memory, bounded (LRU), and updating it does no I/O.
//
// Every score can be explained: explain(ip) lists the signals that make it
// up with their current (decayed) contribution and how often they fired.
//
// Signals (weights are settings):
//   honeypot      a honeypot path was requested
//   wafBlock      the WAF blocked a request      wafMonitor  WAF matched in monitor mode
//   fakeCrawler   claimed search crawler failed verification
//   ruleBlock     a rule blocked or rate limited the request
//   rateLimited   the global rate limit answered 429
//   rateSpike     more than spikePer10s requests in 10 s
//   banMatch      request from a banned address
//   uaAnomaly     missing or too short User-Agent
//   missingHeaders  browser-like User-Agent without Accept / Accept-Language / Accept-Encoding
//   error4xx, error5xx   error responses from the upstream

const { subnetKey } = require('./ip');

const DEFAULTS = {
    enabled: false,
    halfLifeMinutes: 30,
    maxScore: 100,
    signalCap: 60,
    spikePer10s: 50,
    weights: {
        honeypot: 40,
        wafBlock: 20,
        wafMonitor: 15,
        fakeCrawler: 50,
        ruleBlock: 8,
        rateLimited: 10,
        rateSpike: 10,
        banMatch: 25,
        uaAnomaly: 5,
        missingHeaders: 3,
        error4xx: 1,
        error5xx: 0.5,
    },
    // Default policy, off unless enabled: thresholds on the score.
    policy: { enabled: false, warn: 30, rateLimit: 50, rateLimitPerMinute: 20, ban: 80 },
};
const SIGNALS = Object.keys(DEFAULTS.weights);
const BAN_STEPS_MS = [10 * 60 * 1000, 60 * 60 * 1000, 24 * 60 * 60 * 1000];
const BUCKETS = [10, 25, 50, 75, Infinity];
const BUCKET_LABELS = ['0-10', '10-25', '25-50', '50-75', '75+'];

// Block reason code -> signal name.
const REASON_SIGNAL = {
    honeypot: 'honeypot',
    'waf.blocked': 'wafBlock',
    'waf.badEncoding': 'wafBlock',
    'bot.fake': 'fakeCrawler',
    'rule.blocked': 'ruleBlock',
    'rule.rateLimit': 'ruleBlock',
    'rule.dropped': 'ruleBlock',
    rateLimit: 'rateLimited',
    blacklist: 'banMatch',
    'ua.missing': 'uaAnomaly',
};

// Settings merged over the defaults; unknown weights are ignored.
function resolve(raw) {
    const r = raw && typeof raw === 'object' ? raw : {};
    const weights = { ...DEFAULTS.weights };
    if (r.weights && typeof r.weights === 'object') for (const name of SIGNALS) if (Number.isFinite(r.weights[name])) weights[name] = r.weights[name];
    return {
        enabled: r.enabled === true,
        halfLifeMs: (Number.isFinite(r.halfLifeMinutes) && r.halfLifeMinutes > 0 ? r.halfLifeMinutes : DEFAULTS.halfLifeMinutes) * 60000,
        maxScore: Number.isFinite(r.maxScore) && r.maxScore > 0 ? r.maxScore : DEFAULTS.maxScore,
        signalCap: Number.isFinite(r.signalCap) && r.signalCap > 0 ? r.signalCap : DEFAULTS.signalCap,
        spikePer10s: Number.isInteger(r.spikePer10s) && r.spikePer10s > 0 ? r.spikePer10s : DEFAULTS.spikePer10s,
        weights,
        policy: { ...DEFAULTS.policy, ...(r.policy && typeof r.policy === 'object' ? r.policy : {}) },
    };
}

function createThreatScore({ getSettings, now = () => Date.now(), maxKeys = 50000 }) {
    // key -> { t, total, sig: { name: value }, n: { name: count }, slot, hits, spiked, win, winCount }
    const table = new Map();
    const strikes = new Map(); // key -> { count, last } for escalating bans
    let cacheRaw;
    let cache = resolve(undefined);
    function settings() {
        const raw = getSettings().threatScore;
        if (raw !== cacheRaw) {
            cacheRaw = raw;
            cache = resolve(raw);
        }
        return cache;
    }

    function decay(rec, s, t) {
        const dt = t - rec.t;
        if (dt <= 0) return;
        const f = Math.pow(0.5, dt / s.halfLifeMs);
        let total = 0;
        for (const name in rec.sig) {
            const v = rec.sig[name] * f;
            if (v < 0.01) delete rec.sig[name];
            else {
                rec.sig[name] = v;
                total += v;
            }
        }
        rec.total = Math.min(s.maxScore, total);
        rec.t = t;
    }

    // Most recently used keys stay; the oldest are dropped when full.
    function touch(key, t) {
        let rec = table.get(key);
        if (rec) {
            table.delete(key);
            table.set(key, rec);
            return rec;
        }
        if (table.size >= maxKeys) table.delete(table.keys().next().value);
        rec = { t, total: 0, sig: Object.create(null), n: Object.create(null), slot: 0, hits: 0, spiked: -1, win: 0, winCount: 0 };
        table.set(key, rec);
        return rec;
    }

    function add(key, name, count, s, t) {
        const w = s.weights[name];
        if (!w) return;
        const rec = touch(key, t);
        decay(rec, s, t);
        rec.sig[name] = Math.min(s.signalCap, (rec.sig[name] || 0) + w * count);
        rec.n[name] = (rec.n[name] || 0) + count;
        let total = 0;
        for (const k in rec.sig) total += rec.sig[k];
        rec.total = Math.min(s.maxScore, total);
    }

    const sessionKey = (id) => `s:${id}`;

    // signal('1.2.3.4', 'honeypot', { session, count })
    function signal(ip, name, opts) {
        const s = settings();
        if (!s.enabled || !ip || !SIGNALS.includes(name)) return;
        const t = now();
        const count = (opts && opts.count) || 1;
        add(subnetKey(ip), name, count, s, t);
        if (opts && opts.session) add(sessionKey(opts.session), name, count, s, t);
    }

    function read(key, s, t) {
        const rec = table.get(key);
        if (!rec) return 0;
        decay(rec, s, t);
        return rec.total;
    }

    // Current score: the higher of the client's and the session's.
    function get(ip, session) {
        const s = settings();
        if (!s.enabled || !ip) return 0;
        const t = now();
        const a = read(subnetKey(ip), s, t);
        return session ? Math.max(a, read(sessionKey(session), s, t)) : a;
    }

    // Per-request observation of an allowed request: header anomalies and
    // request-rate spikes. Cheap: a few header lookups and one counter.
    function observe(ip, req) {
        const s = settings();
        if (!s.enabled || !ip) return;
        const t = now();
        const key = subnetKey(ip);
        const rec = touch(key, t);
        const slot = Math.floor(t / 10000);
        if (rec.slot !== slot) {
            rec.slot = slot;
            rec.hits = 0;
        }
        rec.hits++;
        if (rec.hits > s.spikePer10s && rec.spiked !== slot) {
            rec.spiked = slot;
            add(key, 'rateSpike', 1, s, t);
        }
        const h = req.headers;
        const ua = h['user-agent'];
        if (typeof ua === 'string' && ua.startsWith('Mozilla/') && (!h.accept || !h['accept-language'] || !h['accept-encoding'])) add(key, 'missingHeaders', 1, s, t);
    }

    function explain(ip, session, limit = 5) {
        const s = settings();
        const t = now();
        const out = { enabled: s.enabled, score: 0, signals: [], halfLifeMinutes: s.halfLifeMs / 60000 };
        if (!s.enabled || !ip) return out;
        const merged = new Map();
        for (const key of [subnetKey(ip), session ? sessionKey(session) : null]) {
            const rec = key && table.get(key);
            if (!rec) continue;
            decay(rec, s, t);
            out.score = Math.max(out.score, rec.total);
            for (const name in rec.sig) {
                const prev = merged.get(name);
                if (!prev || prev.value < rec.sig[name]) merged.set(name, { name, value: rec.sig[name], count: rec.n[name] || 0 });
            }
        }
        out.score = Math.round(out.score * 10) / 10;
        out.signals = [...merged.values()].sort((a, b) => b.value - a.value || (a.name < b.name ? -1 : 1)).slice(0, limit).map((x) => ({ ...x, value: Math.round(x.value * 10) / 10 }));
        return out;
    }

    function reset(ip) {
        const key = subnetKey(ip);
        strikes.delete(key);
        return table.delete(key);
    }

    // Default policy: what to do for this score. Returns null (nothing),
    // { level: 'warn' }, { level: 'rateLimit', limited } or
    // { level: 'ban', durationMs }. `live` false never counts or bans.
    function policy(ip, session, live) {
        const s = settings();
        if (!s.enabled || !s.policy.enabled || !ip) return null;
        const score = get(ip, session);
        const p = s.policy;
        if (score >= p.ban) {
            const key = subnetKey(ip);
            const t = now();
            const prev = strikes.get(key);
            const count = prev && t - prev.last < 24 * 60 * 60 * 1000 ? prev.count + (live ? 1 : 0) : 1;
            if (live) {
                strikes.set(key, { count, last: t });
                if (strikes.size > maxKeys) strikes.delete(strikes.keys().next().value);
            }
            return { level: 'ban', score, durationMs: BAN_STEPS_MS[Math.min(count, BAN_STEPS_MS.length) - 1] };
        }
        if (score >= p.rateLimit) {
            let limited = false;
            if (live) {
                const rec = touch(subnetKey(ip), now());
                const win = Math.floor(now() / 60000);
                if (rec.win !== win) {
                    rec.win = win;
                    rec.winCount = 0;
                }
                rec.winCount++;
                limited = rec.winCount > p.rateLimitPerMinute;
            }
            return { level: 'rateLimit', score, limited };
        }
        if (score >= p.warn) return { level: 'warn', score };
        return null;
    }

    // Client counts per score bucket (bounded cardinality for metrics).
    function buckets() {
        const s = settings();
        const t = now();
        const counts = new Array(BUCKETS.length).fill(0);
        if (s.enabled) {
            for (const [key, rec] of table) {
                if (key.startsWith('s:')) continue;
                decay(rec, s, t);
                counts[BUCKETS.findIndex((b) => rec.total < b)]++;
            }
        }
        return BUCKET_LABELS.map((label, i) => ({ label, count: counts[i] }));
    }

    function top(limit = 20) {
        const s = settings();
        const t = now();
        const out = [];
        if (!s.enabled) return out;
        for (const [key, rec] of table) {
            if (key.startsWith('s:')) continue;
            decay(rec, s, t);
            if (rec.total >= 1) out.push({ client: key, score: Math.round(rec.total * 10) / 10 });
        }
        return out.sort((a, b) => b.score - a.score).slice(0, limit);
    }

    function sweep() {
        const s = settings();
        const t = now();
        for (const [key, rec] of table) {
            decay(rec, s, t);
            if (rec.total < 0.05 && t - rec.t >= 0 && rec.slot < Math.floor(t / 10000) - 6) table.delete(key);
        }
        for (const [key, st] of strikes) if (t - st.last > 24 * 60 * 60 * 1000) strikes.delete(key);
    }

    function prometheus() {
        const lines = ['# HELP dasii_threat_score_clients Clients per threat score bucket.', '# TYPE dasii_threat_score_clients gauge'];
        for (const b of buckets()) lines.push(`dasii_threat_score_clients{bucket="${b.label}"} ${b.count}`);
        lines.push('# HELP dasii_threat_score_tracked Keys in the score table.', '# TYPE dasii_threat_score_tracked gauge', `dasii_threat_score_tracked ${table.size}`);
        return lines.join('\n') + '\n';
    }

    return {
        signal,
        signalForReason: (reason, ip, opts) => REASON_SIGNAL[reason] && signal(ip, REASON_SIGNAL[reason], opts),
        observe,
        get,
        explain,
        reset,
        policy,
        buckets,
        top,
        sweep,
        prometheus,
        enabled: () => settings().enabled,
        size: () => table.size,
    };
}

module.exports = { createThreatScore, DEFAULTS, SIGNALS, REASON_SIGNAL, BAN_STEPS_MS };
