'use strict';

// Rule engine ("Kural Motoru"). Rules are compiled to closures once, when
// the rule set or the config changes; evaluating a request walks the
// compiled list in priority order (lower first) and does no I/O.
//
// Two kinds of entries share one ordered list:
//   - built-in packs (src/rules/builtin.js): honeypot, WAF, method,
//     User-Agent, bots, country. They keep the exact v3.0 behaviour.
//   - user rules (src/rules/schema.js): data-driven conditions and actions.
// "monitor" mode records a match in the trace and the counters but changes
// nothing. A dry run (what-if, replay) also counts nothing and bans nobody.

const net = require('net');
const bots = require('../security/bots');
const { parseCidr, subnetKey } = require('../security/ip');
const { compileGlob } = require('./glob');
const { RATE_WINDOWS, TERMINAL } = require('./schema');
const { builtinEntries } = require('./builtin');

const reject = (status, reason, extra = {}) => ({ action: 'reject', status, reason, ...extra });

// ---- per-IP request counts for the rate.<window> field -------------------
// 30 slots of 10 s per client (5 minutes). Only fed when a rule uses it.
const SLOT_S = 10;
const SLOTS = 30;
function createRateWindows({ now = () => Date.now(), maxKeys = 100000 } = {}) {
    const table = new Map(); // key -> { slot, counts: Uint16Array }
    const slotOf = () => Math.floor(now() / 1000 / SLOT_S);
    function roll(rec, slot) {
        const gap = slot - rec.slot;
        if (gap <= 0) return;
        if (gap >= SLOTS) rec.counts.fill(0);
        else for (let i = 1; i <= gap; i++) rec.counts[(rec.slot + i) % SLOTS] = 0;
        rec.slot = slot;
    }
    return {
        hit(ip) {
            const key = subnetKey(ip);
            const slot = slotOf();
            let rec = table.get(key);
            if (!rec) {
                if (table.size >= maxKeys) {
                    let n = Math.ceil(maxKeys * 0.1);
                    for (const k of table.keys()) {
                        table.delete(k);
                        if (--n <= 0) break;
                    }
                }
                rec = { slot, counts: new Uint16Array(SLOTS) };
                table.set(key, rec);
            } else roll(rec, slot);
            const i = slot % SLOTS;
            if (rec.counts[i] < 65535) rec.counts[i]++;
        },
        count(ip, seconds) {
            const rec = table.get(subnetKey(ip));
            if (!rec) return 0;
            const slot = slotOf();
            const n = Math.min(SLOTS, Math.ceil(seconds / SLOT_S));
            let sum = 0;
            for (let i = 0; i < n; i++) {
                const s = slot - i;
                if (s < 0 || s > rec.slot || rec.slot - s >= SLOTS) continue;
                sum += rec.counts[s % SLOTS];
            }
            return sum;
        },
        sweep() {
            const slot = slotOf();
            for (const [k, rec] of table) if (slot - rec.slot >= SLOTS) table.delete(k);
        },
        size: () => table.size,
    };
}

// ---- per-rule hit counters (last hour / last 24 hours) -------------------
function createHitCounters({ now = () => Date.now() } = {}) {
    const map = new Map(); // id -> { m, minutes: Uint32Array(60), h, hours: Uint32Array(24) }
    function rec(id) {
        let r = map.get(id);
        if (!r) {
            r = { m: 0, minutes: new Uint32Array(60), h: 0, hours: new Uint32Array(24) };
            map.set(id, r);
        }
        const m = Math.floor(now() / 60000);
        const h = Math.floor(now() / 3600000);
        if (m !== r.m) {
            if (m - r.m >= 60) r.minutes.fill(0);
            else for (let i = r.m + 1; i <= m; i++) r.minutes[i % 60] = 0;
            r.m = m;
        }
        if (h !== r.h) {
            if (h - r.h >= 24) r.hours.fill(0);
            else for (let i = r.h + 1; i <= h; i++) r.hours[i % 24] = 0;
            r.h = h;
        }
        return r;
    }
    const sum = (a) => {
        let s = 0;
        for (let i = 0; i < a.length; i++) s += a[i];
        return s;
    };
    return {
        hit(id) {
            const r = rec(id);
            r.minutes[r.m % 60]++;
            r.hours[r.h % 24]++;
        },
        get(id) {
            if (!map.has(id)) return { h1: 0, h24: 0 };
            const r = rec(id);
            return { h1: sum(r.minutes), h24: sum(r.hours) };
        },
        forget(keep) {
            for (const id of map.keys()) if (!keep.has(id)) map.delete(id);
        },
    };
}

// Percent-decoding that never gives up: a malformed sequence stays literal
// and everything valid around it is still decoded, like lenient backends
// do. One bad "%zz" must not switch decoding off for the whole value.
const PCT_RUN = /(?:%[0-9a-fA-F]{2})+/g;
function lenientDecode(v) {
    if (v.indexOf('%') === -1) return v;
    try {
        return decodeURIComponent(v);
    } catch {
        return v.replace(PCT_RUN, (run) => {
            try {
                return decodeURIComponent(run);
            } catch {
                // Not valid UTF-8: decode byte by byte.
                return run.replace(/%([0-9a-fA-F]{2})/g, (m, hex) => String.fromCharCode(parseInt(hex, 16)));
            }
        });
    }
}

// Canonical form of a request path for rule matching, so "/admin" rules also
// see "//admin", "/./admin", "/x/../admin", "/%61dmin" and "\admin": decode
// once (leniently), backslashes to slashes, collapse repeated slashes,
// resolve "." and ".." segments. Encoded separators (%2f, %5c) count as
// separators: rules see the most-resolved form any backend could reach.
// ";params" are kept: they are part of the segment for most servers.
function normalizePath(raw) {
    let p = lenientDecode(raw);
    if (p.indexOf('\\') !== -1) p = p.replace(/\\/g, '/');
    if (p.indexOf('//') === -1 && p.indexOf('/.') === -1) return p;
    const out = [];
    for (const seg of p.split('/')) {
        if (seg === '' || seg === '.') continue;
        if (seg === '..') out.pop();
        else out.push(seg);
    }
    return '/' + out.join('/') + (p.length > 1 && p.endsWith('/') ? '/' : '');
}

// First value per name, like URLSearchParams.get, without building one.
function parseQuery(qs) {
    const map = new Map();
    let start = 0;
    while (start <= qs.length) {
        let end = qs.indexOf('&', start);
        if (end === -1) end = qs.length;
        if (end > start) {
            const eq = qs.indexOf('=', start);
            const hasValue = eq !== -1 && eq < end;
            const name = decodePart(qs.slice(start, hasValue ? eq : end));
            if (!map.has(name)) map.set(name, hasValue ? decodePart(qs.slice(eq + 1, end)) : '');
        }
        start = end + 1;
    }
    return map;
}
function decodePart(v) {
    if (v.indexOf('%') === -1 && v.indexOf('+') === -1) return v;
    return lenientDecode(v.indexOf('+') === -1 ? v : v.replace(/\+/g, ' '));
}

function ipv4ToInt(ip) {
    if (typeof ip !== 'string' || ip.indexOf(':') !== -1) return -1;
    const parts = ip.split('.');
    if (parts.length !== 4) return -1;
    return ((Number(parts[0]) << 24) | (Number(parts[1]) << 16) | (Number(parts[2]) << 8) | Number(parts[3])) >>> 0;
}

// ---- request facts: computed lazily, at most once per request -----------
class Facts {
    constructor(req, ctx, env, opts) {
        this.req = req;
        this.ctx = ctx;
        this.env = env;
        this.whitelisted = Boolean(opts.whitelisted);
        this.dryRun = Boolean(opts.dryRun);
        this._path = undefined;
        this._query = undefined;
        this._bot = undefined;
        this._lower = undefined;
        this._ip4 = undefined;
    }
    get host() {
        return this.ctx.host;
    }
    get ip() {
        return this.ctx.ip;
    }
    get method() {
        return this.req.method;
    }
    get route() {
        return this.ctx.route;
    }
    get userAgent() {
        return this.req.headers['user-agent'] || '';
    }
    // Canonical path without the query (see normalizePath).
    get path() {
        if (this._path === undefined) {
            const url = this.req.url || '/';
            const q = url.indexOf('?');
            const raw = q < 0 ? url : url.slice(0, q);
            this._path = normalizePath(raw);
        }
        return this._path;
    }
    query(name) {
        if (this._query === undefined) {
            const url = this.req.url || '';
            const q = url.indexOf('?');
            this._query = q < 0 ? null : parseQuery(url.slice(q + 1));
        }
        return this._query ? this._query.get(name) : undefined;
    }
    // Lower-cased header value, cached: several rules often test one header.
    headerLower(name) {
        if (this._lower === undefined) this._lower = new Map();
        let v = this._lower.get(name);
        if (v === undefined && !this._lower.has(name)) {
            const raw = this.header(name);
            v = raw === undefined ? undefined : raw.toLowerCase();
            this._lower.set(name, v);
        }
        return v;
    }
    // IPv4 address as an unsigned 32-bit number, or -1 (IPv6 / unknown).
    get ip4() {
        if (this._ip4 === undefined) this._ip4 = ipv4ToInt(this.ip);
        return this._ip4;
    }
    header(name) {
        const v = this.req.headers[name];
        if (v === undefined) return undefined;
        return Array.isArray(v) ? v.join(', ') : String(v);
    }
    // Only trusted when the request really came through Cloudflare.
    get country() {
        if (!this.ctx.client || !this.ctx.client.viaCloudflare) return undefined;
        const c = this.req.headers['cf-ipcountry'];
        return typeof c === 'string' && /^[A-Za-z0-9]{2}$/.test(c) ? c.toUpperCase() : undefined;
    }
    get bot() {
        if (this._bot === undefined) this._bot = bots.classify(this.userAgent);
        return this._bot;
    }
    get uaClass() {
        return this.bot ? this.bot.category : undefined;
    }
    get score() {
        return this.env.getScore ? this.env.getScore(this.ip, this.req) || 0 : 0;
    }
    rate(seconds) {
        return this.dryRun ? 0 : this.env.rate.count(this.ip, seconds);
    }
    get sessionAge() {
        return this.env.getSessionAge ? this.env.getSessionAge(this.ip, this.req) || 0 : 0;
    }
}

// ---- compiling user rules -------------------------------------------------
function getter(field) {
    if (field === 'host') return (f) => f.host;
    if (field === 'path') return (f) => f.path;
    if (field === 'method') return (f) => f.method;
    if (field === 'ip') return (f) => f.ip;
    if (field === 'country') return (f) => f.country;
    if (field === 'ua.class') return (f) => f.uaClass;
    if (field === 'score') return (f) => f.score;
    if (field === 'session.age') return (f) => f.sessionAge;
    if (field.startsWith('rate.')) {
        const seconds = RATE_WINDOWS[field.slice(5)];
        return (f) => f.rate(seconds);
    }
    if (field.startsWith('header.')) {
        const name = field.slice(7);
        return (f) => f.headerLower(name);
    }
    const name = field.slice(6); // query.<name>
    return (f) => f.query(name);
}

function compileCondition(c) {
    const get = getter(c.field);
    // Host and header values compare case-insensitively; paths and query
    // values are case-sensitive.
    // Hosts are already lower-case and header values come lower-cased from
    // the facts, so only the rule's own values need folding, once, here.
    const fold = c.field === 'host' || c.field.startsWith('header.');
    const norm = (v) => v;
    const lower = (v) => (fold && typeof v === 'string' ? v.toLowerCase() : v);
    const want = Array.isArray(c.value) ? c.value.map(lower) : lower(c.value);
    switch (c.op) {
        case 'exists':
            return (f) => {
                const v = get(f);
                return (v !== undefined && v !== '') === want;
            };
        case 'eq':
            return (f) => norm(get(f)) === want;
        case 'neq':
            return (f) => norm(get(f)) !== want;
        case 'in': {
            const set = new Set(want);
            return (f) => set.has(norm(get(f)));
        }
        case 'notIn': {
            const set = new Set(want);
            return (f) => !set.has(norm(get(f)));
        }
        case 'contains':
            return (f) => {
                const v = norm(get(f));
                return typeof v === 'string' && v.includes(want);
            };
        case 'startsWith':
            return (f) => {
                const v = norm(get(f));
                return typeof v === 'string' && v.startsWith(want);
            };
        case 'endsWith':
            return (f) => {
                const v = norm(get(f));
                return typeof v === 'string' && v.endsWith(want);
            };
        case 'glob': {
            const match = compileGlob(c.value, { caseInsensitive: fold });
            return (f) => {
                const v = get(f);
                return typeof v === 'string' && match(v);
            };
        }
        case 'cidr': {
            // IPv4 ranges compare as numbers (no native call per rule);
            // IPv6 ranges use a BlockList.
            const v4 = [];
            const v6 = new net.BlockList();
            let has6 = false;
            for (const entry of [].concat(c.value)) {
                const p = parseCidr(entry);
                if (p.family === 'ipv4') {
                    const mask = p.prefix === 0 ? 0 : (0xffffffff << (32 - p.prefix)) >>> 0;
                    v4.push((ipv4ToInt(p.ip) & mask) >>> 0, mask);
                } else {
                    v6.addSubnet(p.ip, p.prefix, 'ipv6');
                    has6 = true;
                }
            }
            return (f) => {
                const n = f.ip4;
                if (n !== -1) {
                    for (let i = 0; i < v4.length; i += 2) if (((n & v4[i + 1]) >>> 0) === v4[i]) return true;
                    return false;
                }
                return has6 && typeof f.ip === 'string' && v6.check(f.ip, 'ipv6');
            };
        }
        case 'gt':
            return (f) => Number(get(f)) > want;
        case 'lt':
            return (f) => Number(get(f)) < want;
        default:
            return () => false;
    }
}

function compileRule(rule) {
    // Inside "all", cheap tests run first so most rules fail on the first one.
    const cost = (c) => (c.field === 'method' || c.field === 'host' ? 0 : c.field === 'path' || c.field === 'ip' || c.field === 'country' ? 1 : c.field.startsWith('header.') ? 2 : c.field.startsWith('query.') ? 3 : 4);
    const all = [...(rule.when.all || [])].sort((a, b) => cost(a) - cost(b)).map(compileCondition);
    const any = (rule.when.any || []).map(compileCondition);
    const hosts = rule.scope.hosts.includes('*') ? null : rule.scope.hosts.map((h) => compileGlob(h, { caseInsensitive: true }));
    const usesRate = [...(rule.when.all || []), ...(rule.when.any || [])].some((c) => c.field.startsWith('rate.'));
    return {
        id: rule.id,
        builtin: false,
        priority: rule.priority,
        mode: rule.mode,
        action: rule.action,
        stopOnMatch: rule.stopOnMatch,
        usesRate,
        test(f) {
            if (hosts && !hosts.some((m) => m(f.host || ''))) return false;
            for (let i = 0; i < all.length; i++) if (!all[i](f)) return false;
            if (any.length === 0) return true;
            for (let i = 0; i < any.length; i++) if (any[i](f)) return true;
            return false;
        },
    };
}

// Sorted, ready-to-run list from user rules and built-in packs.
// builtins: false gives a set of user rules only (a workspace's own rules;
// the built-in packs run once, in the platform's set).
function compileSet(rules, config, builtinPriority = {}, { builtins = true } = {}) {
    const entries = builtins ? builtinEntries(config, builtinPriority) : [];
    for (const rule of rules) if (rule.enabled) entries.push(compileRule(rule));
    entries.sort((a, b) => a.priority - b.priority || (a.id < b.id ? -1 : 1));
    return { entries, usesRate: entries.some((e) => e.usesRate) };
}

function createRuleEngine({ getConfig, getRuleSet, vhosts, botVerifier, onHoneypot, onWafMatch, onRuleLog, getScore, getSessionAge, builtins = true, now = () => Date.now() }) {
    const rate = createRateWindows({ now });
    const hits = createHitCounters({ now });
    const limiters = new Map(); // rule id -> Map(key -> { start, count })
    const env = { rate, getScore, getSessionAge, botVerifier, onHoneypot, onWafMatch, vhosts };

    let cacheConfig = null;
    let cacheVersion = -1;
    let compiled = { entries: [], usesRate: false };
    function current() {
        const config = getConfig();
        const set = getRuleSet();
        if (config !== cacheConfig || set.version !== cacheVersion) {
            cacheConfig = config;
            cacheVersion = set.version;
            compiled = compileSet(set.rules, config, set.builtinPriority, { builtins });
            const keep = new Set(compiled.entries.map((e) => e.id));
            hits.forget(keep);
            for (const id of limiters.keys()) if (!keep.has(id)) limiters.delete(id);
        }
        return compiled;
    }

    // Fixed window per rule and key; bounded.
    function overLimit(entry, f) {
        const a = entry.action;
        let table = limiters.get(entry.id);
        if (!table) {
            table = new Map();
            limiters.set(entry.id, table);
        }
        const ipKey = subnetKey(f.ip);
        const key = a.key === 'ip' ? ipKey : a.key === 'ip+host' ? `${ipKey}|${f.host}` : `${ipKey}|${f.host}${f.path.slice(0, 256)}`;
        const t = now();
        let rec = table.get(key);
        if (!rec || t - rec.start >= a.window * 1000) {
            if (!rec && table.size >= 50000) table.delete(table.keys().next().value);
            rec = { start: t, count: 0 };
            table.set(key, rec);
        }
        rec.count++;
        return rec.count > a.limit;
    }

    // Runs one compiled set. step(check, result, detail) receives the trace.
    // Returns a decision ({ action: 'reject' | 'drop' | 'redirect', ... }) or
    // null to continue to the upstream.
    function run(set, req, ctx, opts, step) {
        const f = new Facts(req, ctx, env, opts);
        const live = !opts.dryRun;
        if (live && set.usesRate) rate.hit(f.ip);
        const matched = opts.matched;
        for (let i = 0; i < set.entries.length; i++) {
            const e = set.entries[i];
            if (e.builtin) {
                const r = e.run(f, env);
                if (r.result !== 'none') step(e.check, r.result, r.detail);
                if (r.result === 'match' || r.result === 'monitor') {
                    if (live) hits.hit(e.id);
                    if (matched) matched.push({ id: e.id, mode: r.result === 'monitor' ? 'monitor' : 'enforce', action: r.decision ? 'block' : 'log' });
                }
                if (r.decision) return r.decision;
                continue;
            }
            if (!e.test(f)) continue;
            if (live) hits.hit(e.id);
            if (matched) matched.push({ id: e.id, mode: e.mode, action: e.action.type });
            if (e.mode === 'monitor') {
                step('rule', 'monitor', e.id);
                continue;
            }
            const a = e.action;
            switch (a.type) {
                case 'allow':
                    step('rule', 'pass', e.id);
                    return null;
                case 'block':
                    step('rule', 'match', e.id);
                    return reject(a.status, 'rule.blocked', a.message ? { rule: e.id, textKey: `proxy.ruleMessages.${a.message}` } : { rule: e.id });
                case 'drop':
                    step('rule', 'match', e.id);
                    return { action: 'drop', status: null, reason: 'rule.dropped', rule: e.id };
                case 'redirect':
                    step('rule', 'match', e.id);
                    return { action: 'redirect', status: a.status, location: a.location, reason: 'rule.redirect', rule: e.id };
                case 'rate_limit':
                    if (live && overLimit(e, f)) {
                        step('rule', 'match', e.id);
                        return reject(429, 'rule.rateLimit', { rule: e.id });
                    }
                    step('rule', 'pass', e.id);
                    break;
                case 'tag':
                    (ctx.tags || (ctx.tags = [])).push(a.tag);
                    step('rule', 'pass', e.id);
                    break;
                case 'set_header':
                    if (a.target === 'request') (ctx.requestHeaderOverrides || (ctx.requestHeaderOverrides = new Map())).set(a.name, a.value);
                    else (ctx.ruleResponseHeaders || (ctx.ruleResponseHeaders = new Map())).set(a.name, a.value);
                    step('rule', 'pass', e.id);
                    break;
                case 'route': {
                    const target = vhosts.get(a.to);
                    if (target && !target.maintenance) {
                        ctx.routeOverride = target;
                        ctx.routeOverrideHost = a.to;
                        step('rule', 'pass', e.id);
                    } else step('rule', 'skip', e.id);
                    break;
                }
                case 'log':
                    if (live && onRuleLog) onRuleLog(e.id, ctx);
                    step('rule', 'pass', e.id);
                    break;
                default:
                    break;
            }
            if (e.stopOnMatch && !TERMINAL.has(a.type)) return null;
        }
        return null;
    }

    return {
        // Live evaluation with the current rule set.
        evaluate: (req, ctx, opts, step) => run(current(), req, ctx, opts, step),
        // Evaluation with another rule set (test and dry run); never live.
        evaluateWith: (set, req, ctx, opts, step) => run(set, req, ctx, { ...opts, dryRun: true }, step),
        compile: (rules, builtinPriority) => compileSet(rules, getConfig(), builtinPriority, { builtins }),
        entries: () => current().entries,
        hits: (id) => hits.get(id),
        sweep() {
            rate.sweep();
            const t = now();
            for (const [id, table] of limiters) {
                const e = current().entries.find((x) => x.id === id);
                const windowMs = e && e.action ? e.action.window * 1000 : 0;
                for (const [k, rec] of table) if (t - rec.start >= windowMs) table.delete(k);
            }
        },
        rate,
    };
}

module.exports = { createRuleEngine, compileSet, compileRule, createRateWindows, createHitCounters, Facts, normalizePath };
