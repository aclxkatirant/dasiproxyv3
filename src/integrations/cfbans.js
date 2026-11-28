'use strict';

// Cloudflare ban sync: mirrors local bans into zone IP Access Rules (mode
// "block") so attackers are stopped at Cloudflare's edge. Only rules whose
// notes start with "dasiiproxy" are ever changed; rules made by hand are
// listed as foreign and left alone.
//
// Settings `cloudflareBanSync` (off by default):
//   enabled, mode 'dry-run' (default: plan only) | 'apply',
//   minMinutes   only bans with at least this much time left (manual bans
//                without expiry always qualify), default 60
//   maxRules     cap on rules dasiiproxy keeps in Cloudflare, default 500
//   intervalMinutes  automatic sync period, default 10
//
// Drift = rules missing in Cloudflare + owned rules no longer banned
// locally. Cloudflare accepts single IPs and ranges /16 or /24 (IPv4) and
// /32, /48 or /64 (IPv6); other ranges are skipped and reported.
// API shape from Cloudflare's documentation; verified against a mock only.

const NOTE = 'dasiiproxy';
const DEFAULTS = { enabled: false, mode: 'dry-run', minMinutes: 60, maxRules: 500, intervalMinutes: 10 };
const RULE_ID = /^[a-f0-9]{32}$/;
const MAX_CHANGES_PER_RUN = 100;
const MAX_PAGES = 20;

function cfTarget(target) {
    const slash = target.indexOf('/');
    if (slash < 0) return { target: target.includes(':') ? 'ip6' : 'ip', value: target };
    const prefix = Number(target.slice(slash + 1));
    const v6 = target.includes(':');
    if ((!v6 && (prefix === 16 || prefix === 24)) || (v6 && (prefix === 32 || prefix === 48 || prefix === 64))) return { target: 'ip_range', value: target };
    if ((!v6 && prefix === 32) || (v6 && prefix === 128)) return { target: v6 ? 'ip6' : 'ip', value: target.slice(0, slash) };
    return null;
}

function createBanSync({ getConfig, request, listBans, log, now = () => Date.now() }) {
    const settings = () => ({ ...DEFAULTS, ...(getConfig().cloudflareBanSync || {}) });
    const state = { running: false, lastRun: null, lastError: null, mode: null, plan: null, applied: { created: 0, deleted: 0, failed: 0 } };
    const rulesPath = () => `/zones/${encodeURIComponent(getConfig().cfZoneId)}/firewall/access_rules/rules`;
    const ok = (r) => r.status >= 200 && r.status < 300 && (!r.json || r.json.success !== false);

    function ready() {
        const c = getConfig();
        return Boolean(c.cfApiToken && c.cfZoneId);
    }

    async function remoteRules() {
        const out = [];
        for (let page = 1; page <= MAX_PAGES; page++) {
            const r = await request('GET', `${rulesPath()}?mode=block&per_page=500&page=${page}`);
            if (!ok(r) || !r.json || !Array.isArray(r.json.result)) throw Object.assign(new Error('cloudflare.list'), { status: r.status });
            out.push(...r.json.result);
            const info = r.json.result_info;
            if (!info || page >= (info.total_pages || 1)) break;
        }
        return out;
    }

    // Local bans that should be in Cloudflare: value -> { target, value, note }.
    function desired(s) {
        const t0 = now();
        const want = new Map();
        const skipped = [];
        const bans = listBans()
            .filter((b) => b.expiresAt === null || b.expiresAt - t0 >= s.minMinutes * 60000)
            // Longest-lived first, so the cap keeps the most important ones.
            .sort((a, b) => (a.expiresAt === null ? Infinity : a.expiresAt) < (b.expiresAt === null ? Infinity : b.expiresAt) ? 1 : -1);
        for (const b of bans) {
            const ct = cfTarget(b.target);
            if (!ct) {
                skipped.push(b.target);
                continue;
            }
            if (want.size >= s.maxRules) break;
            want.set(ct.value, { ...ct, note: `${NOTE}:${b.source || 'manual'}` });
        }
        return { want, skipped };
    }

    // Computes the plan; with apply, carries it out (bounded per run).
    async function run({ apply = false } = {}) {
        const s = settings();
        if (!s.enabled) throw Object.assign(new Error('cloudflare.syncDisabled'), { code: 'cloudflare.syncDisabled' });
        if (!ready()) throw Object.assign(new Error('cloudflare.notConfigured'), { code: 'cloudflare.notConfigured' });
        if (state.running) return status();
        state.running = true;
        state.lastRun = now();
        const doApply = apply && s.mode === 'apply';
        state.mode = doApply ? 'apply' : 'dry-run';
        try {
            const rules = await remoteRules();
            const { want, skipped } = desired(s);
            const owned = new Map();
            let foreign = 0;
            for (const r of rules) {
                const value = r.configuration && r.configuration.value;
                if (typeof r.notes === 'string' && r.notes.startsWith(NOTE)) owned.set(value, r);
                else foreign++;
            }
            const create = [...want.values()].filter((w) => !owned.has(w.value));
            const remove = [...owned.values()].filter((r) => !want.has(r.configuration && r.configuration.value)).map((r) => ({ id: r.id, value: r.configuration && r.configuration.value }));
            state.plan = { create: create.map((c) => c.value), delete: remove.map((r) => r.value), skipped, foreign, owned: owned.size, drift: create.length + remove.length };
            state.applied = { created: 0, deleted: 0, failed: 0 };
            if (doApply) {
                let budget = MAX_CHANGES_PER_RUN;
                for (const c of create) {
                    if (budget-- <= 0) break;
                    const r = await request('POST', rulesPath(), { mode: 'block', configuration: { target: c.target, value: c.value }, notes: c.note });
                    if (ok(r)) state.applied.created++;
                    else state.applied.failed++;
                }
                for (const d of remove) {
                    if (budget-- <= 0) break;
                    if (!RULE_ID.test(String(d.id))) {
                        state.applied.failed++;
                        continue;
                    }
                    const r = await request('DELETE', `${rulesPath()}/${d.id}`);
                    if (ok(r)) state.applied.deleted++;
                    else state.applied.failed++;
                }
                log.info('[CLOUDFLARE BANS] sync applied:', JSON.stringify(state.applied));
            }
            state.lastError = null;
        } catch (e) {
            state.lastError = e.code || e.message;
            log.error('[CLOUDFLARE BANS] sync failed:', e.message, e.status || '');
        } finally {
            state.running = false;
        }
        return status();
    }

    function status() {
        const s = settings();
        return { enabled: s.enabled, configuredMode: s.mode, ready: ready(), ...state };
    }

    return { run, status, settings };
}

module.exports = { createBanSync, cfTarget, DEFAULTS, NOTE };
