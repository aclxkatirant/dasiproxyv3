'use strict';

// Recent request decisions with their traces, kept in memory so the
// dashboard can answer "why was request <id> blocked?" (request IDs are
// shown on every error page). Bounded: the oldest entries drop out.

const MAX_PATH = 512;
const MAX_UA = 256;

function createDecisionLog({ max = 5000, now = () => Date.now() } = {}) {
    const entries = new Map(); // requestId -> record

    function record(requestId, decision, req) {
        const ctx = decision.ctx;
        const url = String(req.url || '');
        const entry = {
            id: requestId,
            time: now(),
            ip: ctx.ip || null,
            host: ctx.host || null,
            method: req.method,
            path: url.length > MAX_PATH ? url.slice(0, MAX_PATH) : url,
            userAgent: String(req.headers['user-agent'] || '').slice(0, MAX_UA),
            action: decision.action,
            status: decision.action === 'reject' ? decision.status : null,
            reason: decision.reason || null,
            rule: decision.rule || null,
            websocket: Boolean(req.headers.upgrade),
            trace: ctx.trace || [],
        };
        if (entries.size >= max) entries.delete(entries.keys().next().value);
        entries.set(requestId, entry);
        return entry;
    }

    // Newest first, optionally only rejections, with a simple text filter
    // over ip, host, path and reason.
    function recent({ limit = 50, blockedOnly = false, search = '' } = {}) {
        const out = [];
        const q = String(search).toLowerCase();
        const all = [...entries.values()];
        for (let i = all.length - 1; i >= 0 && out.length < limit; i--) {
            const e = all[i];
            if (blockedOnly && e.action !== 'reject') continue;
            if (q && ![e.ip, e.host, e.path, e.reason, e.id].some((v) => v && String(v).toLowerCase().includes(q))) continue;
            out.push(e);
        }
        return out;
    }

    return { record, get: (id) => entries.get(id) || null, recent, size: () => entries.size };
}

module.exports = { createDecisionLog };
