'use strict';

// Per-client rate limiter (B7, P9): sliding-window estimate over two fixed
// windows per key, keyed by IPv4 address or IPv6 /64. Memory is bounded:
// when the table is full the oldest keys are dropped, never the whole table.
// Heavy abusers get temporary, escalating bans instead of permanent ones.

const { subnetKey } = require('./ip');

const MAX_KEYS = 200000;
const BAN_STEPS_MS = [10 * 60 * 1000, 60 * 60 * 1000, 24 * 60 * 60 * 1000];
const STRIKE_MEMORY_MS = 24 * 60 * 60 * 1000;

function createRateLimiter({ getSettings, onBan, now = () => Date.now(), maxKeys = MAX_KEYS }) {
    const table = new Map(); // key -> { start, count, prev }
    const strikes = new Map(); // key -> { count, last }

    function settings() {
        const s = getSettings() || {};
        const rl = s.rateLimit || {};
        return {
            limit: Number.isInteger(rl.limit) && rl.limit > 0 ? rl.limit : 120,
            windowMs: Number.isInteger(rl.window) && rl.window >= 1000 ? rl.window : 60000,
            banMultiplier: Number.isFinite(s.rateLimitBanMultiplier) ? s.rateLimitBanMultiplier : 5,
        };
    }

    function evict() {
        // Map keeps insertion order and rolled windows are re-inserted, so
        // the first keys are the least recently active ones.
        const drop = Math.ceil(maxKeys * 0.1);
        let i = 0;
        for (const k of table.keys()) {
            table.delete(k);
            if (++i >= drop) break;
        }
    }

    // Records one request. Returns { limited, estimate, limit }.
    function hit(ip) {
        const key = subnetKey(ip);
        const { limit, windowMs, banMultiplier } = settings();
        const t = now();
        let rec = table.get(key);
        if (!rec) {
            if (table.size >= maxKeys) evict();
            rec = { start: t, count: 0, prev: 0 };
            table.set(key, rec);
        } else if (t - rec.start >= windowMs) {
            const windows = Math.floor((t - rec.start) / windowMs);
            rec.prev = windows === 1 ? rec.count : 0;
            rec.start += windows * windowMs;
            rec.count = 0;
            table.delete(key); // move to the end: recently active
            table.set(key, rec);
        }
        rec.count++;
        const weight = 1 - (t - rec.start) / windowMs;
        const estimate = rec.prev * weight + rec.count;

        if (banMultiplier > 0 && estimate > limit * banMultiplier && !rec.banned) {
            rec.banned = true;
            const s = strikes.get(key);
            const count = s && t - s.last < STRIKE_MEMORY_MS ? s.count + 1 : 1;
            strikes.set(key, { count, last: t });
            if (strikes.size > maxKeys) strikes.delete(strikes.keys().next().value);
            const durationMs = BAN_STEPS_MS[Math.min(count, BAN_STEPS_MS.length) - 1];
            if (onBan) onBan(ip, key, durationMs, count);
        }
        if (estimate <= limit) rec.banned = false;
        return { limited: estimate > limit, estimate, limit };
    }

    function sweep() {
        const t = now();
        const { windowMs } = settings();
        for (const [k, rec] of table) if (t - rec.start > 2 * windowMs) table.delete(k);
        for (const [k, s] of strikes) if (t - s.last > STRIKE_MEMORY_MS) strikes.delete(k);
    }

    return { hit, sweep, size: () => table.size, BAN_STEPS_MS };
}

module.exports = { createRateLimiter, BAN_STEPS_MS };
