'use strict';

// Ban store (blacklist): single IPs and CIDR ranges, each with a reason,
// source and optional expiry. Persisted to blacklist.json.
//   v2 format: ["1.2.3.4", ...]            -> loaded as permanent manual bans
//   v3 format: [{ "target", "reason", "source", "createdAt", "expiresAt" }]
// Automatic bans are capped so an attack cannot grow memory without bound.

const fs = require('fs');
const net = require('net');
const { canonicalIp, parseCidr } = require('./ip');
const { createDebouncedWriter } = require('../util/atomic-write');

const MAX_AUTO_BANS = 100000;

// "1.2.3.4" or "10.0.0.0/8" -> canonical target string, or null.
function normalizeTarget(value) {
    if (typeof value !== 'string') return null;
    if (!value.includes('/')) return canonicalIp(value);
    const c = parseCidr(value);
    if (!c) return null;
    const max = c.family === 'ipv6' ? 128 : 32;
    return c.prefix === max ? c.ip : `${c.ip}/${c.prefix}`;
}

// readOnly: a cluster follower keeps bans in memory and never writes the
// file (the leader does).
function createBanStore({ file, log, now = () => Date.now(), readOnly = false }) {
    const exact = new Map(); // ip -> entry
    const ranges = new Map(); // "net/prefix" -> entry
    let rangeList = new net.BlockList();
    let autoCount = 0;
    let lastSaved = null; // text of our last write; a watcher event for it is not a change

    const writer = readOnly
        ? { schedule() {}, flush: () => Promise.resolve() }
        : createDebouncedWriter(file, () => (lastSaved = JSON.stringify(list(), null, 2)), {
              delayMs: 500,
              onError: (e) => log.error('[BANS] save failed:', e.message),
          });

    function rebuildRanges() {
        rangeList = new net.BlockList();
        for (const target of ranges.keys()) {
            const c = parseCidr(target);
            rangeList.addSubnet(c.ip, c.prefix, c.family);
        }
    }

    function expired(entry, t = now()) {
        return entry.expiresAt !== null && entry.expiresAt <= t;
    }

    function add(entry) {
        const isRange = entry.target.includes('/');
        const map = isRange ? ranges : exact;
        const old = map.get(entry.target);
        if (old && old.source !== 'manual') autoCount--;
        map.set(entry.target, entry);
        if (entry.source !== 'manual') autoCount++;
        if (isRange) rebuildRanges();
    }

    function load() {
        let raw;
        try {
            const text = fs.readFileSync(file, 'utf8');
            // Our own save: memory is already newer or equal, reloading could drop a ban.
            if (text === lastSaved) return true;
            raw = JSON.parse(text);
        } catch (e) {
            if (e.code !== 'ENOENT') log.error('[BANS] blacklist.json could not be read:', e.message);
            return false;
        }
        if (!Array.isArray(raw)) {
            log.error('[BANS] blacklist.json must be an array');
            return false;
        }
        exact.clear();
        ranges.clear();
        autoCount = 0;
        const t = now();
        for (const item of raw) {
            const obj = typeof item === 'string' ? { target: item } : item;
            const target = normalizeTarget(obj && obj.target);
            if (!target) continue;
            const entry = {
                target,
                reason: typeof obj.reason === 'string' ? obj.reason.slice(0, 200) : 'manual',
                source: typeof obj.source === 'string' ? obj.source : 'manual',
                createdAt: Number.isFinite(obj.createdAt) ? obj.createdAt : t,
                expiresAt: Number.isFinite(obj.expiresAt) ? obj.expiresAt : null,
            };
            if (!expired(entry, t)) add(entry);
        }
        rebuildRanges();
        log.info('[BANS] loaded', exact.size, 'IP(s) and', ranges.size, 'range(s)');
        return true;
    }

    function isBanned(ip) {
        if (!ip) return false;
        const e = exact.get(ip);
        if (e) {
            if (!expired(e)) return true;
            remove(ip);
        }
        if (ranges.size === 0) return false;
        return rangeList.check(ip, net.isIP(ip) === 6 ? 'ipv6' : 'ipv4');
    }

    // ban('1.2.3.4', { reason, source: 'manual'|'rateLimit'|'dpsession'|..., durationMs })
    // Returns the stored entry, or null for an invalid target.
    function ban(value, { reason = 'manual', source = 'manual', durationMs = null } = {}) {
        const target = normalizeTarget(value);
        if (!target) return null;
        const t = now();
        const existing = exact.get(target) || ranges.get(target);
        // Never shorten a longer or permanent ban.
        if (existing && !expired(existing, t)) {
            const newExpiry = durationMs ? t + durationMs : null;
            if (existing.expiresAt === null || (newExpiry !== null && newExpiry <= existing.expiresAt)) return existing;
        }
        if (source !== 'manual' && autoCount >= MAX_AUTO_BANS) evictOldestAuto();
        const entry = { target, reason: String(reason).slice(0, 200), source, createdAt: t, expiresAt: durationMs ? t + durationMs : null };
        add(entry);
        writer.schedule();
        return entry;
    }

    function remove(value) {
        const target = normalizeTarget(value);
        if (!target) return false;
        const map = target.includes('/') ? ranges : exact;
        const entry = map.get(target);
        if (!entry) return false;
        map.delete(target);
        if (entry.source !== 'manual') autoCount--;
        if (map === ranges) rebuildRanges();
        writer.schedule();
        return true;
    }

    function evictOldestAuto() {
        for (const [k, e] of exact) {
            if (e.source !== 'manual') {
                exact.delete(k);
                autoCount--;
                return;
            }
        }
    }

    function sweep() {
        const t = now();
        let changed = false;
        for (const [k, e] of exact) {
            if (expired(e, t)) {
                exact.delete(k);
                if (e.source !== 'manual') autoCount--;
                changed = true;
            }
        }
        let rangesChanged = false;
        for (const [k, e] of ranges) {
            if (expired(e, t)) {
                ranges.delete(k);
                if (e.source !== 'manual') autoCount--;
                rangesChanged = true;
            }
        }
        if (rangesChanged) rebuildRanges();
        if (changed || rangesChanged) writer.schedule();
    }

    function list() {
        return [...exact.values(), ...ranges.values()];
    }

    // Exact entry for a target (IP or range), ignoring covering ranges.
    function get(value) {
        const target = normalizeTarget(value);
        return (target && (exact.get(target) || ranges.get(target))) || null;
    }

    return { load, isBanned, get, ban, remove, sweep, list, flush: () => writer.flush(), size: () => exact.size + ranges.size };
}

module.exports = { createBanStore, normalizeTarget, MAX_AUTO_BANS };
