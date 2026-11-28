'use strict';

// dpsession table of one workspace: fingerprint (client IP, User-Agent,
// Accept-Language) -> session UUID. Each workspace has its own table, so
// the same visitor gets unrelated ids in two workspaces. Bounded: when full,
// the oldest tenth is dropped (a Map keeps insertion order).

const crypto = require('crypto');

const MAX_SESSIONS = 50000;
const MAX_FINGERPRINT_PART = 512;

function fingerprintOf(ip, req) {
    const ua = String(req.headers['user-agent'] || 'unknown').slice(0, MAX_FINGERPRINT_PART);
    return `${ip}|${ua}|${String(req.headers['accept-language'] || 'unknown').slice(0, 128)}`;
}

function createSessionTable({ initial, max = MAX_SESSIONS, onNew = () => {}, onChange = () => {}, now = () => Date.now(), randomUUID = crypto.randomUUID } = {}) {
    const sessions = new Map(initial && typeof initial === 'object' ? Object.entries(initial).filter(([, v]) => typeof v === 'string') : []);
    // First-seen times for the rule field session.age (memory only; sessions
    // loaded from disk count from process start).
    const firstSeen = new Map();
    const startedAt = now();

    // The session id of a request, created on first sight.
    function get(ip, req) {
        const fingerprint = fingerprintOf(ip, req);
        const existing = sessions.get(fingerprint);
        if (existing) return existing;
        firstSeen.set(fingerprint, now());
        onNew();
        if (firstSeen.size > max) firstSeen.delete(firstSeen.keys().next().value);
        if (sessions.size >= max) {
            let n = max / 10;
            for (const k of sessions.keys()) {
                sessions.delete(k);
                if (--n <= 0) break;
            }
        }
        const id = randomUUID();
        sessions.set(fingerprint, id);
        onChange();
        return id;
    }

    // Seconds since the session was first seen; 0 for a request without one.
    function age(ip, req) {
        const fingerprint = fingerprintOf(ip, req);
        const seen = firstSeen.get(fingerprint);
        if (seen) return Math.floor((now() - seen) / 1000);
        return sessions.has(fingerprint) ? Math.floor((now() - startedAt) / 1000) : 0;
    }

    function findIps(sid) {
        const ips = new Set();
        for (const [fingerprint, id] of sessions) if (id === sid) ips.add(fingerprint.split('|')[0]);
        return Array.from(ips);
    }

    return {
        get,
        age,
        // The id of a request without creating one.
        peek: (ip, req) => sessions.get(fingerprintOf(ip, req)),
        findIps,
        size: () => sessions.size,
        entries: () => sessions.entries(),
        toObject: () => Object.fromEntries(sessions),
    };
}

module.exports = { createSessionTable, fingerprintOf, MAX_SESSIONS };
