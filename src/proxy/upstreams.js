'use strict';

// Upstream definitions for a route: validation and normalisation.
//   { host, port }            TCP (host: hostname or IP literal)
//   { socket }                Unix socket or Windows named pipe
//   protocol: 'http'|'https'  (https: optional servername, rejectUnauthorized)
//   weight: 1-100, backup: bool, drain: bool
// A route without "upstreams" has one: 127.0.0.1:<port>.

const net = require('net');
const path = require('path');

const MAX_UPSTREAMS = 16;
const HOSTNAME = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$/;
const PIPE = /^\\\\\.\\pipe\\[A-Za-z0-9._-]{1,200}$/;
const BALANCE = ['round-robin', 'weighted', 'least-conn', 'ip-hash'];
const KEYS = new Set(['host', 'port', 'socket', 'protocol', 'weight', 'backup', 'drain', 'servername', 'rejectUnauthorized']);

// Returns a clean upstream or null.
function cleanUpstream(u) {
    if (!u || typeof u !== 'object' || Array.isArray(u)) return null;
    for (const k of Object.keys(u)) if (!KEYS.has(k)) return null;
    const out = {};
    if (u.socket !== undefined) {
        if (u.host !== undefined || u.port !== undefined) return null;
        const s = u.socket;
        if (typeof s !== 'string' || s.length > 200 || s.includes('\0') || !(PIPE.test(s) || (path.posix.isAbsolute(s) && !s.includes('..')))) return null;
        out.socket = s;
    } else {
        const host = typeof u.host === 'string' ? u.host.trim().toLowerCase() : '127.0.0.1';
        if (!(net.isIP(host) || HOSTNAME.test(host))) return null;
        const port = typeof u.port === 'string' && /^\d{1,5}$/.test(u.port) ? Number(u.port) : u.port;
        if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
        out.host = host;
        out.port = port;
    }
    out.protocol = u.protocol === undefined ? 'http' : u.protocol;
    if (out.protocol !== 'http' && out.protocol !== 'https') return null;
    out.weight = u.weight === undefined ? 1 : u.weight;
    if (!Number.isInteger(out.weight) || out.weight < 1 || out.weight > 100) return null;
    for (const k of ['backup', 'drain']) {
        if (u[k] !== undefined && typeof u[k] !== 'boolean') return null;
        if (u[k]) out[k] = true;
    }
    if (out.protocol === 'https') {
        if (u.servername !== undefined) {
            if (typeof u.servername !== 'string' || !HOSTNAME.test(u.servername.toLowerCase())) return null;
            out.servername = u.servername.toLowerCase();
        }
        if (u.rejectUnauthorized !== undefined && typeof u.rejectUnauthorized !== 'boolean') return null;
        if (u.rejectUnauthorized === false) out.rejectUnauthorized = false;
    } else if (u.servername !== undefined || u.rejectUnauthorized !== undefined) return null;
    return out;
}

function validUpstreams(v) {
    return Array.isArray(v) && v.length > 0 && v.length <= MAX_UPSTREAMS && v.every((u) => cleanUpstream(u) !== null) && v.some((u) => !u.backup);
}

function validCanary(v) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
    for (const k of Object.keys(v)) if (!['upstream', 'percent', 'stickyBy'].includes(k)) return false;
    if (!cleanUpstream(v.upstream) || v.upstream.backup) return false;
    if (!Number.isInteger(v.percent) || v.percent < 0 || v.percent > 100) return false;
    return v.stickyBy === undefined || v.stickyBy === 'ip' || v.stickyBy === 'session';
}

// Stable identity of an upstream (agents, health state, logs).
const upstreamKey = (u) => (u.socket ? `${u.protocol}+unix:${u.socket}` : `${u.protocol}://${u.host.includes(':') ? `[${u.host}]` : u.host}:${u.port}`) + (u.servername ? `#${u.servername}` : '') + (u.rejectUnauthorized === false ? '!insecure' : '');
const upstreamLabel = (u) => (u.socket ? `unix:${u.socket}` : `${u.host.includes(':') ? `[${u.host}]` : u.host}:${u.port}`);

// Route upstream list, normalised: the explicit list or 127.0.0.1:<port>.
function routeUpstreams(port, options) {
    const list = options.upstreams ? options.upstreams.map(cleanUpstream) : [{ host: '127.0.0.1', port, protocol: 'http', weight: 1 }];
    return list.map((u) => ({ ...u, key: upstreamKey(u), label: upstreamLabel(u) }));
}
function routeCanary(options) {
    if (!options.canary) return null;
    const u = cleanUpstream(options.canary.upstream);
    return { upstream: { ...u, key: upstreamKey(u), label: upstreamLabel(u), canary: true }, percent: options.canary.percent, stickyBy: options.canary.stickyBy || 'ip' };
}

// Parses "host:port", "[v6]:port", "unix:/path" or a named pipe.
function parseTarget(s) {
    if (typeof s !== 'string') return null;
    if (s.startsWith('unix:')) return cleanUpstream({ socket: s.slice(5) });
    if (PIPE.test(s)) return cleanUpstream({ socket: s });
    const m = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(s) || /^([^:[\]]+):(\d{1,5})$/.exec(s);
    return m ? cleanUpstream({ host: m[1], port: Number(m[2]) }) : null;
}

module.exports = { cleanUpstream, validUpstreams, validCanary, upstreamKey, upstreamLabel, routeUpstreams, routeCanary, parseTarget, BALANCE, MAX_UPSTREAMS };
