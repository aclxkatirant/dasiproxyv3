'use strict';

// Client IP resolution. Forwarding headers (CF-Connecting-IP, X-Forwarded-For)
// are trusted only when the TCP peer is a Cloudflare edge address or an
// explicitly configured trusted proxy (e.g. cloudflared on 127.0.0.1).
// Everything else uses the socket address, so headers cannot be spoofed.

const net = require('net');
const fs = require('fs');
const path = require('path');
const https = require('https');

const BUNDLED = require('./cloudflare-ranges.json');
const MAPPED_V4 = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i;
const MAPPED_V4_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i;

// Returns a canonical IP string or null. IPv4-mapped IPv6 becomes plain IPv4;
// IPv6 becomes lower-case compressed form.
function canonicalIp(value) {
    if (typeof value !== 'string') return null;
    let ip = value.trim();
    if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
    const mapped = MAPPED_V4.exec(ip);
    if (mapped) ip = mapped[1];
    const kind = net.isIP(ip);
    if (kind === 4) return ip.split('.').map(Number).join('.');
    if (kind !== 6) return null;
    if (ip.includes('%')) return null; // zone ids never come from the internet
    const compressed = new URL(`http://[${ip}]`).hostname.slice(1, -1);
    const hex = MAPPED_V4_HEX.exec(compressed);
    if (hex) {
        const a = parseInt(hex[1], 16);
        const b = parseInt(hex[2], 16);
        return [a >> 8, a & 255, b >> 8, b & 255].join('.');
    }
    return compressed;
}

function ipFamily(ip) {
    return net.isIP(ip) === 6 ? 'ipv6' : 'ipv4';
}

// Parses "1.2.3.0/24", "2001:db8::/32" or a single IP. Returns null if invalid.
function parseCidr(value) {
    if (typeof value !== 'string') return null;
    const [addr, prefixRaw, extra] = value.trim().split('/');
    if (extra !== undefined) return null;
    const ip = canonicalIp(addr);
    if (!ip) return null;
    const family = ipFamily(ip);
    const max = family === 'ipv6' ? 128 : 32;
    if (prefixRaw === undefined) return { ip, prefix: max, family };
    if (!/^\d{1,3}$/.test(prefixRaw)) return null;
    const prefix = Number(prefixRaw);
    if (prefix > max) return null;
    return { ip, prefix, family };
}

function buildBlockList(entries) {
    const list = new net.BlockList();
    let count = 0;
    for (const entry of entries || []) {
        const c = parseCidr(entry);
        if (!c) continue;
        list.addSubnet(c.ip, c.prefix, c.family);
        count++;
    }
    return { list, count };
}

function contains(blockList, ip) {
    return Boolean(ip) && blockList.check(ip, ipFamily(ip));
}

function loadCachedRanges(dataDir) {
    try {
        const cached = JSON.parse(fs.readFileSync(path.join(dataDir, 'cloudflare-ips.json'), 'utf8'));
        if (validRanges(cached)) return cached;
    } catch {
        // no cache yet
    }
    return null;
}

// Sanity check for a fetched or cached range list: every entry must parse and
// both families must be present, so a broken response never empties the list.
function validRanges(r) {
    return (
        r &&
        Array.isArray(r.ipv4) &&
        Array.isArray(r.ipv6) &&
        r.ipv4.length > 0 &&
        r.ipv6.length > 0 &&
        r.ipv4.length < 500 &&
        r.ipv6.length < 500 &&
        r.ipv4.every((c) => parseCidr(c)?.family === 'ipv4') &&
        r.ipv6.every((c) => parseCidr(c)?.family === 'ipv6')
    );
}

function fetchText(url, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
        const req = https.get(url, { timeout: timeoutMs }, (res) => {
            if (res.statusCode !== 200) {
                res.resume();
                return reject(new Error(`HTTP ${res.statusCode} from ${url}`));
            }
            let body = '';
            res.setEncoding('utf8');
            res.on('data', (c) => {
                body += c;
                if (body.length > 64 * 1024) req.destroy(new Error('response too large'));
            });
            res.on('end', () => resolve(body));
        });
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.on('error', reject);
    });
}

async function fetchCloudflareRanges(fetcher = fetchText) {
    const [v4, v6] = await Promise.all([
        fetcher('https://www.cloudflare.com/ips-v4'),
        fetcher('https://www.cloudflare.com/ips-v6'),
    ]);
    const lines = (t) => t.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const ranges = { ipv4: lines(v4), ipv6: lines(v6), fetchedAt: new Date().toISOString() };
    if (!validRanges(ranges)) throw new Error('Cloudflare range list failed validation');
    return ranges;
}

// getSettings() is read on every call so config reloads apply immediately.
function createIpResolver({ getSettings, dataDir, log, fetcher } = {}) {
    let cfRanges = (dataDir && loadCachedRanges(dataDir)) || BUNDLED;
    let cfList = buildBlockList([...cfRanges.ipv4, ...cfRanges.ipv6]).list;
    let trustedKey = null;
    let trustedList = new net.BlockList();

    function settings() {
        const s = (getSettings && getSettings()) || {};
        return {
            requireCloudflare: s.requireCloudflare !== false,
            trustedProxies: Array.isArray(s.trustedProxies) ? s.trustedProxies : [],
            cloudflareRanges: Array.isArray(s.cloudflareRanges) && s.cloudflareRanges.length ? s.cloudflareRanges : null,
        };
    }

    let overrideKey = null;
    let overrideList = null;
    function cloudflareList(s) {
        if (!s.cloudflareRanges) return cfList;
        const key = s.cloudflareRanges.join(',');
        if (key !== overrideKey) {
            overrideKey = key;
            overrideList = buildBlockList(s.cloudflareRanges).list;
        }
        return overrideList;
    }

    function trusted(s) {
        const key = s.trustedProxies.join(',');
        if (key !== trustedKey) {
            trustedKey = key;
            trustedList = buildBlockList(s.trustedProxies).list;
        }
        return trustedList;
    }

    function isCloudflareIp(ip) {
        return contains(cloudflareList(settings()), canonicalIp(ip));
    }

    // Returns { ip, peer, viaCloudflare }. ip is always a canonical valid IP
    // (or null if even the socket address is unusable).
    function resolve(req) {
        const s = settings();
        const peer = canonicalIp(req.socket && req.socket.remoteAddress);
        const fromCloudflare = contains(cloudflareList(s), peer);
        const fromTrusted = !fromCloudflare && contains(trusted(s), peer);
        if (fromCloudflare || fromTrusted) {
            const header = req.headers['cf-connecting-ip'];
            const cfIp = canonicalIp(Array.isArray(header) ? header[0] : header);
            if (cfIp) return { ip: cfIp, peer, viaCloudflare: true };
            if (fromTrusted) {
                // A trusted non-Cloudflare proxy (nginx, load balancer) appends
                // the client it saw as the last X-Forwarded-For entry.
                const xff = String(req.headers['x-forwarded-for'] || '').split(',');
                const last = canonicalIp(xff[xff.length - 1]);
                if (last) return { ip: last, peer, viaCloudflare: false };
            }
            return { ip: peer, peer, viaCloudflare: fromCloudflare };
        }
        return { ip: peer, peer, viaCloudflare: false };
    }

    async function refresh() {
        try {
            const ranges = await fetchCloudflareRanges(fetcher);
            cfRanges = ranges;
            cfList = buildBlockList([...ranges.ipv4, ...ranges.ipv6]).list;
            if (dataDir) {
                fs.writeFileSync(path.join(dataDir, 'cloudflare-ips.json'), JSON.stringify(ranges, null, 4));
            }
            if (log) log.info('[CF-RANGES] refreshed', ranges.ipv4.length, 'IPv4 /', ranges.ipv6.length, 'IPv6');
            return true;
        } catch (e) {
            if (log) log.warn('[CF-RANGES] refresh failed, keeping current list:', e.message);
            return false;
        }
    }

    return {
        resolve,
        refresh,
        isCloudflareIp,
        requireCloudflare: () => settings().requireCloudflare,
        ranges: () => cfRanges,
    };
}

module.exports = { canonicalIp, parseCidr, buildBlockList, contains, createIpResolver, fetchCloudflareRanges, validRanges };
