'use strict';

// Client IP resolution. Forwarding headers are trusted only from known peers:
//   - Cloudflare edge address:  CF-Connecting-IP is trusted.
//   - cloudflareTunnelProxies:  a local cloudflared; CF-Connecting-IP trusted.
//   - trustedProxies:           a generic proxy (nginx, LB). Only its last
//     X-Forwarded-For hop is trusted. CF-Connecting-IP is trusted only when
//     that hop is itself a Cloudflare edge address, because a generic proxy
//     may pass a client-supplied CF-Connecting-IP through unchanged.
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

// Rebuilds a BlockList only when the configured entries change.
function cachedList() {
    let key = null;
    let ref = null;
    let list = new net.BlockList();
    return (entries) => {
        // Settings arrays are replaced on reload, so the same array means no change.
        if (entries === ref) return list;
        ref = entries;
        const k = entries.join(',');
        if (k !== key) {
            key = k;
            list = buildBlockList(entries).list;
        }
        return list;
    };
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
    return Boolean(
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
    const lines = (t) =>
        t
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
    const ranges = { ipv4: lines(v4), ipv6: lines(v6), fetchedAt: new Date().toISOString() };
    if (!validRanges(ranges)) throw new Error('Cloudflare range list failed validation');
    return ranges;
}

// Grouping key for limits: IPv4 as is, IPv6 by /64 (one subscriber usually
// owns a whole /64, so rotating addresses inside it must not reset a limit).
function subnetKey(ip) {
    if (typeof ip !== 'string' || !ip.includes(':')) return ip;
    const [head, tail] = ip.split('::');
    const h = head ? head.split(':') : [];
    const tl = tail !== undefined && tail !== '' ? tail.split(':') : [];
    const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - tl.length).fill('0'), ...tl];
    return groups.slice(0, 4).join(':') + '::/64';
}

function headerIp(req, name) {
    const h = req.headers[name];
    return canonicalIp(Array.isArray(h) ? h[0] : h);
}

// getSettings() is read on every call so config reloads apply immediately.
function createIpResolver({ getSettings, dataDir, log, fetcher } = {}) {
    let cfRanges = (dataDir && loadCachedRanges(dataDir)) || BUNDLED;
    let cfList = buildBlockList([...cfRanges.ipv4, ...cfRanges.ipv6]).list;
    const overrideList = cachedList();
    const trustedList = cachedList();
    const tunnelList = cachedList();

    const arr = (v) => (Array.isArray(v) ? v : []);
    function settings() {
        const s = (getSettings && getSettings()) || {};
        return {
            requireCloudflare: s.requireCloudflare !== false,
            trustedProxies: arr(s.trustedProxies),
            tunnelProxies: arr(s.cloudflareTunnelProxies),
            cloudflareRanges: arr(s.cloudflareRanges).length ? s.cloudflareRanges : null,
        };
    }

    const cloudflareList = (s) => (s.cloudflareRanges ? overrideList(s.cloudflareRanges) : cfList);

    function isCloudflareIp(ip) {
        return contains(cloudflareList(settings()), canonicalIp(ip));
    }

    // Returns { ip, peer, viaCloudflare }. ip is a canonical valid IP, or null
    // if even the socket address is unusable.
    function resolve(req) {
        const s = settings();
        const peer = canonicalIp(req.socket && req.socket.remoteAddress);
        const cf = cloudflareList(s);

        if (contains(cf, peer) || contains(tunnelList(s.tunnelProxies), peer)) {
            const cfIp = headerIp(req, 'cf-connecting-ip');
            if (cfIp) return { ip: cfIp, peer, viaCloudflare: true };
            return { ip: peer, peer, viaCloudflare: contains(cf, peer) };
        }

        if (contains(trustedList(s.trustedProxies), peer)) {
            // The proxy appends the address it saw as the last XFF entry.
            const xff = String(req.headers['x-forwarded-for'] || '').split(',');
            const hop = canonicalIp(xff[xff.length - 1]);
            if (hop && contains(cf, hop)) {
                return { ip: headerIp(req, 'cf-connecting-ip') || hop, peer, viaCloudflare: true };
            }
            if (hop) return { ip: hop, peer, viaCloudflare: false };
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

module.exports = {
    canonicalIp,
    parseCidr,
    buildBlockList,
    contains,
    subnetKey,
    createIpResolver,
    fetchCloudflareRanges,
    validRanges,
};
