'use strict';

// DNS lookup for outbound requests to admin-configured URLs (webhooks):
// refuses addresses on loopback, private, link-local (cloud metadata),
// CGNAT, multicast and other non-public ranges, checked at connect time so
// DNS rebinding cannot point a public name at an internal service.

const dns = require('dns');
const net = require('net');

const blocked = new net.BlockList();
for (const [ip, prefix] of [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
]) blocked.addSubnet(ip, prefix, 'ipv4');
for (const [ip, prefix] of [
    ['::', 128],
    ['::1', 128],
    ['fc00::', 7],
    ['fe80::', 10],
    ['ff00::', 8],
    ['::', 96], // IPv4-compatible
    ['64:ff9b::', 96], // NAT64
    ['2001::', 32], // Teredo
    ['2002::', 16], // 6to4
]) blocked.addSubnet(ip, prefix, 'ipv6');

function isPublicAddress(address) {
    const a = String(address || '').replace(/^\[|\]$/g, '');
    const family = net.isIP(a);
    if (!family) return false;
    if (family === 6) {
        // IPv4-mapped (::ffff:a.b.c.d in any notation) is judged as IPv4.
        // The URL parser gives the canonical form ::ffff:hhhh:hhhh.
        let canon = a;
        try {
            canon = new URL(`http://[${a}]/`).hostname.slice(1, -1);
        } catch {
            return false;
        }
        const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(canon);
        if (m) {
            const hi = parseInt(m[1], 16);
            const lo = parseInt(m[2], 16);
            return !blocked.check(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`, 'ipv4');
        }
    }
    return !blocked.check(a, family === 6 ? 'ipv6' : 'ipv4');
}

// Checks a URL before connecting: IP-literal hosts never go through the
// lookup, so they are checked here.
function urlAllowed(url) {
    let u;
    try {
        u = new URL(url);
    } catch {
        return false;
    }
    const host = u.hostname.replace(/^\[|\]$/g, '');
    return net.isIP(host) ? isPublicAddress(host) : true;
}

// Last line: refuse a socket whose remote address is internal.
function guardSocket(req) {
    req.on('socket', (socket) => {
        socket.once('connect', () => {
            if (!isPublicAddress(socket.remoteAddress)) req.destroy(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }));
        });
    });
}

// Drop-in `lookup` option for http(s).request.
function safeLookup(hostname, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? {} : options || {};
    dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
        if (err) return cb(err);
        const ok = addresses.filter((a) => isPublicAddress(a.address));
        if (!ok.length) return cb(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }));
        if (opts.all) return cb(null, ok);
        return cb(null, ok[0].address, ok[0].family);
    });
}

module.exports = { safeLookup, isPublicAddress, urlAllowed, guardSocket };
