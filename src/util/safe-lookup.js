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
    ['64:ff9b::', 96],
]) blocked.addSubnet(ip, prefix, 'ipv6');

function isPublicAddress(address) {
    const family = net.isIP(address);
    if (!family) return false;
    // IPv4-mapped IPv6 is checked as IPv4.
    const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    if (m) return !blocked.check(m[1], 'ipv4');
    return !blocked.check(address, family === 6 ? 'ipv6' : 'ipv4');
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

module.exports = { safeLookup, isPublicAddress };
