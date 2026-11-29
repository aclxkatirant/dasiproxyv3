'use strict';

// HTTP and WebSocket forwarding to local upstreams, built on node:http.
// Replaces http-proxy. Per upstream it keeps one keep-alive agent, so the
// proxy reuses TCP connections instead of opening one per request.
//
// Headers sent upstream:
//   Host               the client's original Host (not 127.0.0.1:port)
//   X-Forwarded-For    the verified client IP (overwritten, never appended)
//   X-Forwarded-Proto  https when Cloudflare says so, else the local scheme
//   X-Forwarded-Host   the original Host
//   X-Request-Id       the id also shown on dasiiproxy error pages

const http = require('http');
const https = require('https');
const { pipeline } = require('stream');
const zlib = require('zlib');

// Content types worth compressing.
const COMPRESSIBLE = /^(text\/|application\/(json|javascript|xml|xhtml\+xml|rss\+xml|atom\+xml|manifest\+json|ld\+json)|image\/svg\+xml)/i;

// Picks br or gzip from Accept-Encoding (q=0 excluded), or null.
function pickEncoding(header) {
    const accepted = new Map();
    for (const part of String(header || '').toLowerCase().split(',')) {
        const [name, ...params] = part.trim().split(';');
        const q = params.map((p) => p.trim()).find((p) => p.startsWith('q='));
        accepted.set(name, q ? Number(q.slice(2)) : 1);
    }
    if (accepted.get('br') > 0) return 'br';
    if (accepted.get('gzip') > 0) return 'gzip';
    return null;
}

// Whether to compress this response (ctx.compress holds the settings).
function compressionFor(req, status, headers, ctx) {
    const c = ctx.compress;
    if (!c || req.method === 'HEAD' || status !== 200 || headers['content-encoding'] || headers['content-range'] || !COMPRESSIBLE.test(String(headers['content-type'] || ''))) return null;
    if (headers['content-length'] !== undefined && Number(headers['content-length']) < c.minBytes) return null;
    if (/no-transform/i.test(String(headers['cache-control'] || ''))) return null;
    return pickEncoding(req.headers['accept-encoding']);
}

// RFC 9110 7.6.1 hop-by-hop headers, plus legacy proxy ones.
const HOP_BY_HOP = new Set([
    'connection',
    'keep-alive',
    'proxy-connection',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
]);
const IDEMPOTENT = new Set(['GET', 'HEAD', 'OPTIONS']);

function connectionTokens(headers) {
    const c = headers.connection;
    if (!c) return [];
    return String(c)
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
}

// Header names come from the network, so they are kept in a Map (never as
// object properties) and handed to node:http as a flat [name, value, ...]
// array, the format of message.rawHeaders.
// RFC 9110 field-name token; anything else is dropped, never forwarded.
const FIELD_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;
// Names that would address object internals if a header map were ever turned
// into a plain object downstream; never forwarded in either direction.
const FORBIDDEN_NAMES = new Set(['__proto__', 'constructor', 'prototype']);

function stripHopByHop(headers) {
    const out = new Map();
    const extra = new Set(connectionTokens(headers));
    for (const [k, v] of Object.entries(headers)) {
        const key = k.toLowerCase();
        if (!FIELD_NAME.test(key) || FORBIDDEN_NAMES.has(key) || HOP_BY_HOP.has(key) || extra.has(key)) continue;
        out.set(key, v);
    }
    return out;
}

function toRaw(map) {
    const raw = [];
    for (const [k, v] of map) {
        if (Array.isArray(v)) for (const x of v) raw.push(k, String(x));
        else if (v !== undefined) raw.push(k, String(v));
    }
    return raw;
}

function forwardedProto(req, ctx) {
    if (ctx.client && ctx.client.viaCloudflare) {
        try {
            const visitor = JSON.parse(String(req.headers['cf-visitor'] || '{}'));
            if (visitor.scheme === 'https' || visitor.scheme === 'http') return visitor.scheme;
        } catch {
            // malformed cf-visitor: fall through
        }
        return 'https';
    }
    return req.socket.encrypted ? 'https' : 'http';
}

// Headers an upstream may read the client address from. A client can send
// any of them, so none is passed through: x-forwarded-for is rewritten and
// cf-connecting-ip is set from the resolved client only for requests that
// really came through Cloudflare.
const CLIENT_IP_HEADERS = ['x-real-ip', 'cf-connecting-ip', 'cf-connecting-ipv6', 'true-client-ip', 'x-client-ip', 'x-cluster-client-ip', 'forwarded'];

function upstreamHeaders(req, ctx) {
    const h = stripHopByHop(req.headers);
    for (const name of CLIENT_IP_HEADERS) h.delete(name);
    h.set('host', req.headers.host);
    h.set('x-forwarded-for', ctx.ip);
    h.set('x-forwarded-proto', forwardedProto(req, ctx));
    h.set('x-forwarded-host', req.headers.host);
    h.set('x-request-id', ctx.requestId);
    if (ctx.client && ctx.client.viaCloudflare) h.set('cf-connecting-ip', ctx.ip);
    // Request headers set by rules (names validated by the rule schema).
    if (ctx.requestHeaderOverrides) for (const [k, v] of ctx.requestHeaderOverrides) h.set(k, v);
    return h;
}

function classifyError(err) {
    if (err && (err.code === 'ETIMEDOUT' || err.code === 'ESOCKETTIMEDOUT' || err.timeout)) return 504;
    return 502;
}

// Upstreams of a route; routes built by the vhost store always have them,
// hand-made route objects (tests) fall back to route.target.
function upstreamsOf(route) {
    if (route.upstreams && route.upstreams.length) return route;
    const u = { host: route.target.host, port: route.target.port, protocol: 'http', weight: 1, key: `http://${route.target.host}:${route.target.port}`, label: `${route.target.host}:${route.target.port}` };
    return { ...route, upstreams: [u], canary: null };
}

// Keep-alive agent per upstream (bounded sockets).
function makeAgent(u, maxSockets) {
    const base = { keepAlive: true, keepAliveMsecs: 1000, maxSockets, maxFreeSockets: Math.min(64, maxSockets), scheduling: 'lifo' };
    if (u.protocol !== 'https') return new http.Agent(base);
    return new https.Agent({ ...base, servername: u.servername || (u.host && !require('net').isIP(u.host) ? u.host : undefined), rejectUnauthorized: u.rejectUnauthorized !== false, minVersion: 'TLSv1.2' });
}

function requestOptions(u, agent, req, headers) {
    const o = { method: req.method, path: req.url, headers, agent };
    if (u.socket) o.socketPath = u.socket;
    else {
        o.host = u.host;
        o.port = u.port;
    }
    return o;
}

// Fallback picker without a balancer: the first available upstream.
const firstPicker = { pick: (host, route, opts) => route.upstreams.find((u) => !(opts && opts.exclude && opts.exclude.has(u.key))) || null, start() {}, done() {} };

function createForwarder({ log, onUpstreamError, errorResponse, shouldReplace, balancer = firstPicker } = {}) {
    const agents = new Map();

    function agentFor(u, route) {
        let agent = agents.get(u.key);
        if (!agent) {
            agent = makeAgent(u, (route.options && route.options.maxSocketsPerUpstream) || 512);
            agents.set(u.key, agent);
        }
        return agent;
    }

    // attempt 0: first try. A retry happens at most once, for idempotent
    // requests without a body, on a connection error before any response:
    // on another upstream when the route has one, otherwise on a fresh
    // socket after a reused one was reset. The total time stays bounded by
    // the route timeout.
    function web(req, res, rawRoute, ctx, attempt = 0, tried = null, deadline = 0) {
        const route = upstreamsOf(rawRoute);
        const opts = route.options || {};
        const timeoutMs = opts.timeoutMs || 60000;
        const end = deadline || Date.now() + timeoutMs;
        const u = balancer.pick(ctx.routeHost || ctx.host, route, { ip: ctx.ip, session: ctx.sessionId, exclude: tried });
        if (!u) {
            if (ctx.cacheCapture) ctx.cacheCapture.abort();
            if (onUpstreamError) onUpstreamError(Object.assign(new Error('no upstream available'), { code: 'ENOUPSTREAM' }), ctx, 502);
            return errorResponse(res, 502, ctx);
        }
        ctx.upstream = u.label;
        balancer.start(u);
        let settled = false;
        const settle = (result) => {
            if (settled) return;
            settled = true;
            balancer.done(u, result);
        };
        const transport = u.protocol === 'https' ? https : http;
        const upReq = transport.request(requestOptions(u, agentFor(u, route), req, toRaw(upstreamHeaders(req, ctx))));
        let finished = false;
        // Whether a connection to the upstream was ever made (a reused
        // keep-alive socket counts as connected).
        let connected = false;
        const passive = route.upstreams.length + (route.canary ? 1 : 0) > 1;
        upReq.once('socket', (sock) => {
            if (!sock.connecting) connected = true;
            else sock.once('connect', () => (connected = true));
        });

        upReq.setTimeout(Math.max(1, Math.min(timeoutMs, end - Date.now())), () => {
            const e = new Error('upstream timeout');
            e.code = 'ETIMEDOUT';
            upReq.destroy(e);
        });

        // Client went away: stop the upstream request too.
        res.on('close', () => {
            if (!res.writableFinished) upReq.destroy();
            settle({ ok: true });
        });

        upReq.on('response', (upRes) => {
            finished = true;
            settle({ ok: true });
            const status = upRes.statusCode;
            if (shouldReplace && shouldReplace(status, upRes.headers, route)) {
                // A replaced error page is never cached; waiters fetch their own.
                if (ctx.cacheCapture) ctx.cacheCapture.abort();
                upRes.resume(); // drain so the socket returns to the pool
                return errorResponse(res, status, ctx);
            }
            const headers = stripHopByHop(upRes.headers);
            for (const [k, v] of Object.entries(ctx.responseHeaders || {})) {
                if (!headers.has(k.toLowerCase())) headers.set(k.toLowerCase(), v);
            }
            // Response headers set by rules override the upstream's.
            if (ctx.ruleResponseHeaders) for (const [k, v] of ctx.ruleResponseHeaders) headers.set(k, v);
            // Microcache: the upstream answer is buffered (within the cap) while
            // it streams to this client.
            const capture = ctx.cacheCapture;
            if (capture) {
                if (capture.begin(status, upRes.headers)) {
                    upRes.on('data', (c) => capture.data(c));
                    upRes.on('end', () => capture.end());
                    upRes.on('aborted', () => capture.abort());
                    upRes.on('error', () => capture.abort());
                }
                if (ctx.cacheHeader) headers.set('x-dasii-cache', 'MISS');
            }
            const enc = compressionFor(req, status, upRes.headers, ctx);
            if (enc) {
                headers.delete('content-length');
                headers.set('content-encoding', enc);
                const v = String(headers.get('vary') || '');
                if (!/accept-encoding/i.test(v)) headers.set('vary', v ? `${v}, Accept-Encoding` : 'Accept-Encoding');
            }
            res.writeHead(status, upRes.statusMessage, toRaw(headers));
            const onDone = (err) => {
                if (err && err.code !== 'ERR_STREAM_PREMATURE_CLOSE') log.warn('[PROXY STREAM]', ctx.host, err.code || err.message);
            };
            if (enc === 'br') pipeline(upRes, zlib.createBrotliCompress({ params: { [zlib.constants.BROTLI_PARAM_QUALITY]: ctx.compress.brotliQuality } }), res, onDone);
            else if (enc === 'gzip') pipeline(upRes, zlib.createGzip({ level: ctx.compress.gzipLevel }), res, onDone);
            else pipeline(upRes, res, onDone);
        });

        upReq.on('error', (err) => {
            if (finished || res.destroyed) return;
            settle({ ok: false, code: err.code, connected, passive });
            const bodyless = IDEMPOTENT.has(req.method) && !req.headers['content-length'] && !req.headers['transfer-encoding'];
            if (attempt === 0 && bodyless && !res.headersSent && err.code !== 'ETIMEDOUT' && end - Date.now() > 50) {
                const others = route.upstreams.length + (route.canary ? 1 : 0) > 1;
                // Another upstream, or the same one when a reused keep-alive
                // socket was closed under us.
                if (others) return web(req, res, rawRoute, ctx, 1, new Set([u.key]), end);
                if (err.code === 'ECONNRESET' && upReq.reusedSocket) return web(req, res, rawRoute, ctx, 1, null, end);
            }
            if (ctx.cacheCapture) ctx.cacheCapture.abort();
            const status = classifyError(err);
            if (onUpstreamError) onUpstreamError(err, ctx, status);
            if (res.headersSent) return res.destroy();
            errorResponse(res, status, ctx);
        });

        if (IDEMPOTENT.has(req.method) && !req.headers['content-length'] && !req.headers['transfer-encoding']) {
            upReq.end();
        } else {
            // Enforce the body limit while streaming (chunked bodies have no length).
            const limit = ctx.maxBodyBytes;
            if (limit) {
                let seen = 0;
                let over = false;
                req.on('data', (chunk) => {
                    seen += chunk.length;
                    // Enforced even after the upstream has answered early.
                    if (seen > limit && !over) {
                        over = true;
                        finished = true;
                        req.unpipe(upReq);
                        upReq.destroy();
                        req.resume();
                        if (res.headersSent) return res.destroy();
                        res.setHeader('Connection', 'close');
                        errorResponse(res, 413, ctx);
                    }
                });
            }
            pipeline(req, upReq, (err) => {
                if (err && !finished) upReq.destroy(err);
            });
        }
    }

    function ws(req, socket, head, rawRoute, ctx) {
        const route = upstreamsOf(rawRoute);
        const opts = route.options || {};
        const headers = upstreamHeaders(req, ctx);
        headers.set('connection', 'Upgrade');
        headers.set('upgrade', req.headers.upgrade);
        const u = balancer.pick(ctx.routeHost || ctx.host, route, { ip: ctx.ip, session: ctx.sessionId });
        if (!u) return socket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        ctx.upstream = u.label;
        const transport = u.protocol === 'https' ? https : http;
        const o = requestOptions(u, undefined, req, toRaw(headers));
        if (u.protocol === 'https') Object.assign(o, { servername: u.servername, rejectUnauthorized: u.rejectUnauthorized !== false, minVersion: 'TLSv1.2' });
        delete o.agent;
        const upReq = transport.request(o);
        upReq.setTimeout(opts.timeoutMs || 60000, () => upReq.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));

        upReq.on('upgrade', (upRes, upSocket, upHead) => {
            upReq.setTimeout(0);
            const lines = [`HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}`];
            for (let i = 0; i < upRes.rawHeaders.length; i += 2) lines.push(`${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}`);
            socket.write(lines.join('\r\n') + '\r\n\r\n');
            if (upHead && upHead.length) socket.write(upHead);
            if (head && head.length) upSocket.write(head);
            const idle = opts.wsIdleMs || 10 * 60 * 1000;
            socket.setTimeout(idle, () => socket.destroy());
            upSocket.setTimeout(idle, () => upSocket.destroy());
            upSocket.on('error', () => socket.destroy());
            socket.on('error', () => upSocket.destroy());
            socket.on('close', () => upSocket.destroy());
            upSocket.on('close', () => socket.destroy());
            socket.pipe(upSocket).pipe(socket);
        });

        // Upstream refused the upgrade with a normal response.
        upReq.on('response', (upRes) => {
            const lines = [`HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}`];
            for (let i = 0; i < upRes.rawHeaders.length; i += 2) lines.push(`${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}`);
            socket.write(lines.join('\r\n') + '\r\n\r\n');
            upRes.pipe(socket);
        });

        upReq.on('error', (err) => {
            if (onUpstreamError) onUpstreamError(err, ctx, classifyError(err));
            if (!socket.destroyed) socket.destroy();
        });
        upReq.end();
    }

    function close() {
        for (const agent of agents.values()) agent.destroy();
        agents.clear();
    }

    // Drop agents of upstreams that are no longer configured.
    function prune(keep) {
        for (const [k, agent] of agents) {
            if (!keep.has(k)) {
                agent.destroy();
                agents.delete(k);
            }
        }
    }

    return { web, ws, close, prune };
}

module.exports = { createForwarder, stripHopByHop, upstreamHeaders, pickEncoding, COMPRESSIBLE };
