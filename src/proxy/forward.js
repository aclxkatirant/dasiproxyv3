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
const { pipeline } = require('stream');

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

function upstreamHeaders(req, ctx) {
    const h = stripHopByHop(req.headers);
    h.set('host', req.headers.host);
    h.set('x-forwarded-for', ctx.ip);
    h.set('x-forwarded-proto', forwardedProto(req, ctx));
    h.set('x-forwarded-host', req.headers.host);
    h.set('x-request-id', ctx.requestId);
    h.delete('x-real-ip');
    // Request headers set by rules (names validated by the rule schema).
    if (ctx.requestHeaderOverrides) for (const [k, v] of ctx.requestHeaderOverrides) h.set(k, v);
    return h;
}

function classifyError(err) {
    if (err && (err.code === 'ETIMEDOUT' || err.code === 'ESOCKETTIMEDOUT' || err.timeout)) return 504;
    return 502;
}

function createForwarder({ log, onUpstreamError, errorResponse, shouldReplace } = {}) {
    const agents = new Map();

    function agentFor(target) {
        const key = `${target.host}:${target.port}`;
        let agent = agents.get(key);
        if (!agent) {
            agent = new http.Agent({ keepAlive: true, keepAliveMsecs: 1000, maxSockets: 512, maxFreeSockets: 64, scheduling: 'lifo' });
            agents.set(key, agent);
        }
        return agent;
    }

    function web(req, res, route, ctx, attempt = 0) {
        const opts = route.options || {};
        const timeoutMs = opts.timeoutMs || 60000;
        const upReq = http.request({
            host: route.target.host,
            port: route.target.port,
            method: req.method,
            path: req.url,
            headers: toRaw(upstreamHeaders(req, ctx)),
            agent: agentFor(route.target),
        });
        let finished = false;

        upReq.setTimeout(timeoutMs, () => {
            const e = new Error('upstream timeout');
            e.code = 'ETIMEDOUT';
            upReq.destroy(e);
        });

        // Client went away: stop the upstream request too.
        res.on('close', () => {
            if (!res.writableFinished) upReq.destroy();
        });

        upReq.on('response', (upRes) => {
            finished = true;
            const status = upRes.statusCode;
            if (shouldReplace && shouldReplace(status, upRes.headers, route)) {
                upRes.resume(); // drain so the socket returns to the pool
                return errorResponse(res, status, ctx);
            }
            const headers = stripHopByHop(upRes.headers);
            for (const [k, v] of Object.entries(ctx.responseHeaders || {})) {
                if (!headers.has(k.toLowerCase())) headers.set(k.toLowerCase(), v);
            }
            // Response headers set by rules override the upstream's.
            if (ctx.ruleResponseHeaders) for (const [k, v] of ctx.ruleResponseHeaders) headers.set(k, v);
            res.writeHead(status, upRes.statusMessage, toRaw(headers));
            pipeline(upRes, res, (err) => {
                if (err && err.code !== 'ERR_STREAM_PREMATURE_CLOSE') log.warn('[PROXY STREAM]', ctx.host, err.code || err.message);
            });
        });

        upReq.on('error', (err) => {
            if (finished || res.destroyed) return;
            // A kept-alive socket may have been closed by the upstream just
            // as we reused it: retry idempotent requests once.
            if (attempt === 0 && err.code === 'ECONNRESET' && upReq.reusedSocket && IDEMPOTENT.has(req.method) && !res.headersSent) {
                return web(req, res, route, ctx, 1);
            }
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

    function ws(req, socket, head, route, ctx) {
        const opts = route.options || {};
        const headers = upstreamHeaders(req, ctx);
        headers.set('connection', 'Upgrade');
        headers.set('upgrade', req.headers.upgrade);
        const upReq = http.request({
            host: route.target.host,
            port: route.target.port,
            method: req.method,
            path: req.url,
            headers: toRaw(headers),
        });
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

    return { web, ws, close };
}

module.exports = { createForwarder, stripHopByHop, upstreamHeaders };
