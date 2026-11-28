'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const net = require('net');
const { startApp, cfHeaders } = require('./helpers');

// Minimal upgrade-capable upstream: accepts the upgrade and echoes raw bytes.
async function startWsUpstream() {
    const server = http.createServer((req, res) => res.end('http'));
    const sockets = new Set();
    server.on('upgrade', (req, socket) => {
        sockets.add(socket);
        socket.on('error', () => {});
        socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
        socket.on('data', (d) => socket.write(d));
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return {
        port: server.address().port,
        close: () =>
            new Promise((r) => {
                for (const s of sockets) s.destroy();
                server.closeAllConnections();
                server.close(r);
            }),
    };
}

// Resolves with 'upgraded', an HTTP status code, or 'closed'.
function tryUpgrade(port, headers, path = '/') {
    return new Promise((resolve) => {
        const req = http.request({
            host: '127.0.0.1',
            port,
            path,
            headers: { ...headers, connection: 'Upgrade', upgrade: 'websocket' },
            agent: false,
        });
        req.on('upgrade', (res, socket) => {
            socket.destroy();
            resolve('upgraded');
        });
        req.on('response', (r) => {
            r.resume();
            resolve(r.statusCode);
        });
        req.on('error', () => resolve('closed'));
        req.end();
    });
}

async function freePort() {
    const s = net.createServer();
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    const { port } = s.address();
    await new Promise((r) => s.close(r));
    return port;
}

describe('WebSocket parity with HTTP', () => {
    let ws;
    let ctx;
    let deadPort;
    before(async () => {
        ws = await startWsUpstream();
        deadPort = await freePort();
        ctx = await startApp({
            vhosts: { 'ws.test': String(ws.port), 'dead.test': String(deadPort) },
            blacklist: ['198.51.100.66'],
            config: { blockAIBots: true },
        });
    });
    after(async () => {
        await ctx.close();
        await ws.close();
    });

    test('a clean upgrade is proxied', async () => {
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('ws.test')), 'upgraded');
    });
    test('blacklist, WAF, UA, bot and unknown-host checks apply to upgrades', async () => {
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('ws.test', { 'cf-connecting-ip': '198.51.100.66' })), 403);
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('ws.test'), '/x/../../etc/passwd'), 403);
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('ws.test', { 'user-agent': 'x' })), 403);
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('ws.test', { 'user-agent': 'GPTBot/1.0' })), 403);
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('nope.test')), 404);
    });
    test('an unreachable WebSocket upstream does not crash the process', async () => {
        const result = await tryUpgrade(ctx.ports.proxy, cfHeaders('dead.test'));
        // 'closed' when the connect fails, 502 once health checks marked it down.
        assert.ok(result === 'closed' || result === 502, String(result));
        // The proxy still serves traffic afterwards.
        assert.equal(await tryUpgrade(ctx.ports.proxy, cfHeaders('ws.test')), 'upgraded');
    });
});
