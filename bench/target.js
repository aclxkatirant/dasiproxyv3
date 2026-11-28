'use strict';

// Child process for bench/run.js: starts a fake upstream and (unless direct)
// a dasiiproxy instance, reports ports over IPC, and on request reports the
// proxy process's event-loop delay, CPU and RSS.

const { monitorEventLoopDelay } = require('perf_hooks');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const { startApp, startUpstream, makeDataDir, login } = require('../test/helpers');

const [, , bodySizeArg, directArg, configJson] = process.argv;
const body = Buffer.alloc(Number(bodySizeArg), 'x');
const direct = directArg === 'direct';
const WORKERS = process.env.BENCH_WORKERS || '';

function freePort() {
    return new Promise((resolve) => {
        const s = net.createServer();
        s.listen(0, '127.0.0.1', () => {
            const { port } = s.address();
            s.close(() => resolve(port));
        });
    });
}
function waitForPort(port) {
    return new Promise((resolve, reject) => {
        let tries = 0;
        const attempt = () => {
            const s = net.connect(port, '127.0.0.1');
            s.once('connect', () => {
                s.destroy();
                resolve();
            });
            s.once('error', () => (++tries > 100 ? reject(new Error('server.js did not start')) : setTimeout(attempt, 100)));
        };
        attempt();
    });
}

(async () => {
    const upstream = await startUpstream((req, res) => {
        req.on('data', () => {});
        req.on('end', () => {
            res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': body.length });
            res.end(body);
        });
    });
    let ctx;
    let port = upstream.port;
    let auth;
    let server;
    if (!direct && WORKERS) {
        // Real entry point with worker processes; no in-process metrics.
        const dataDir = makeDataDir({ vhosts: { 'bench.test': String(upstream.port) }, config: JSON.parse(configJson || '{}') });
        // 'auto': one worker per core, at most 8 (the load generator needs CPU too).
        const count = WORKERS === 'auto' ? Math.min(8, Math.max(2, require('os').availableParallelism() - 2)) : Number(WORKERS);
        port = await freePort();
        server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
            env: { ...process.env, DASIIPROXY_DATA_DIR: dataDir, DASIIPROXY_PROXY_PORT: String(port), DASIIPROXY_PROXY_HOST: '127.0.0.1', DASIIPROXY_DASHBOARD_PORT: String(await freePort()), DASIIPROXY_LOG_LEVEL: 'warn', DASIIPROXY_WORKERS: String(count) },
            stdio: 'ignore',
        });
        await waitForPort(port);
        await new Promise((r) => setTimeout(r, 1500)); // let every worker come up
    } else if (!direct) {
        ctx = await startApp({ vhosts: { 'bench.test': String(upstream.port) }, config: JSON.parse(configJson || '{}') });
        port = ctx.ports.proxy;
        if (directArg === 'dashboard') {
            port = ctx.ports.dashboard;
            auth = await login(ctx);
        }
    }
    const eld = monitorEventLoopDelay({ resolution: 10 });
    let cpuStart;
    process.on('message', async (msg) => {
        if (msg === 'begin') {
            eld.reset();
            eld.enable();
            cpuStart = process.cpuUsage();
        } else if (msg === 'end') {
            eld.disable();
            const cpu = process.cpuUsage(cpuStart);
            process.send({
                eventLoopDelayP99Ms: +(eld.percentile(99) / 1e6).toFixed(2),
                cpuMs: Math.round((cpu.user + cpu.system) / 1000),
                rssMB: Math.round(process.memoryUsage().rss / 1048576),
            });
            if (ctx) await ctx.close();
            if (server) server.kill();
            await upstream.close();
            process.exit(0);
        }
    });
    process.send({ port, auth });
})();
