'use strict';

// Child process for bench/run.js: starts a fake upstream and (unless direct)
// a dasiiproxy instance, reports ports over IPC, and on request reports the
// proxy process's event-loop delay, CPU and RSS.

const { monitorEventLoopDelay } = require('perf_hooks');
const { startApp, startUpstream } = require('../test/helpers');

const [, , bodySizeArg, directArg, configJson] = process.argv;
const body = Buffer.alloc(Number(bodySizeArg), 'x');
const direct = directArg === 'direct';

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
    if (!direct) {
        ctx = await startApp({ vhosts: { 'bench.test': String(upstream.port) }, config: JSON.parse(configJson || '{}') });
        port = ctx.ports.proxy;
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
            await upstream.close();
            process.exit(0);
        }
    });
    process.send({ port });
})();
