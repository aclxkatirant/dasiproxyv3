'use strict';

// Reproducible proxy benchmark with no external tools. The proxy runs in a
// child process (bench/target.js) so the load generator does not share its
// event loop. Run: `npm run bench` or `node bench/run.js <scenario>`.
//
// Scenarios (master plan 11.0):
//   a  pass-through GET, small body       (+ a-direct: upstream without proxy)
//   b  100 KB response                    (+ b-direct)
//   c  POST with a 10 KB body
//   e  attack mix: WAF hit, missing cf-ray, short UA, AI bot
//   f  session churn: unique client IP/UA on every request
//   g  dashboard polling: authenticated GET /api/summary
// BENCH_WORKERS=auto|N runs the proxy through server.js with worker
// processes (scenario g and the proxy-side metrics need one process).
// Output: one JSON line per scenario; record them in bench/RESULTS.md.

const http = require('http');
const path = require('path');
const { fork } = require('child_process');

const DURATION_MS = Number(process.env.BENCH_DURATION_MS || 5000);
const CONNECTIONS = Number(process.env.BENCH_CONNECTIONS || 50);
const UA = 'Mozilla/5.0 (bench)';
const POST_BODY = Buffer.alloc(10 * 1024, 'y');
const PASS = { ipWhitelist: ['198.51.100.1'] };
// BENCH_WORKSPACE_HOST=1: the benchmarked host belongs to a workspace other than the default one.
const base = { host: process.env.BENCH_WORKSPACE_HOST ? 'ws.bench.test' : 'bench.test', 'cf-ray': 'bench', 'cf-connecting-ip': '198.51.100.1', 'user-agent': UA };

const scenarios = {
    // a-c whitelist the load generator so they measure the pass-through path,
    // not the rate limiter (which e and f exercise).
    a: { bodySize: 2, config: PASS, req: () => ({ headers: base }) },
    b: { bodySize: 100 * 1024, config: PASS, req: () => ({ path: '/big', headers: base }) },
    c: {
        bodySize: 2,
        config: PASS,
        req: () => ({
            method: 'POST',
            path: '/post',
            body: POST_BODY,
            headers: { ...base, 'content-type': 'application/octet-stream', 'content-length': POST_BODY.length },
        }),
    },
    e: {
        bodySize: 2,
        config: { blockAIBots: true },
        req: (i) =>
            [
                { path: '/.env', headers: base },
                { headers: { host: base.host, 'user-agent': UA } }, // not via Cloudflare
                { headers: { ...base, 'user-agent': 'x' } },
                { headers: { ...base, 'user-agent': 'GPTBot/1.0' } },
            ][i % 4],
    },
    g: { bodySize: 2, dashboard: true, req: (i, auth) => ({ path: '/api/summary', headers: auth }) },
    f: {
        bodySize: 2,
        req: (i) => ({
            headers: {
                ...base,
                'user-agent': `${UA} ${i}`,
                'cf-connecting-ip': `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`,
            },
        }),
    },
};

function percentile(sorted, p) {
    if (!sorted.length) return 0;
    return +sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))].toFixed(2);
}

async function load(port, makeRequest, auth) {
    const agent = new http.Agent({ keepAlive: true, maxSockets: CONNECTIONS });
    const latencies = [];
    const statuses = {};
    let errors = 0;
    let i = 0;
    const end = Date.now() + DURATION_MS;
    const one = (spec) =>
        new Promise((resolve) => {
            const t0 = process.hrtime.bigint();
            const req = http.request(
                { host: '127.0.0.1', port, agent, method: spec.method || 'GET', path: spec.path || '/', headers: spec.headers },
                (res) => {
                    res.resume();
                    res.on('end', () => {
                        statuses[res.statusCode] = (statuses[res.statusCode] || 0) + 1;
                        latencies.push(Number(process.hrtime.bigint() - t0) / 1e6);
                        resolve();
                    });
                }
            );
            req.on('error', () => {
                errors++;
                resolve();
            });
            req.end(spec.body);
        });
    await Promise.all(
        Array.from({ length: CONNECTIONS }, async () => {
            while (Date.now() < end) await one(makeRequest(i++, auth));
        })
    );
    agent.destroy();
    latencies.sort((a, b) => a - b);
    return {
        requests: latencies.length,
        rps: Math.round(latencies.length / (DURATION_MS / 1000)),
        p50: percentile(latencies, 50),
        p95: percentile(latencies, 95),
        p99: percentile(latencies, 99),
        errors,
        statuses,
    };
}

function runScenario(name, direct) {
    const sc = scenarios[name];
    return new Promise((resolve, reject) => {
        const child = fork(
            path.join(__dirname, 'target.js'),
            [String(sc.bodySize), direct ? 'direct' : sc.dashboard ? 'dashboard' : 'proxy', JSON.stringify(sc.config || {})],
            { stdio: ['ignore', 'ignore', 'inherit', 'ipc'] }
        );
        let result;
        child.on('message', async (msg) => {
            if (msg.port) {
                child.send('begin');
                result = await load(msg.port, sc.req, msg.auth);
                child.send('end');
            } else {
                resolve({ scenario: direct ? `${name}-direct` : name, ...(process.env.BENCH_WORKSPACES && !direct ? { workspaces: Number(process.env.BENCH_WORKSPACES), workspaceHost: Boolean(process.env.BENCH_WORKSPACE_HOST) } : {}), ...(process.env.BENCH_WORKERS && !direct ? { workers: process.env.BENCH_WORKERS } : {}), durationMs: DURATION_MS, connections: CONNECTIONS, ...result, proxy: msg });
            }
        });
        child.on('error', reject);
    });
}

(async () => {
    const only = process.argv[2];
    for (const name of only ? only.split(',') : Object.keys(scenarios)) {
        if (!scenarios[name]) throw new Error(`unknown scenario: ${name}`);
        if (process.env.BENCH_WORKERS && scenarios[name].dashboard) continue;
        console.log(JSON.stringify(await runScenario(name, false)));
        if (name === 'a' || name === 'b') console.log(JSON.stringify(await runScenario(name, true)));
    }
})().catch((e) => {
    console.error(e);
    process.exit(1);
});
