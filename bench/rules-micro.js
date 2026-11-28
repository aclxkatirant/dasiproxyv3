'use strict';

// Micro-benchmark of the rule engine alone: p50/p99 of one evaluation with
// 50 enabled user rules plus the built-in packs on a typical request.
// Run: node bench/rules-micro.js   (target: p50 overhead under 15 microseconds)

const { createRuleEngine } = require('../src/rules/engine');
const { validateRule } = require('../src/rules/schema');

const OPTS = { messageKeys: [], normalizeHost: (h) => h };
const rules = [];
for (let i = 0; i < 50; i++) {
    const kinds = [
        { all: [{ field: 'path', op: 'startsWith', value: `/private-${i}/` }] },
        { all: [{ field: 'header.x-debug', op: 'eq', value: `token-${i}` }] },
        { any: [{ field: 'path', op: 'glob', value: `/api/*/v${i}/*` }, { field: 'query.debug', op: 'exists', value: true }] },
        { all: [{ field: 'ip', op: 'cidr', value: `10.${i}.0.0/16` }, { field: 'method', op: 'in', value: ['POST', 'PUT'] }] },
        { all: [{ field: 'country', op: 'in', value: ['KP', 'XX'] }, { field: 'path', op: 'endsWith', value: '.php' }] },
    ];
    rules.push(validateRule({ id: `r${i}`, name: `Rule ${i}`, mode: 'enforce', priority: 1000 + i, when: kinds[i % kinds.length], action: { type: 'block' } }, OPTS));
}
const route = { port: 3000, maintenance: false, methods: null, options: {} };
const config = {};
function engineWith(set) {
    return createRuleEngine({ getConfig: () => config, getRuleSet: () => ({ version: 1, rules: set, builtinPriority: {} }), vhosts: { get: () => route } });
}
function measure(engine) {
    const N = 200000;
    const samples = new Float64Array(2000);
    const step = () => {};
    const run = () => {
        const req = { method: 'GET', url: '/products/42?ref=home', headers: { host: 'shop.example.com', 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) Chrome/130', accept: 'text/html', 'cf-ipcountry': 'TR' } };
        const ctx = { ip: '198.51.100.20', host: 'shop.example.com', route, client: { viaCloudflare: true }, trace: [] };
        return engine.evaluate(req, ctx, { whitelisted: false, dryRun: false }, step);
    };
    for (let i = 0; i < 20000; i++) run(); // warm up
    for (let s = 0; s < samples.length; s++) {
        const t0 = process.hrtime.bigint();
        for (let i = 0; i < N / samples.length; i++) run();
        samples[s] = Number(process.hrtime.bigint() - t0) / (N / samples.length) / 1000;
    }
    samples.sort();
    return { p50: samples[Math.floor(samples.length * 0.5)], p99: samples[Math.floor(samples.length * 0.99)] };
}
const base = measure(engineWith([]));
const full = measure(engineWith(rules));
const fmt = (n) => n.toFixed(2);
process.stdout.write(
    JSON.stringify({ unit: 'microseconds per evaluation', builtinsOnly: { p50: fmt(base.p50), p99: fmt(base.p99) }, with50Rules: { p50: fmt(full.p50), p99: fmt(full.p99) }, overheadP50: fmt(full.p50 - base.p50) }) + '\n'
);
