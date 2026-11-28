'use strict';

// Rule engine unit tests: globs, schema, operators, actions, ordering,
// monitor mode, counters and the versioned store. Clocks are injected.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { compileGlob } = require('../src/rules/glob');
const { validateRule, RuleError, LIMITS } = require('../src/rules/schema');
const { createRuleEngine, createRateWindows, createHitCounters } = require('../src/rules/engine');
const { createRuleStore } = require('../src/rules/store');
const { createLogger } = require('../src/logging/logger');
const { makeDataDir } = require('./helpers');

const OPTS = { messageKeys: ['default', 'region'], normalizeHost: (h) => (typeof h === 'string' && /^[a-z0-9.-]+$/.test(h) ? h : null) };
const rule = (extra) => ({ id: 'r1', name: 'Test', mode: 'enforce', when: { all: [{ field: 'path', op: 'startsWith', value: '/admin' }] }, action: { type: 'block' }, ...extra });
const route = (extra = {}) => ({ port: 3000, maintenance: false, methods: null, options: {}, ...extra });

// Engine with only user rules active (built-ins neutralised by config).
function engine(rules, { now, routes = {}, config = {} } = {}) {
    let t = 1_000_000_000;
    const clock = now || (() => t);
    const set = { version: 1, rules: rules.map((r) => validateRule(r, OPTS)), builtinPriority: {} };
    const cfg = { wafMode: 'off', honeypotEnabled: false, botRulesEnabled: false, minUserAgentLength: 0, ...config };
    const logged = [];
    const e = createRuleEngine({ getConfig: () => cfg, getRuleSet: () => set, vhosts: { get: (h) => routes[h] }, now: clock, onRuleLog: (id) => logged.push(id) });
    function run(reqExtra = {}, opts = {}) {
        const req = { method: 'GET', url: '/', headers: { host: 'a.test', 'user-agent': 'Mozilla/5.0 test' }, ...reqExtra };
        const ctx = { ip: reqExtra.ip || '198.51.100.1', host: reqExtra.host || 'a.test', route: route(), client: { viaCloudflare: reqExtra.viaCloudflare !== false }, trace: [] };
        const trace = [];
        const matched = [];
        const decision = e.evaluate(req, ctx, { whitelisted: false, dryRun: false, matched, ...opts }, (check, result, detail) => trace.push({ check, result, detail }));
        return { decision, trace: trace.filter((s) => s.check === 'rule'), ctx, matched };
    }
    return { e, run, logged, advance: (ms) => (t += ms), set };
}

test('globs: * and ?, case option, and hostile patterns finish fast', () => {
    assert.equal(compileGlob('/api/*/users')('/api/v1/users'), true);
    assert.equal(compileGlob('/api/*/users')('/api/v1/user'), false);
    assert.equal(compileGlob('*.example.com', { caseInsensitive: true })('Shop.Example.COM'), true);
    assert.equal(compileGlob('a?c')('abc'), true);
    assert.equal(compileGlob('a?c')('ac'), false);
    assert.equal(compileGlob('exact')('exact'), true);
    assert.throws(() => compileGlob(''));
    assert.throws(() => compileGlob('a'.repeat(300)));
    const hostile = compileGlob('*a'.repeat(100) + 'b');
    const t0 = process.hrtime.bigint();
    assert.equal(hostile('a'.repeat(5000)), false);
    assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < 200);
});

test('schema: defaults are safe and every bad part is rejected with a code and path', () => {
    const clean = validateRule({ id: 'x', name: 'N', when: { any: [{ field: 'country', op: 'in', value: ['tr', 'de'] }] }, action: { type: 'log' } }, OPTS);
    assert.equal(clean.mode, 'monitor'); // new rules only observe
    assert.equal(clean.enabled, true);
    assert.equal(clean.priority, 1000);
    assert.deepEqual(clean.scope.hosts, ['*']);
    assert.deepEqual(clean.when.any[0].value, ['TR', 'DE']);
    const bad = (mut, code, where) => {
        try {
            validateRule(mut(rule()), OPTS);
        } catch (e) {
            assert.ok(e instanceof RuleError);
            assert.equal(e.code, code);
            if (where) assert.equal(e.path, where);
            return;
        }
        assert.fail(`expected ${code}`);
    };
    bad((r) => ({ ...r, id: 'Bad Id' }), 'rule.id');
    bad((r) => ({ ...r, mode: 'x' }), 'rule.mode');
    bad((r) => ({ ...r, priority: -1 }), 'rule.number');
    bad((r) => ({ ...r, when: {} }), 'rule.when');
    bad((r) => ({ ...r, when: { all: [{ field: 'nope', op: 'eq', value: 'x' }] } }), 'rule.field', 'when.all[0].field');
    bad((r) => ({ ...r, when: { all: [{ field: 'path', op: 'regex', value: '.*' }] } }), 'rule.op'); // no regexes
    bad((r) => ({ ...r, when: { all: [{ field: 'score', op: 'contains', value: 'x' }] } }), 'rule.op');
    bad((r) => ({ ...r, when: { all: [{ field: 'ip', op: 'cidr', value: 'not-an-ip' }] } }), 'rule.value.ip');
    bad((r) => ({ ...r, when: { all: [{ field: 'path', op: 'eq', value: 'x'.repeat(LIMITS.maxString + 1) }] } }), 'rule.string');
    bad((r) => ({ ...r, when: { all: Array.from({ length: 11 }, () => ({ field: 'path', op: 'eq', value: '/' })) } }), 'rule.when.tooMany');
    bad((r) => ({ ...r, when: { all: [{ field: 'header.__proto__', op: 'exists', value: true }] } }), 'rule.field');
    bad((r) => ({ ...r, when: { all: [{ field: 'rate.2h', op: 'gt', value: 1 }] } }), 'rule.field');
    bad((r) => ({ ...r, action: { type: 'explode' } }), 'rule.action.type');
    bad((r) => ({ ...r, action: { type: 'block', status: 200 } }), 'rule.action.status');
    bad((r) => ({ ...r, action: { type: 'block', message: 'nope' } }), 'rule.action.message');
    bad((r) => ({ ...r, action: { type: 'redirect', location: 'http://evil.example/' } }), 'rule.action.location');
    bad((r) => ({ ...r, action: { type: 'redirect', location: '//evil.example/' } }), 'rule.action.location');
    bad((r) => ({ ...r, action: { type: 'set_header', target: 'request', name: 'Host', value: 'x' } }), 'rule.action.header');
    bad((r) => ({ ...r, action: { type: 'set_header', target: 'response', name: 'x-a', value: 'a\r\nb: c' } }), 'rule.string');
    bad((r) => ({ ...r, action: { type: 'rate_limit', key: 'ip', limit: 0, window: 10 } }), 'rule.number');
    bad((r) => ({ ...r, scope: { hosts: [] } }), 'rule.scope');
});

test('operators on every field type', () => {
    const cases = [
        [{ field: 'path', op: 'eq', value: '/a' }, { url: '/a?x=1' }, true],
        [{ field: 'path', op: 'neq', value: '/a' }, { url: '/b' }, true],
        [{ field: 'path', op: 'contains', value: 'adm' }, { url: '/x/admin' }, true],
        [{ field: 'path', op: 'endsWith', value: '.php' }, { url: '/x.php?y' }, true],
        [{ field: 'path', op: 'glob', value: '/api/*/secret' }, { url: '/api/v2/secret' }, true],
        [{ field: 'path', op: 'startsWith', value: '/admin' }, { url: '/%61dmin' }, true], // decoded before matching
        [{ field: 'host', op: 'eq', value: 'A.TEST' }, {}, true], // host folds case
        [{ field: 'method', op: 'in', value: ['POST', 'PUT'] }, { method: 'PUT' }, true],
        [{ field: 'method', op: 'notIn', value: ['POST', 'PUT'] }, { method: 'PUT' }, false],
        [{ field: 'query.id', op: 'eq', value: '7' }, { url: '/?id=7' }, true],
        [{ field: 'query.id', op: 'exists', value: false }, { url: '/' }, true],
        [{ field: 'header.x-api', op: 'exists', value: true }, { headers: { 'x-api': '1' } }, true],
        [{ field: 'header.user-agent', op: 'contains', value: 'CURL' }, { headers: { 'user-agent': 'curl/8.0' } }, true],
        [{ field: 'ip', op: 'eq', value: '198.51.100.1' }, {}, true],
        [{ field: 'ip', op: 'cidr', value: '198.51.100.0/24' }, {}, true],
        [{ field: 'ip', op: 'cidr', value: ['10.0.0.0/8', '2001:db8::/32'] }, { ip: '2001:db8::5' }, true],
        [{ field: 'ip', op: 'cidr', value: '10.0.0.0/8' }, {}, false],
        [{ field: 'country', op: 'eq', value: 'TR' }, { headers: { 'cf-ipcountry': 'tr' } }, true],
        [{ field: 'country', op: 'eq', value: 'TR' }, { headers: { 'cf-ipcountry': 'TR' }, viaCloudflare: false }, false], // untrusted hop
        [{ field: 'ua.class', op: 'eq', value: 'ai-training' }, { headers: { 'user-agent': 'GPTBot/1.0' } }, true],
        [{ field: 'ua.class', op: 'exists', value: false }, {}, true],
        [{ field: 'score', op: 'lt', value: 1 }, {}, true], // 0 until scoring exists
        [{ field: 'session.age', op: 'gt', value: 5 }, {}, false],
    ];
    for (const [cond, req, expected] of cases) {
        const { run } = engine([rule({ when: { all: [cond] } })]);
        const r = run(req);
        assert.equal(Boolean(r.decision), expected, JSON.stringify(cond));
    }
});

test('all and any combine; host scope limits a rule', () => {
    const { run } = engine([
        rule({
            scope: { hosts: ['*.shop.test'] },
            when: { all: [{ field: 'method', op: 'eq', value: 'POST' }], any: [{ field: 'path', op: 'eq', value: '/a' }, { field: 'path', op: 'eq', value: '/b' }] },
        }),
    ]);
    assert.ok(run({ host: 'eu.shop.test', method: 'POST', url: '/b' }).decision);
    assert.equal(run({ host: 'eu.shop.test', method: 'GET', url: '/b' }).decision, null);
    assert.equal(run({ host: 'eu.shop.test', method: 'POST', url: '/c' }).decision, null);
    assert.equal(run({ host: 'other.test', method: 'POST', url: '/b' }).decision, null);
});

test('actions: block, drop, redirect, tag, set_header, route, log, allow', () => {
    const when = { all: [{ field: 'path', op: 'eq', value: '/x' }] };
    const one = (action, extra = {}) => engine([rule({ when, action, ...extra })], { routes: { 'b.test': route({ port: 4000 }), 'm.test': route({ maintenance: true }) } });
    assert.deepEqual(one({ type: 'block', status: 451, message: 'region' }).run({ url: '/x' }).decision, { action: 'reject', status: 451, reason: 'rule.blocked', rule: 'r1', textKey: 'proxy.ruleMessages.region' });
    assert.equal(one({ type: 'drop' }).run({ url: '/x' }).decision.action, 'drop');
    assert.deepEqual(one({ type: 'redirect', status: 301, location: '/new' }).run({ url: '/x' }).decision, { action: 'redirect', status: 301, location: '/new', reason: 'rule.redirect', rule: 'r1' });
    const tagged = one({ type: 'tag', tag: 'suspect' }).run({ url: '/x' });
    assert.equal(tagged.decision, null);
    assert.deepEqual(tagged.ctx.tags, ['suspect']);
    const hdr = one({ type: 'set_header', target: 'request', name: 'X-Team', value: 'blue' }).run({ url: '/x' });
    assert.equal(hdr.ctx.requestHeaderOverrides.get('x-team'), 'blue');
    assert.equal(one({ type: 'set_header', target: 'response', name: 'x-r', value: '1' }).run({ url: '/x' }).ctx.ruleResponseHeaders.get('x-r'), '1');
    assert.equal(one({ type: 'route', to: 'b.test' }).run({ url: '/x' }).ctx.routeOverride.port, 4000);
    const missing = one({ type: 'route', to: 'gone.test' }).run({ url: '/x' });
    assert.equal(missing.ctx.routeOverride, undefined);
    assert.equal(missing.trace[0].result, 'skip');
    assert.equal(one({ type: 'route', to: 'm.test' }).run({ url: '/x' }).ctx.routeOverride, undefined);
    const lg = one({ type: 'log' });
    lg.run({ url: '/x' });
    assert.deepEqual(lg.logged, ['r1']);
    assert.equal(one({ type: 'allow' }).run({ url: '/x' }).decision, null);
});

test('priority order, allow short-circuits, stopOnMatch stops non-terminal rules', () => {
    const when = { all: [{ field: 'path', op: 'startsWith', value: '/' }] };
    const blockLate = rule({ id: 'block', priority: 20, when });
    const allowEarly = rule({ id: 'allow', priority: 10, when, action: { type: 'allow' } });
    assert.equal(engine([blockLate, allowEarly]).run().decision, null);
    assert.equal(engine([blockLate, { ...allowEarly, priority: 30 }]).run().decision.rule, 'block');
    const tagA = rule({ id: 'a', priority: 1, when, action: { type: 'tag', tag: 'a' } });
    const tagB = rule({ id: 'b', priority: 2, when, action: { type: 'tag', tag: 'b' } });
    assert.deepEqual(engine([tagA, tagB]).run().ctx.tags, ['a', 'b']);
    assert.deepEqual(engine([{ ...tagA, stopOnMatch: true }, tagB]).run().ctx.tags, ['a']);
    assert.deepEqual(
        engine([tagB, tagA]).run().trace.map((s) => s.detail),
        ['a', 'b']
    );
});

test('monitor mode records the match but changes nothing; disabled rules do not run', () => {
    const m = engine([rule({ mode: 'monitor' })]);
    const r = m.run({ url: '/admin' });
    assert.equal(r.decision, null);
    assert.deepEqual(r.trace, [{ check: 'rule', result: 'monitor', detail: 'r1' }]);
    assert.deepEqual(r.matched, [{ id: 'r1', mode: 'monitor', action: 'block' }]);
    assert.equal(m.e.hits('r1').h1, 1);
    const off = engine([rule({ enabled: false })]);
    assert.equal(off.run({ url: '/admin' }).decision, null);
    assert.equal(off.e.hits('r1').h1, 0);
});

test('rate_limit action and the rate.<window> field use the injected clock', () => {
    const rl = engine([rule({ when: { all: [{ field: 'path', op: 'eq', value: '/login' }] }, action: { type: 'rate_limit', key: 'ip', limit: 3, window: 10 } })]);
    for (let i = 0; i < 3; i++) assert.equal(rl.run({ url: '/login' }).decision, null);
    assert.deepEqual(rl.run({ url: '/login' }).decision, { action: 'reject', status: 429, reason: 'rule.rateLimit', rule: 'r1' });
    assert.equal(rl.run({ url: '/login', ip: '203.0.113.9' }).decision, null); // another client
    rl.advance(11000);
    assert.equal(rl.run({ url: '/login' }).decision, null); // window over
    // dry runs never count
    for (let i = 0; i < 10; i++) rl.run({ url: '/login', ip: '203.0.113.50' }, { dryRun: true });
    assert.equal(rl.run({ url: '/login', ip: '203.0.113.50' }).decision, null);

    const rate = engine([rule({ when: { all: [{ field: 'rate.10s', op: 'gt', value: 5 }] } })]);
    for (let i = 0; i < 5; i++) assert.equal(rate.run().decision, null);
    assert.ok(rate.run().decision);
    rate.advance(25000);
    assert.equal(rate.run().decision, null);
});

test('rate windows and hit counters roll over and stay bounded', () => {
    let t = 0;
    const rw = createRateWindows({ now: () => t, maxKeys: 10 });
    for (let i = 0; i < 4; i++) rw.hit('198.51.100.1');
    t += 30000;
    rw.hit('198.51.100.1');
    assert.equal(rw.count('198.51.100.1', 10), 1);
    assert.equal(rw.count('198.51.100.1', 60), 5);
    t += 400000;
    assert.equal(rw.count('198.51.100.1', 300), 0);
    for (let i = 0; i < 50; i++) rw.hit(`10.0.0.${i}`);
    assert.ok(rw.size() <= 10);
    rw.sweep();
    const hc = createHitCounters({ now: () => t });
    hc.hit('a');
    hc.hit('a');
    t += 2 * 3600000;
    hc.hit('a');
    assert.deepEqual(hc.get('a'), { h1: 1, h24: 3 });
    t += 30 * 3600000;
    assert.deepEqual(hc.get('a'), { h1: 0, h24: 0 });
});

test('store: versions, diff summary, reorder with built-ins, rollback, limits, bad file', () => {
    const dir = makeDataDir();
    let t = Date.parse('2026-01-01T00:00:00Z');
    const mk = () =>
        createRuleStore({ file: path.join(dir, 'rules.json'), historyFile: path.join(dir, 'rules-history.json'), log: createLogger({ silent: true }), validateOptions: () => OPTS, now: () => t, maxRules: 3 });
    const store = mk();
    store.create(rule({ id: 'a' }), 'admin@127.0.0.1');
    t += 1000;
    store.create(rule({ id: 'b' }), 'admin@127.0.0.1');
    assert.throws(() => store.create(rule({ id: 'a' }), 'x'), (e) => e.code === 'rule.id.duplicate');
    assert.throws(() => store.update('zz', rule(), 'x'), (e) => e.code === 'rule.notFound');
    assert.throws(() => store.create({ id: 'c', name: 'bad' }, 'x'), (e) => e.code === 'rule.when');
    store.update('a', rule({ id: 'a', name: 'Renamed' }), 'admin@127.0.0.1');
    assert.equal(store.get().version, 3);
    assert.deepEqual(store.versions()[0].summary.changed, ['a']);
    assert.equal(store.versions()[0].author, 'admin@127.0.0.1');

    const ids = ['b', 'builtin:waf', 'a', 'builtin:honeypot', 'builtin:method', 'builtin:user-agent', 'builtin:bots', 'builtin:country'];
    store.reorder(ids, 'x');
    assert.equal(store.get().rules.find((r) => r.id === 'b').priority, 10);
    assert.equal(store.get().builtinPriority['builtin:waf'], 20);
    assert.throws(() => store.reorder(['a'], 'x'), (e) => e.code === 'rule.order');

    store.remove('b', 'x');
    assert.equal(store.get().rules.length, 1);
    store.rollback(2, 'admin@127.0.0.1');
    assert.deepEqual(store.get().rules.map((r) => r.id), ['a', 'b']);
    assert.equal(store.get().rules[0].name, 'Test');
    assert.throws(() => store.rollback(999, 'x'), (e) => e.code === 'rule.version.notFound');
    store.create(rule({ id: 'c' }), 'x');
    assert.throws(() => store.create(rule({ id: 'd' }), 'x'), (e) => e.code === 'rule.set.tooMany');

    // A fresh store reads the same state back; a broken file keeps the old set.
    const again = mk();
    assert.equal(again.load(), true);
    assert.equal(again.get().version, store.get().version);
    fs.writeFileSync(path.join(dir, 'rules.json'), JSON.stringify({ version: 99, rules: [{ id: 'evil', name: 'x', when: { all: [{ field: 'path', op: 'regex', value: '(a+)+$' }] }, action: { type: 'allow' } }] }));
    assert.equal(again.load(), false);
    assert.equal(again.get().version, store.get().version);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('history keeps the last 50 versions', () => {
    const dir = makeDataDir();
    const store = createRuleStore({ file: path.join(dir, 'rules.json'), historyFile: path.join(dir, 'rules-history.json'), log: createLogger({ silent: true }), validateOptions: () => OPTS });
    store.create(rule({ id: 'a' }), 'x');
    for (let i = 0; i < 60; i++) store.toggle('a', i % 2 === 0, 'x');
    assert.equal(store.versions().length, 50);
    assert.equal(store.version(1), null);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('path rules see the canonical path: slashes, dot segments, encodings, backslashes', () => {
    const { normalizePath } = require('../src/rules/engine');
    for (const p of ['/admin', '//admin', '/./admin', '/x/../admin', '/%61dmin', '/%2e/admin', '/x/%2e%2e/admin', String.fromCharCode(92) + 'admin', '/a/../../admin']) {
        assert.equal(normalizePath(p), '/admin', p);
    }
    assert.equal(normalizePath('/a/b/'), '/a/b/');
    assert.equal(normalizePath('/a//b/./c/'), '/a/b/c/');
    const { run } = engine([rule()]);
    assert.equal(normalizePath('/%zz'), '/%zz');
    // One malformed sequence must not switch decoding off for the rest.
    assert.equal(normalizePath('/%61dmin/%zz'), '/admin/%zz');
    assert.equal(normalizePath('/x%2f..%2f%61dmin%'), '/admin%');
    assert.equal(normalizePath('/%ff%61dmin'), '/ÿadmin');
    assert.ok(run({ url: '/%61dmin?x=%zz' }).decision);
    const q = engine([rule({ when: { all: [{ field: 'query.next', op: 'contains', value: 'evil.example' }] } })]);
    assert.ok(q.run({ url: '/?next=https://%65vil.example/%zz' }).decision);
    assert.ok(q.run({ url: '/?a=%&next=evil.example' }).decision);
    assert.equal(normalizePath('/'), '/');
    for (const url of ['//admin/users', '/./admin', '/public/../admin', '/%61dmin']) assert.ok(run({ url }).decision, url);
    assert.equal(run({ url: '/administrator/..' }).decision, null);
});
