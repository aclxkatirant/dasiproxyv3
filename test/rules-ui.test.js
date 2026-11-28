'use strict';

// Kural Motoru page: the pure form helpers (public/rules-form.js) run here
// under node:test, plus static checks that the page, its strings and its
// accessibility hooks exist. No browser and no DOM library.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const RF = require('../public/rules-form');
const { validateRule, fieldInfo } = require('../src/rules/schema');
const { startApp, request } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const js = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.js'), 'utf8');
const html = fs.readFileSync(path.join(ROOT, 'dashboard.html'), 'utf8');
const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8');
const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
const OPTS = { messageKeys: Object.keys(dict.proxy.ruleMessages), normalizeHost: (h) => h };
const key = (code) => String(code).replace(/\./g, '_');

test('editor field table matches the server schema (fields and operators)', () => {
    for (const f of RF.FIELDS) {
        const field = f.named ? `${f.kind}.x-name` : f.kind;
        const info = fieldInfo(field);
        assert.ok(info, field);
        assert.deepEqual([...f.ops].sort(), [...info.ops].sort(), field);
    }
});

test('form state converts to a rule the server accepts, and back', () => {
    const s = RF.emptyState();
    Object.assign(s, { id: 'pay', name: 'Odeme korumasi', mode: 'enforce', priority: '50', hosts: 'shop.test, *.shop.test', stopOnMatch: true });
    s.all = [
        { kind: 'path', name: '', op: 'startsWith', value: '/pay' },
        { kind: 'method', name: '', op: 'in', value: 'POST, PUT' },
        { kind: 'header', name: 'X-Api-Key', op: 'exists', value: 'false' },
        { kind: 'ip', name: '', op: 'cidr', value: '10.0.0.0/8, 192.168.0.0/16' },
        { kind: 'rate.1m', name: '', op: 'gt', value: '30' },
    ];
    s.any = [{ kind: 'country', name: '', op: 'in', value: 'tr,de' }, { kind: 'query', name: 'debug', op: 'eq', value: '1' }];
    s.action = { ...s.action, type: 'rate_limit', key: 'ip+path', limit: '5', window: '60' };
    const rule = RF.toRule(s);
    assert.deepEqual(rule.action, { type: 'rate_limit', key: 'ip+path', limit: 5, window: 60 });
    assert.deepEqual(rule.when.all[1].value, ['POST', 'PUT']);
    assert.equal(rule.when.all[2].field, 'header.X-Api-Key');
    assert.equal(rule.when.all[2].value, false);
    assert.equal(rule.when.all[4].value, 30);
    const clean = validateRule({ ...rule, when: { ...rule.when, all: rule.when.all.map((c) => (c.field.startsWith('header.') ? { ...c, field: c.field.toLowerCase() } : c)) } }, OPTS);
    assert.equal(clean.priority, 50);
    // Back to the form and out again gives the same rule.
    assert.deepEqual(RF.toRule(RF.toState(clean)), clean);
});

test('every action type produces only its own parameters and validates', () => {
    const cases = {
        block: { status: '451', message: 'region' },
        allow: {},
        drop: {},
        log: {},
        tag: { tag: ' suspect ' },
        redirect: { status: '301', location: ' /new ' },
        set_header: { target: 'request', name: ' X-Team ', value: 'blue' },
        route: { to: 'b.test' },
        rate_limit: { key: 'ip', limit: '10', window: '30' },
    };
    assert.deepEqual(Object.keys(cases).sort(), [...RF.ACTIONS].sort());
    for (const [type, params] of Object.entries(cases)) {
        const s = RF.emptyState();
        Object.assign(s, { id: 'r', name: 'R' });
        s.action = { ...s.action, ...params, type };
        const clean = validateRule(RF.toRule(s), OPTS);
        assert.equal(clean.action.type, type);
        assert.ok(Object.keys(RF.toRule(s).action).length <= 4, type);
    }
});

test('ids from names, ordering helpers and version diffs', () => {
    assert.equal(RF.slug('  Ödeme Sayfası: Şüpheli İstekler!  '), 'odeme-sayfasi-supheli-istekler');
    assert.equal(RF.slug('***'), 'kural');
    assert.equal(RF.uniqueId('a', ['a', 'a-2']), 'a-3');
    const view = { builtins: [{ id: 'builtin:waf', priority: 200 }, { id: 'builtin:honeypot', priority: 100 }], rules: [{ id: 'mine', priority: 150 }, { id: 'late', priority: 1000 }] };
    const order = RF.mergedList(view).map((i) => i.id);
    assert.deepEqual(order, ['builtin:honeypot', 'mine', 'builtin:waf', 'late']);
    assert.deepEqual(RF.move(order, 'mine', -1), ['mine', 'builtin:honeypot', 'builtin:waf', 'late']);
    assert.deepEqual(RF.move(order, 'mine', -5), ['mine', 'builtin:honeypot', 'builtin:waf', 'late']); // clamped
    assert.deepEqual(RF.move(order, 'late', 1), order);
    assert.deepEqual(RF.move(order, 'nope', 1), order);
    assert.deepEqual(RF.dropBefore(order, 'late', 'mine'), ['builtin:honeypot', 'late', 'mine', 'builtin:waf']);
    assert.deepEqual(RF.dropBefore(order, 'mine', null), ['builtin:honeypot', 'builtin:waf', 'late', 'mine']);
    assert.deepEqual(RF.dropBefore(order, 'mine', 'mine'), order);
    const a = [{ id: 'x', name: 'X', mode: 'monitor' }, { id: 'gone', name: 'G' }];
    const b = [{ id: 'x', name: 'X', mode: 'enforce' }, { id: 'new', name: 'N' }];
    assert.deepEqual(RF.diffRules(a, b).map((d) => `${d.change}:${d.id}:${(d.fields || []).join('+')}`), ['changed:x:mode', 'added:new:', 'removed:gone:']);
});

test('Turkish text exists for every field, operator, action, built-in pack and error code', () => {
    const ui = dict.ui;
    for (const f of RF.FIELDS) assert.equal(typeof ui.ruleFields[key(f.kind)], 'string', f.kind);
    for (const op of new Set(RF.FIELDS.flatMap((f) => f.ops))) assert.equal(typeof ui.ruleOps[op], 'string', op);
    for (const a of RF.ACTIONS) {
        assert.equal(typeof ui.ruleActions[a], 'string', a);
        assert.equal(typeof ui.ruleActionHelp[a], 'string', a);
    }
    for (const check of ['honeypot', 'waf', 'method', 'userAgent', 'bot', 'country']) assert.equal(typeof ui.rules.builtin[check], 'string', check);
    // Every error code the schema and the store can raise has a message.
    const src = fs.readFileSync(path.join(ROOT, 'src', 'rules', 'schema.js'), 'utf8') + fs.readFileSync(path.join(ROOT, 'src', 'rules', 'store.js'), 'utf8');
    const codes = new Set([...src.matchAll(/RuleError\('(rule\.[a-zA-Z.]+)'/g)].map((m) => m[1]));
    const handledElsewhere = new Set(['rule.notFound', 'rule.version.notFound', 'rule.object', 'rule.set', 'rule.builtin', 'rule.boolean', 'rule.condition']);
    assert.ok(codes.size > 25);
    for (const code of codes) if (!handledElsewhere.has(code)) assert.equal(typeof ui.ruleErrors[key(code)], 'string', code);
    for (const r of ['rule_blocked', 'rule_rateLimit', 'rule_dropped', 'rule_redirect', 'country_blocked']) assert.equal(typeof ui.reasons[r], 'string', r);
});

test('the page is wired: nav entry, script, icons, drag and keyboard reorder, ARIA', () => {
    assert.match(js, /\{ id: 'rules', icon: 'rules', render: renderRules \}/);
    assert.match(html, /<script src="\/assets\/rules-form\.js" defer><\/script>/);
    for (const id of ['i-rules', 'i-grip']) assert.ok(html.includes(`id="${id}"`), id);
    const page = js.slice(js.indexOf('function renderRules('), js.indexOf('// ============================================================ shell'));
    assert.ok(page.length > 5000);
    for (const need of ["draggable: 'true'", "'dragstart'", "'drop'", 'RF.move(order, it.id, -1)', 'RF.move(order, it.id, 1)', "role: 'switch'", "'aria-modal': 'true'", "'aria-expanded'", "'aria-live': 'polite'", "role: 'alert'"]) {
        assert.ok(page.includes(need), need);
    }
    // Every icon-only button in the page has an accessible name.
    const iconButtons = page.match(/h\('(?:button|a)', \{ class: 'icon-btn[^}]*\}/g) || [];
    assert.ok(iconButtons.length >= 8);
    for (const b of iconButtons) assert.ok(b.includes("'aria-label'"), b);
    assert.match(css, /\.rule-item\.is-target/);
    assert.match(css, /\.drawer--wide/);
    // The decision drawer links to the rule that decided.
    assert.match(js, /sessionStorage\.setItem\('openRule', d\.rule\)/);
});

test('rules-form.js is served as a static asset', async () => {
    const ctx = await startApp();
    try {
        const res = await request(ctx.ports.dashboard, { path: '/assets/rules-form.js' });
        assert.equal(res.status, 200);
        assert.match(res.headers['content-type'], /javascript/);
    } finally {
        await ctx.close();
    }
});
