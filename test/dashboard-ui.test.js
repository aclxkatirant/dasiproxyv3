'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startApp, request } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'dashboard.html'), 'utf8');
const js = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.js'), 'utf8');

test('dashboard.html has no inline styles, scripts, event handlers or third-party URLs', () => {
    assert.doesNotMatch(html, /\sstyle\s*=/i, 'inline style attribute');
    assert.doesNotMatch(html, /<style[\s>]/i, 'inline style block');
    assert.doesNotMatch(html, /https?:\/\/(?!www\.w3\.org)/i, 'third-party URL');
    assert.match(html, /<html lang="tr"/);
    const scripts = html.match(/<script\b[^>]*>/gi) || [];
    for (const tag of scripts) assert.match(tag, /\ssrc="\/assets\//, `inline script: ${tag}`);
    assert.doesNotMatch(html, /<script\b[^>]*>[^<\s]/i, 'script tag with inline body');
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'inline event handler attribute');
    assert.doesNotMatch(html, /javascript:/i);
});

test('dashboard.js never writes HTML strings into the DOM', () => {
    for (const sink of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function']) {
        assert.equal(js.includes(sink), false, `forbidden sink in dashboard.js: ${sink}`);
    }
});

test('no CSS text-transform on Turkish UI text', () => {
    const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8');
    assert.doesNotMatch(css, /text-transform\s*:\s*(lowercase|uppercase)/);
});

test('every ui.* key used by dashboard.js exists in tr.json', () => {
    const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
    const keys = new Set([...js.matchAll(/t\('(ui\.[a-zA-Z.]+)'/g)].map((m) => m[1]));
    assert.ok(keys.size > 20);
    for (const key of keys) {
        const v = key.split('.').reduce((n, k) => (n ? n[k] : undefined), dict);
        assert.equal(typeof v, 'string', `missing locale key ${key}`);
    }
});

let ctx;
before(async () => {
    ctx = await startApp();
});
after(async () => ctx.close());

test('the page is served with a strict script CSP and security headers', async () => {
    const res = await request(ctx.ports.dashboard, { path: '/' });
    assert.equal(res.status, 200);
    const csp = res.headers['content-security-policy'];
    const scriptSrc = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith('script-src'));
    assert.equal(scriptSrc, "script-src 'self'");
    const styleSrc = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith('style-src'));
    assert.equal(styleSrc, "style-src 'self'");
    // Only images may come from elsewhere (a user's own profile picture link,
    // https only); scripts, styles and connections stay same-origin.
    const directives = csp.split(';').map((s) => s.trim());
    assert.equal(directives.find((s) => s.startsWith('img-src')), "img-src 'self' https:");
    for (const d of directives.filter((s) => !s.startsWith('img-src'))) assert.doesNotMatch(d, /https?:/, `no third-party origins in ${d}`);
    assert.doesNotMatch(csp, /http:/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
});

test('static assets are served; anything else is 404', async () => {
    for (const p of ['/assets/dashboard.js', '/assets/dashboard.css', '/assets/tr.json', '/assets/icon.svg']) {
        assert.equal((await request(ctx.ports.dashboard, { path: p })).status, 200, p);
    }
    for (const p of ['/assets/../config.json', '/config.json', '/secrets.json', '/classic', '/assets/x.js']) {
        assert.equal((await request(ctx.ports.dashboard, { path: p })).status, 404, p);
    }
});

// Found by scripts/ui-smoke.mjs in a real browser (v3.2 V0).
test('layers: the focus trap ignores SVG <use href> and never focuses a disabled control', () => {
    assert.doesNotMatch(js, /querySelectorAll\('button, \[href\]/, 'a bare [href] also matches <use href="#icon">, which breaks the Tab wrap');
    assert.match(js, /querySelectorAll\('button, a\[href\], input/);
    assert.match(js, /input:not\(\[disabled\]\), select:not\(\[disabled\]\)/);
});

test('status page: a long title without spaces wraps instead of widening the page', () => {
    const { createStatusPage } = require('../src/status/page');
    const { normalizeHost } = require('../src/config/vhosts');
    const p = createStatusPage({ getConfig: () => ({ statusPage: { enabled: true, host: 'status.test', title: 'x'.repeat(80), routes: [] } }), stateOf: () => 'up', normalizeHost, now: () => 0 });
    let body = '';
    p.handle({ method: 'GET', url: '/' }, { writeHead() {}, end: (b) => (body = String(b)) });
    assert.match(body, /h1\{[^}]*overflow-wrap:anywhere/);
});

// v3.3 domains page: the grouping of routes into domains and subdomains.
test('domains page: routes are grouped under their nearest listed parent domain', () => {
    const vm = require('node:vm');
    const slice = (from, to) => js.slice(js.indexOf(from), js.indexOf(to));
    const src = slice('    function routeInfo(', '    function hostStats(') + slice('    function groupDomains(', '    function domainGroup(');
    const groupDomains = vm.runInNewContext(`${src}; groupDomains`);
    const groups = groupDomains({
        'shop.test': { port: 3000, catchAll: true },
        'www.shop.test': '3001',
        'eu.api.shop.test': 'maintenance',
        'api.other.test': '4000',
        'x.api.other.test': '4001',
        'notshop.test': '5000',
    });
    const view = JSON.parse(JSON.stringify(groups.map((g) => [g.base.domain, g.subs.map((r) => r.domain)])));
    assert.deepEqual(view, [
        ['api.other.test', ['x.api.other.test']],
        ['notshop.test', []],
        ['shop.test', ['eu.api.shop.test', 'www.shop.test']],
    ]);
    assert.equal(groups[2].base.options.catchAll, true);
    assert.equal(groups[2].subs[0].maintenance, true);
});

test('domains page: adding a subdomain types only the prefix; catch-all goes through the upstreams endpoint', () => {
    const dialog = js.slice(js.indexOf('    function routeDialog('), js.indexOf('    // --------------------------------------------------- decision drawer'));
    assert.match(dialog, /host = `\$\{host\}\.\$\{parent\}`/);
    assert.match(dialog, /\/api\/v1\/routes\/upstreams', \{ domain: host, catchAll: catchAll\.checked \? true : null \}/);
});

// The audit log is paged in the browser: 5/10/15/25/50 rows per page, the
// choice kept in localStorage (an unknown stored value falls back to 10).
test('audit log paging: page window and rows-per-page choices', () => {
    const vm = require('vm');
    const fnSrc = js.match(/^ {4}function pageWindow\(total, page, size\) \{[\s\S]*?^ {4}\}$/m);
    assert.ok(fnSrc, 'pageWindow not found');
    const pageWindow = vm.runInNewContext(`(${fnSrc[0].trim()})`);
    assert.deepEqual({ ...pageWindow(23, 1, 10) }, { page: 1, pages: 3, start: 0, end: 10 });
    assert.deepEqual({ ...pageWindow(23, 3, 10) }, { page: 3, pages: 3, start: 20, end: 23 });
    // Out of range pages are clamped (e.g. after a larger page size).
    assert.deepEqual({ ...pageWindow(23, 9, 10) }, { page: 3, pages: 3, start: 20, end: 23 });
    assert.deepEqual({ ...pageWindow(23, 0, 5) }, { page: 1, pages: 5, start: 0, end: 5 });
    assert.deepEqual({ ...pageWindow(0, 1, 15) }, { page: 1, pages: 1, start: 0, end: 0 });
    assert.match(js, /const AUDIT_PAGE_SIZES = \[5, 10, 15, 25, 50\];/);
    assert.match(js, /return AUDIT_PAGE_SIZES\.includes\(n\) \? n : AUDIT_PAGE_SIZE_DEFAULT;/);
    assert.match(js, /api\('GET', '\/api\/audit\?limit=500'\)/);
    const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
    assert.equal(dict.ui.audit.rows.replace('{{n}}', 15), '15 satır');
});

// Overview: the countries card (traffic by visitor country).
test('countries card: flags from regional indicators, Turkish names with a fallback, bars from the API', () => {
    const vm = require('node:vm');
    const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
    const src = js.slice(js.indexOf('    const COUNTRY_CODE = '), js.indexOf('    // Sorted horizontal bars'));
    const tr = (key) => key.split('.').reduce((n, k) => (n ? n[k] : undefined), dict);
    const run = (intl) => vm.runInNewContext(`${src}; ({ countryFlag, countryName, COUNTRY_CODE })`, { t: tr, Intl: intl, String });
    const { countryFlag, countryName, COUNTRY_CODE } = run(Intl);
    assert.equal(countryFlag('TR'), '\u{1F1F9}\u{1F1F7}');
    assert.equal(countryFlag('DE'), '\u{1F1E9}\u{1F1EA}');
    assert.equal(countryName('DE'), 'Almanya');
    assert.equal(countryName('XX'), dict.ui.countries.unknown);
    assert.equal(countryName('T1'), dict.ui.countries.tor);
    // Without Intl.DisplayNames the code itself is shown.
    const bare = run({
        DisplayNames: function () {
            throw new Error('no ICU');
        },
    });
    assert.equal(bare.countryName('DE'), 'DE');
    assert.equal(COUNTRY_CODE.test('T1') && COUNTRY_CODE.test('TR') && !COUNTRY_CODE.test('tr') && !COUNTRY_CODE.test('TRK'), true);

    const overview = js.slice(js.indexOf('    function renderOverview('), js.indexOf('    function eventButton('));
    assert.match(overview, /api\('GET', `\/api\/metrics\/countries\?range=\$\{range\}&limit=10`\)/, 'the card follows the traffic range');
    assert.match(overview, /sectionHead\(t\('ui\.countries\.title'\)/);
    // A click only for those who may write rules; it opens the rule editor prefilled.
    assert.match(overview, /roleAtLeast\('editor'\) && !defaultMember\(\)/);
    assert.match(overview, /sessionStorage\.setItem\('ruleCountry', code\)/);
    const rules = js.slice(js.indexOf('    function renderRules('), js.indexOf('    // ====================================================== multi-user mode'));
    assert.match(rules, /sessionStorageGet\('ruleCountry'\)/);
    assert.match(rules, /COUNTRY_CODE\.test\(country\)/);
    assert.match(rules, /when: \{ all: \[\{ field: 'country', op: 'eq', value: country \}\] \}/);
    // Bars and colours come from the theme tokens (both themes).
    const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8');
    const block = css.slice(css.indexOf('.countries {'), css.indexOf('.countries + p {'));
    assert.ok(block.length > 100);
    assert.doesNotMatch(block, /#[0-9a-f]{3,8}\b|rgba?\(/i, 'hard-coded colour in the countries card');
    assert.match(block, /\.country__fill \{[^}]*var\(--brand-1\)/);
    assert.match(block, /\.country__blocked \{[^}]*var\(--status-warn\)/);
});
