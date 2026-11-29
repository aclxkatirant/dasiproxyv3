#!/usr/bin/env node
// Dashboard smoke test in a real headless browser. Zero dependencies: it
// talks to the DevTools protocol through Node's built-in WebSocket.
//
//   node scripts/ui-smoke.mjs [--shots DIR] [--widths 360,768] [--pages rules,certs] [--layout-only]
//
// It starts a throwaway dasiiproxy on random ports with seeded data (routes,
// rules, bans, tokens, a status page; several values are XSS probe strings),
// then for every dashboard page and width checks:
//   - no horizontal overflow, with and without an open dialog
//   - no console errors, uncaught exceptions or CSP violations
//   - probe strings never execute and never become elements
//   - every dialog and drawer takes focus, traps Tab and closes on Escape
//   - clickable things are reachable by keyboard
//   - layout (see LAYOUT): no dead strip right of the content, header
//     actions on one row, card grids without a dangling half-width card,
//     gaps from the spacing scale, aligned controls in form grids
// It also walks the first-run wizard, opens the public status page, and
// goes through multi-user mode, including an extra editor of the default
// workspace (--pages multiuser runs only that part).
// BROWSER=<path> picks the browser. Without a Chromium-based browser the
// script prints a message and exits 0 (skipped).

import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const helpers = require(path.join(ROOT, 'test', 'helpers.js'));

const args = process.argv.slice(2);
const argOf = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : null);
const SHOTS = argOf('--shots');
const WIDTHS = (argOf('--widths') || '360,768,1280,1440,1920,2560').split(',').map(Number);
// --layout-only: skip pressing every button (faster layout iterations).
const LAYOUT_ONLY = args.includes('--layout-only');
const ONLY = argOf('--pages') ? argOf('--pages').split(',') : null;
const PAGES = ['overview', 'routes', 'security', 'rules', 'sessions', 'bans', 'logs', 'integrations', 'certs', 'settings', 'audit'];
const INTERACT_WIDTHS = new Set(LAYOUT_ONLY ? [] : [360, 1280]);
const PROBE = '<img src=x onerror="window.__xss=1">\'"><script>window.__xss=1</script>';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findBrowser() {
    const env = process.env.BROWSER;
    if (env && fs.existsSync(env)) return env;
    const pf = [process.env['PROGRAMFILES(X86)'], process.env.PROGRAMFILES, process.env.LOCALAPPDATA].filter(Boolean);
    const candidates = [
        ...pf.flatMap((d) => [path.join(d, 'Microsoft', 'Edge', 'Application', 'msedge.exe'), path.join(d, 'Google', 'Chrome', 'Application', 'chrome.exe')]),
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
        '/usr/bin/google-chrome',
        '/usr/bin/google-chrome-stable',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser',
        '/usr/bin/microsoft-edge',
        '/snap/bin/chromium',
    ];
    return candidates.find((c) => fs.existsSync(c)) || null;
}

// ------------------------------------------------------------------ CDP
async function launch(exe) {
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-ui-smoke-'));
    const child = spawn(exe, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-extensions', '--host-resolver-rules=MAP *.test 127.0.0.1', 'about:blank'], { stdio: 'ignore' });
    const portFile = path.join(profile, 'DevToolsActivePort');
    let lines = null;
    for (let i = 0; i < 150 && !lines; i++) {
        await sleep(100);
        try {
            const text = fs.readFileSync(portFile, 'utf8').trim().split('\n');
            if (text.length >= 2) lines = text;
        } catch {
            // not there yet
        }
    }
    if (!lines) {
        child.kill();
        throw new Error('browser did not open a DevTools port');
    }
    const ws = new WebSocket(`ws://127.0.0.1:${lines[0].trim()}${lines[1].trim()}`);
    await new Promise((resolve, reject) => {
        ws.addEventListener('open', resolve, { once: true });
        ws.addEventListener('error', () => reject(new Error('DevTools connection failed')), { once: true });
    });
    let nextId = 1;
    const pending = new Map();
    const listeners = new Set();
    ws.addEventListener('message', (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.id && pending.has(msg.id)) {
            const { resolve, reject } = pending.get(msg.id);
            pending.delete(msg.id);
            if (msg.error) reject(new Error(`${msg.error.message}`));
            else resolve(msg.result);
        } else if (msg.method) for (const fn of listeners) fn(msg);
    });
    const send = (method, params = {}, sessionId) =>
        new Promise((resolve, reject) => {
            const id = nextId++;
            pending.set(id, { resolve, reject });
            ws.send(JSON.stringify(sessionId ? { id, method, params, sessionId } : { id, method, params }));
        });
    async function close() {
        try {
            await send('Browser.close');
        } catch {
            // already gone
        }
        ws.close();
        child.kill();
        for (let i = 0; i < 20; i++) {
            try {
                fs.rmSync(profile, { recursive: true, force: true });
                break;
            } catch {
                await sleep(150); // the browser releases its profile slowly on Windows
            }
        }
    }
    return { send, listeners, close };
}

// isolated: a tab with its own cookies (another signed-in user).
async function openTab(browser, extraHeaders, { isolated = false } = {}) {
    const context = isolated ? (await browser.send('Target.createBrowserContext')).browserContextId : undefined;
    const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank', ...(context ? { browserContextId: context } : {}) });
    const { sessionId } = await browser.send('Target.attachToTarget', { targetId, flatten: true });
    const send = (method, params) => browser.send(method, params, sessionId);
    const errors = [];
    browser.listeners.add((msg) => {
        if (msg.sessionId !== sessionId) return;
        const p = msg.params;
        // A 4xx from the admin API is an answer (the walk presses buttons with
        // empty forms), not a defect; everything else logged as an error is.
        if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${(p.exceptionDetails.exception && p.exceptionDetails.exception.description) || p.exceptionDetails.text}`);
        else if (msg.method === 'Runtime.consoleAPICalled' && p.type === 'error') errors.push(`console.error: ${p.args.map((a) => a.value || a.description || '').join(' ')}`);
        else if (msg.method === 'Log.entryAdded' && p.entry.level === 'error' && !(p.entry.source === 'network' && /status of 4\d\d/.test(p.entry.text) && (p.entry.url || '').includes('/api/'))) errors.push(`${p.entry.source}: ${p.entry.text}${p.entry.url ? ` (${p.entry.url})` : ''}`);
    });
    await send('Page.enable');
    await send('Runtime.enable');
    await send('Log.enable');
    if (extraHeaders) {
        await send('Network.enable');
        await send('Network.setExtraHTTPHeaders', { headers: extraHeaders });
    }
    async function evaluate(expression) {
        const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
        if (r.exceptionDetails) throw new Error(`evaluate failed: ${(r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text}`);
        return r.result.value;
    }
    // Sets the value of the element matched by a fixed selector. The value
    // travels as a protocol argument, never as part of evaluated code.
    async function setValue(selector, index, value) {
        const { result } = await send('Runtime.evaluate', { expression: 'document' });
        await send('Runtime.callFunctionOn', {
            objectId: result.objectId,
            functionDeclaration: 'function (selector, index, value) { this.querySelectorAll(selector)[index].value = value; }',
            arguments: [{ value: selector }, { value: index }, { value }],
        });
    }
    async function waitFor(expression, what, ms = 8000) {
        const end = Date.now() + ms;
        while (Date.now() < end) {
            if (await evaluate(expression)) return true;
            await sleep(50);
        }
        // Say where the page is stuck: it usually explains the timeout.
        const where = await evaluate(`(() => { const sk = document.querySelector('#page .skeleton'); const err = document.querySelector('#page .state-error, #login-error'); return location.hash + ' | skeleton in: ' + (sk ? (sk.parentElement.className || sk.parentElement.id || sk.parentElement.tagName) : 'none') + ' | message: ' + (err ? err.textContent.slice(0, 120) : 'none') + ' | login: ' + !document.getElementById('login-view').hidden; })()`).catch(() => 'unknown');
        throw new Error(`timed out waiting for ${what} (${where}; last errors: ${errors.slice(-3).join(' ; ') || 'none'})`);
    }
    const key = async (name, code, keyCode) => {
        const base = { key: name, code, windowsVirtualKeyCode: keyCode, nativeVirtualKeyCode: keyCode };
        await send('Input.dispatchKeyEvent', { type: 'keyDown', ...base });
        await send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
    };
    return {
        send,
        evaluate,
        setValue,
        waitFor,
        errors,
        tab: () => key('Tab', 'Tab', 9),
        escape: () => key('Escape', 'Escape', 27),
        size: (width) => send('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false }),
        goto: (url) => send('Page.navigate', { url }),
        async shot(name) {
            if (!SHOTS) return;
            fs.mkdirSync(SHOTS, { recursive: true });
            const { data } = await send('Page.captureScreenshot', { format: 'png' });
            fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(data, 'base64'));
        },
    };
}

// ------------------------------------------------- in-page measurements
// Elements that stick out of the viewport without a scrollable ancestor.
const OVERFLOW = `(() => {
    const vw = document.documentElement.clientWidth;
    const out = [];
    if (document.documentElement.scrollWidth > vw + 1) out.push('document scrollWidth ' + document.documentElement.scrollWidth + ' > ' + vw);
    const scrolls = (n) => { for (let p = n.parentElement; p; p = p.parentElement) { const s = getComputedStyle(p); if (/(auto|scroll|hidden|clip)/.test(s.overflowX)) return true; } return false; };
    for (const n of document.querySelectorAll('body *')) {
        if (out.length >= 4) break;
        if (n.closest('.sr-only, .skip-link, [hidden], [aria-hidden="true"]')) continue;
        const r = n.getBoundingClientRect();
        if (!r.width || !r.height) continue;
        if ((r.right > vw + 1 || r.left < -1) && !scrolls(n)) out.push(n.tagName.toLowerCase() + (n.className && n.className.baseVal === undefined ? '.' + String(n.className).trim().split(/\\s+/).join('.') : '') + ' spans ' + Math.round(r.left) + '..' + Math.round(r.right) + ' of ' + vw);
    }
    return out;
})()`;

// Layout assertions for the page shell (docs/ui-layout.md). Returns
// [check, detail] pairs. Numbers are CSS pixels; tolerance 2 px.
const SPACE_SCALE = [4, 8, 12, 16, 20, 24, 32, 48];
const LAYOUT = (width) => `(() => {
    const W = ${width}, TOL = 2, SCALE = ${JSON.stringify(SPACE_SCALE)};
    const out = [];
    const page = document.getElementById('page');
    const work = document.getElementById('main');
    if (!page || document.getElementById('app-view').hidden || document.querySelector('#layer .overlay')) return out;
    const px = (v) => parseFloat(v) || 0;
    const vis = (n) => { if (n.hidden || !n.getClientRects().length || !n.getBoundingClientRect().width) return false; const p = getComputedStyle(n).position; return p !== 'absolute' && p !== 'fixed'; };
    const name = (n) => n.tagName.toLowerCase() + (typeof n.className === 'string' && n.className.trim() ? '.' + n.className.trim().split(/\\s+/).join('.') : '');
    const label = (n) => { const h = n.querySelector('h1, h2, h3, legend, span'); return name(n) + (h ? ' "' + h.textContent.trim().slice(0, 24) + '"' : ''); };
    const inner = (n) => { const r = n.getBoundingClientRect(), s = getComputedStyle(n); return { left: r.left + px(s.borderLeftWidth) + px(s.paddingLeft), right: r.right - px(s.borderRightWidth) - px(s.paddingRight) }; };
    const onScale = (g) => SCALE.some((v) => Math.abs(v - g) <= 1);
    const rows = (items) => {
        const m = [];
        for (const n of items) { const r = n.getBoundingClientRect(); const row = m.find((x) => Math.abs(x.top - r.top) <= TOL); if (row) row.items.push(n); else m.push({ top: r.top, items: [n] }); }
        m.sort((a, b) => a.top - b.top);
        for (const x of m) x.items.sort((a, b) => a.getBoundingClientRect().left - b.getBoundingClientRect().left);
        return m;
    };
    // 2. No dead strip: the content and each top-level block reach the panel's inner right edge.
    if (W >= 1280) {
        const edge = inner(work).right;
        const pr = page.getBoundingClientRect().right;
        if (Math.abs(pr - edge) > TOL) out.push(['dead-strip', 'content ends at ' + Math.round(pr) + ', panel inner edge at ' + Math.round(edge)]);
        else for (const c of page.children) if (vis(c) && Math.abs(c.getBoundingClientRect().right - edge) > TOL) out.push(['dead-strip', label(c) + ' ends at ' + Math.round(c.getBoundingClientRect().right) + ', panel inner edge at ' + Math.round(edge)]);
    }
    // 3. Header actions share one row.
    if (W >= 768) for (const head of page.querySelectorAll('.page-head')) {
        const box = head.children[1];
        if (!box || !vis(box)) continue;
        const items = box.matches('.search') ? [box] : [...box.children].filter(vis);
        const mids = items.map((n) => { const r = n.getBoundingClientRect(); return (r.top + r.bottom) / 2; });
        if (mids.length > 1 && Math.max(...mids) - Math.min(...mids) > 4) out.push(['header-row', items.map(name).join(' + ') + ' are not on one row']);
    }
    // 4 + 5. Card grids: every row ends at the container edge, cards in a row
    // have one height, gaps are on the spacing scale.
    for (const grid of page.querySelectorAll('.grid-2, .stats')) {
        if (!vis(grid)) continue;
        const box = inner(grid);
        const cs = getComputedStyle(grid);
        for (const [gname, gv] of [['column', px(cs.columnGap)], ['row', px(cs.rowGap)]]) if (!onScale(gv)) out.push(['gap', name(grid) + ' ' + gname + '-gap ' + gv + 'px is not on the spacing scale']);
        const rs = rows([...grid.children].filter(vis));
        rs.forEach((row, i) => {
            const first = row.items[0].getBoundingClientRect();
            const last = row.items[row.items.length - 1].getBoundingClientRect();
            if (Math.abs(last.right - box.right) > TOL || Math.abs(first.left - box.left) > TOL) out.push(['card-grid', name(grid) + ' row ' + (i + 1) + ' (' + row.items.map(label).join(', ') + ') spans ' + Math.round(first.left) + '..' + Math.round(last.right) + ' of ' + Math.round(box.left) + '..' + Math.round(box.right)]);
            const hs = row.items.map((n) => n.getBoundingClientRect().height);
            if (Math.max(...hs) - Math.min(...hs) > TOL) out.push(['card-grid', name(grid) + ' row ' + (i + 1) + ' cards differ in height (' + hs.map(Math.round).join('/') + ')']);
            for (let k = 1; k < row.items.length; k++) {
                const g = row.items[k].getBoundingClientRect().left - row.items[k - 1].getBoundingClientRect().right;
                if (!onScale(g)) out.push(['gap', name(grid) + ' row ' + (i + 1) + ' gap ' + Math.round(g) + 'px']);
            }
            if (i > 0) {
                const g = row.top - Math.max(...rs[i - 1].items.map((n) => n.getBoundingClientRect().bottom));
                if (!onScale(g)) out.push(['gap', name(grid) + ' rows ' + i + '/' + (i + 1) + ' gap ' + Math.round(g) + 'px']);
            }
        });
    }
    // 5. Sections: vertical gaps between top-level blocks are on the scale.
    const tops = [...page.children].filter(vis);
    for (let i = 1; i < tops.length; i++) {
        const g = tops[i].getBoundingClientRect().top - tops[i - 1].getBoundingClientRect().bottom;
        if (!onScale(g)) out.push(['gap', 'between ' + label(tops[i - 1]) + ' and ' + label(tops[i]) + ': ' + Math.round(g) + 'px']);
    }
    // 6. Form grids: controls in one row share their top edge.
    for (const grid of page.querySelectorAll('.form-grid')) {
        if (!vis(grid)) continue;
        for (const row of rows([...grid.children].filter(vis))) {
            const controls = row.items.map((n) => (n.matches('.field') ? n.children[1] : n.querySelector('button, input, select, textarea'))).filter(Boolean);
            const ts = controls.map((n) => n.getBoundingClientRect().top);
            if (ts.length > 1 && Math.max(...ts) - Math.min(...ts) > TOL) out.push(['form-grid', 'controls ' + row.items.map((n) => '"' + ((n.querySelector('span') || n).textContent || '').trim().slice(0, 18) + '"').join(', ') + ' start at ' + ts.map(Math.round).join('/')]);
        }
    }
    return out;
})()`;

const XSS = `(() => {
    const out = [];
    if (window.__xss) out.push('probe script executed');
    if (document.querySelector('img[src="x"], [onerror]')) out.push('probe became an element');
    return out;
})()`;

// Clickable things nobody can reach with the keyboard.
const POINTER = `(() => {
    const out = [];
    const root = document.querySelector('#layer .overlay') || document.getElementById('page');
    if (!root) return out;
    for (const n of root.querySelectorAll('*')) {
        if (out.length >= 3) break;
        if (getComputedStyle(n).cursor !== 'pointer' || n.offsetParent === null) continue;
        if (n.closest('button, a[href], input, select, textarea, label, summary, [tabindex]')) continue;
        if (n.parentElement && getComputedStyle(n.parentElement).cursor === 'pointer') continue;
        out.push('not keyboard reachable: ' + n.tagName.toLowerCase() + '.' + String(n.className) + ' "' + (n.textContent || '').trim().slice(0, 30) + '"');
    }
    return out;
})()`;

const BUTTONS = `[...document.querySelectorAll('#page button, #page a.icon-btn, #page [role="button"]')].filter((b) => !b.disabled && b.offsetParent !== null && b.type !== 'submit' && !b.closest('form') && !/^#\\//.test(b.getAttribute('href') || ''))`;
const OVERLAY_OPEN = `Boolean(document.querySelector('#layer .overlay'))`;
const READY = `!document.getElementById('app-view').hidden && !document.querySelector('#page .skeleton')`;

// ------------------------------------------------------------- scenario
async function seed(ctx, upstreamPort) {
    const { admin, request, cfHeaders } = helpers;
    const must = async (method, p, body) => {
        const r = await admin(ctx, method, p, body);
        if (r.status >= 300) throw new Error(`seed ${method} ${p}: ${r.status} ${r.text.slice(0, 200)}`);
        return r;
    };
    await must('POST', '/api/bans/add', { target: '198.51.100.77', reason: PROBE.slice(0, 190), durationMinutes: 60 });
    await must('POST', '/api/bans/add', { target: '2001:db8:aaaa:bbbb::/64', reason: 'a-very-long-reason-without-any-spaces-'.repeat(4) });
    await must('POST', '/api/v1/rules', { id: 'probe-rule', name: PROBE.slice(0, 60), mode: 'monitor', when: { all: [{ field: 'path', op: 'startsWith', value: '/<script>window.__xss=1</script>' }] }, action: { type: 'block', status: 403 } });
    await must('POST', '/api/v1/rules', { id: 'long-rule', name: 'Averyveryverylongrulenamewithoutspaces'.repeat(2).slice(0, 60), mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/blocked-by-rule' }] }, action: { type: 'block', status: 403 } });
    await must('POST', '/api/v1/tokens', { name: PROBE.slice(0, 40), scopes: ['read'] });
    await must('POST', '/api/whitelist/add', { ip: '203.0.113.200' });
    for (const p of ['/', '/hello?x=<script>window.__xss=1</script>', '/blocked-by-rule', '/.env', `/${'long-segment-'.repeat(20)}`]) {
        await request(ctx.ports.proxy, { path: p, headers: cfHeaders('shop.test', { 'user-agent': `Mozilla/5.0 ${PROBE}` }) });
    }
    await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('api.test') });
    void upstreamPort;
}

async function checkPage(tab, label, defects, { expectProbe = false } = {}) {
    for (const d of await tab.evaluate(OVERFLOW)) defects.push(`${label}: overflow: ${d}`);
    for (const d of await tab.evaluate(XSS)) defects.push(`${label}: xss: ${d}`);
    for (const d of await tab.evaluate(POINTER)) defects.push(`${label}: keyboard: ${d}`);
    if (expectProbe && !(await tab.evaluate(`document.body.innerText.includes('<img src=x')`))) defects.push(`${label}: probe text is not shown as plain text`);
}

// Per page and width layout results, printed as a table at the end.
const layoutTable = new Map();
async function checkLayout(tab, page, width, defects) {
    await sleep(900); // entrance animations (riseIn, slideIn) move boxes while they run
    const found = await tab.evaluate(LAYOUT(width));
    if (!layoutTable.has(page)) layoutTable.set(page, new Map());
    layoutTable.get(page).set(width, found.length);
    for (const [check, detail] of found) defects.push(`${page}@${width}: layout ${check}: ${detail}`);
}
function printLayoutTable() {
    if (!layoutTable.size) return;
    const widths = [...new Set([...layoutTable.values()].flatMap((m) => [...m.keys()]))].sort((a, b) => a - b);
    const w0 = Math.max(4, ...[...layoutTable.keys()].map((p) => p.length));
    const line = (cells) => cells.map((c, i) => String(c).padEnd(i ? 6 : w0)).join(' ');
    process.stdout.write('layout (failures per page and width):\n' + line(['page', ...widths]) + '\n');
    for (const [page, m] of layoutTable) process.stdout.write(line([page, ...widths.map((w) => (m.has(w) ? m.get(w) || 'ok' : '-'))]) + '\n');
}

async function checkOverlay(tab, label, defects) {
    await sleep(120);
    await checkPage(tab, label, defects);
    const inside = `(() => { const o = document.querySelector('#layer .overlay'); return Boolean(o && o.contains(document.activeElement)); })()`;
    if (!(await tab.evaluate(inside))) defects.push(`${label}: focus is not moved into the dialog`);
    else {
        for (let i = 0; i < 25; i++) {
            await tab.tab();
            if (!(await tab.evaluate(OVERLAY_OPEN))) break;
            if (!(await tab.evaluate(inside))) {
                const where = await tab.evaluate(`(() => { const n = document.activeElement; return n ? n.tagName.toLowerCase() + '.' + String(n.className) + ' in ' + (n.closest('.overlay') ? 'another layer' : n.closest('#page') ? 'the page' : 'the shell') : 'nothing'; })()`);
                defects.push(`${label}: Tab leaves the dialog (focus on ${where}, after ${i + 1} Tab)`);
                break;
            }
        }
    }
    await tab.shot(label.replace(/[^a-z0-9]+/gi, '-'));
    // Nested layers (a dialog opened from a dialog) close one Escape at a time.
    for (let i = 0; i < 4 && (await tab.evaluate(OVERLAY_OPEN)); i++) {
        await tab.escape();
        await sleep(80);
    }
    if (await tab.evaluate(OVERLAY_OPEN)) {
        defects.push(`${label}: Escape does not close the dialog`);
        await tab.evaluate(`document.querySelectorAll('#layer .overlay').forEach((o) => o.remove())`);
    }
}

// Opens every page at every width, checks it, and at two widths presses
// every button to check the dialogs it opens.
async function walkPages(tab, pages, prefix, defects, counts, { probePages = [] } = {}) {
    for (const width of WIDTHS) {
        await tab.size(width);
        for (const page of pages) {
            if (ONLY && !ONLY.includes(page) && !ONLY.includes('multiuser')) continue;
            const label = `${prefix}${page}@${width}`;
            await tab.evaluate(`location.hash = '#/${page}'`);
            await sleep(60);
            await tab.waitFor(READY, label);
            await sleep(350); // page data requests
            counts.pages++;
            await checkPage(tab, label, defects, { expectProbe: probePages.includes(page) });
            await checkLayout(tab, `${prefix}${page}`, width, defects);
            await tab.shot(label.replace(/[^a-z0-9]+/gi, '-'));
            if (!INTERACT_WIDTHS.has(width)) continue;
            const total = Math.min(await tab.evaluate(`${BUTTONS}.length`), 40);
            for (let i = 0; i < total; i++) {
                const name = await tab.evaluate(`(() => { const b = ${BUTTONS}[${i}]; if (!b) return null; const n = (b.getAttribute('aria-label') || b.textContent || '').trim().slice(0, 40); b.focus(); b.click(); return n || '?'; })()`);
                if (name === null) break;
                await sleep(150);
                if (await tab.evaluate(OVERLAY_OPEN)) {
                    counts.dialogs++;
                    await checkOverlay(tab, `${label} dialog "${name}"`, defects);
                }
                if (!(await tab.evaluate(`location.hash.startsWith('#/${page}')`))) {
                    await tab.evaluate(`location.hash = '#/${page}'`);
                    await sleep(60);
                    await tab.waitFor(READY, label);
                    await sleep(250);
                }
            }
        }
    }
}

async function dashboardRun(tab, base, defects, counts) {
    await tab.size(1280);
    await tab.goto(`${base}/`);
    await tab.waitFor(`document.getElementById('login-view') && !document.getElementById('login-view').hidden`, 'login form');
    await checkPage(tab, 'login@1280', defects);
    await tab.setValue('#login-password', 0, helpers.TEST_PASSWORD);
    await tab.evaluate(`document.getElementById('login-form').requestSubmit()`);
    await tab.waitFor(READY, 'dashboard after login');
    await walkPages(tab, PAGES, '', defects, counts, { probePages: ['rules', 'bans'] });
    // Command palette and profile menu.
    await tab.size(1280);
    await tab.evaluate(`document.getElementById('profile-btn').click()`);
    await sleep(100);
    await checkPage(tab, 'profile menu@1280', defects);
    await tab.escape();
}

// Multi-user mode: login with a user name, the forced password change, the
// workspace switcher, the workspace and platform pages, a viewer's read-only
// view. Names carry probe strings where the API accepts them.
async function multiUserRun(browser, mu, defects, counts) {
    const base = `http://127.0.0.1:${mu.ctx.ports.dashboard}`;
    const signIn = async (tab, username, password) => {
        await tab.goto(`${base}/`);
        await tab.waitFor(`document.getElementById('login-username-field') && !document.getElementById('login-username-field').hidden`, 'login form with a user name');
        await tab.setValue('#login-username', 0, username);
        await tab.setValue('#login-password', 0, password);
        await tab.evaluate(`document.getElementById('login-form').requestSubmit()`);
    };
    const pick = async (tab, id) => {
        await tab.evaluate(`(() => { const s = document.getElementById('ws-select'); s.value = '${id}'; s.dispatchEvent(new Event('change')); })()`);
        await sleep(200);
        await tab.waitFor(READY, 'workspace switch');
        await sleep(300);
    };

    // Platform owner.
    const admin = await openTab(browser, null, { isolated: true });
    for (const width of WIDTHS) {
        await admin.size(width);
        await admin.goto(`${base}/`);
        await admin.waitFor(`document.getElementById('login-username-field') && !document.getElementById('login-username-field').hidden`, 'login form with a user name');
        await checkPage(admin, `mu login@${width}`, defects);
        await admin.shot(`mu-login-${width}`);
    }
    await signIn(admin, 'admin', helpers.TEST_PASSWORD);
    await admin.waitFor(READY, 'dashboard after login (owner)');
    if (!(await admin.evaluate(`!document.getElementById('ws-bar').hidden && Boolean(document.getElementById('ws-select'))`))) defects.push('mu: the workspace bar is missing for the platform owner');
    await walkPages(admin, ['workspaces', 'users', 'platformaudit', 'settings'], 'mu owner ', defects, counts);
    await admin.size(1280);
    await pick(admin, mu.workspaceId);
    if (!(await admin.evaluate(`Boolean(document.querySelector('.ws-bar__admin'))`))) defects.push('mu: no "admin mode" sign while the owner is in another workspace');
    await walkPages(admin, ['overview', 'routes', 'security', 'rules', 'bans', 'logs', 'integrations', 'certs', 'settings', 'members', 'access'], 'mu owner in workspace ', defects, counts, { probePages: ['bans'] });

    // A new user: forced password change first.
    const user = await openTab(browser, null, { isolated: true });
    await user.size(1280);
    await signIn(user, 'ws.owner', mu.ownerPassword);
    await user.waitFor(`Boolean(document.getElementById('force-form'))`, 'forced password change form');
    for (const width of WIDTHS) {
        await user.size(width);
        await sleep(60);
        await checkPage(user, `mu forced change@${width}`, defects);
        await user.shot(`mu-force-${width}`);
    }
    if (await user.evaluate(`!document.getElementById('app-view').hidden`)) defects.push('mu: the dashboard is visible before the forced password change');
    await user.setValue('#force-form input', 0, 'Smoke-own-password-2026');
    await user.setValue('#force-form input', 1, 'Smoke-own-password-2026');
    await user.evaluate(`document.getElementById('force-form').requestSubmit()`);
    await user.waitFor(READY, 'dashboard after the forced change');
    await user.size(1280);
    const seen = await user.evaluate(`JSON.stringify({ options: [...document.getElementById('ws-select').options].map((o) => o.textContent), nav: [...document.querySelectorAll('#nav .nav-item')].map((a) => a.dataset.page), text: document.body.innerText })`);
    const view = JSON.parse(seen);
    if (view.options.length !== 1) defects.push(`mu: a member sees ${view.options.length} workspaces in the switcher`);
    for (const p of ['workspaces', 'users', 'platformaudit']) if (view.nav.includes(p)) defects.push(`mu: a member sees the platform page ${p}`);
    for (const leak of ['default.test', 'Other Space']) if (view.text.includes(leak)) defects.push(`mu: a member sees "${leak}"`);
    await walkPages(user, ['overview', 'routes', 'security', 'rules', 'bans', 'logs', 'integrations', 'settings', 'members', 'access'], 'mu member ', defects, counts, { probePages: ['bans'] });
    await user.size(1280);
    await user.evaluate(`location.hash = '#/routes'`);
    await sleep(400);
    if (await user.evaluate(`[...document.querySelectorAll('#page [data-role="platform"]')].some((n) => !n.hidden)`)) defects.push('mu: a member sees route create/delete/upstream controls');

    // A viewer: everything that changes something is switched off.
    const viewer = await openTab(browser, null, { isolated: true });
    await viewer.size(1280);
    await signIn(viewer, 'ws.viewer', mu.viewerPassword);
    await viewer.waitFor(`Boolean(document.getElementById('force-form'))`, 'forced password change form (viewer)');
    await viewer.setValue('#force-form input', 0, 'Smoke-view-password-2026');
    await viewer.setValue('#force-form input', 1, 'Smoke-view-password-2026');
    await viewer.evaluate(`document.getElementById('force-form').requestSubmit()`);
    await viewer.waitFor(READY, 'dashboard (viewer)');
    for (const page of ['bans', 'rules', 'settings']) {
        await viewer.evaluate(`location.hash = '#/${page}'`);
        await sleep(500);
        const live = await viewer.evaluate(`[...document.querySelectorAll('#page .btn--danger, #page .icon-btn--danger')].filter((n) => !n.disabled && n.offsetParent !== null).length`);
        if (live) defects.push(`mu viewer ${page}: ${live} destructive control(s) are enabled`);
        await checkPage(viewer, `mu viewer ${page}@1280`, defects);
    }
    if (await viewer.evaluate(`[...document.querySelectorAll('#nav .nav-item')].some((a) => ['members', 'access', 'audit'].includes(a.dataset.page))`)) defects.push('mu: a viewer sees owner pages in the menu');

    // The default workspace's members page (owner row locked) and the
    // "Kullanıcı Ekle" dialog offering default with editor and viewer only.
    await admin.size(1280);
    await pick(admin, 'default');
    await walkPages(admin, ['members'], 'mu owner default ', defects, counts);
    await admin.size(1280);
    await admin.evaluate(`location.hash = '#/members'`);
    await admin.waitFor(`Boolean(document.querySelector('#page table'))`, 'members table of default');
    const rows = JSON.parse(await admin.evaluate(`JSON.stringify([...document.querySelectorAll('#page table tbody tr')].map((tr) => ({ text: tr.innerText, controls: tr.querySelectorAll('select, button').length })))`));
    if (!rows.length || !/admin/.test(rows[0].text) || rows[0].controls !== 0) defects.push(`mu: the platform owner's row in default is not locked (${JSON.stringify(rows[0] || null)})`);
    if (!rows.some((r) => /dflt\.editor/.test(r.text) && r.controls >= 3)) defects.push('mu: the extra user of default has no role, disable and reset controls');
    await admin.evaluate(`location.hash = '#/users'`);
    await sleep(400);
    await admin.evaluate(`document.querySelector('#page .page-head__actions button').click()`);
    await admin.waitFor(OVERLAY_OPEN, 'add user dialog');
    const roles = await admin.evaluate(`(() => { const sels = document.querySelectorAll('#layer .overlay select'); sels[0].value = 'default'; sels[0].dispatchEvent(new Event('change')); return [...sels[1].options].map((o) => o.value).join(','); })()`);
    if (roles !== 'viewer,editor') defects.push(`mu: roles offered for default in "Kullanıcı Ekle": ${roles}`);
    await checkOverlay(admin, 'mu add user (default)', defects);

    // An extra editor of the default workspace: forced change, then the
    // default workspace only, without platform pages, panels or numbers.
    const extra = await openTab(browser, null, { isolated: true });
    await extra.size(1280);
    await signIn(extra, 'dflt.editor', mu.defaultPassword);
    await extra.waitFor(`Boolean(document.getElementById('force-form'))`, 'forced password change form (default editor)');
    await extra.setValue('#force-form input', 0, 'Smoke-dflt-password-2026');
    await extra.setValue('#force-form input', 1, 'Smoke-dflt-password-2026');
    await extra.evaluate(`document.getElementById('force-form').requestSubmit()`);
    await extra.waitFor(READY, 'dashboard (default editor)');
    const dv = JSON.parse(await extra.evaluate(`JSON.stringify({ options: [...document.getElementById('ws-select').options].map((o) => o.value), nav: [...document.querySelectorAll('#nav .nav-item')].map((a) => a.dataset.page), text: document.body.innerText })`));
    if (dv.options.join(',') !== 'default') defects.push(`mu: the default editor sees workspaces ${dv.options.join(',')}`);
    for (const p of ['workspaces', 'users', 'platformaudit', 'audit', 'members', 'access', 'integrations', 'certs']) if (dv.nav.includes(p)) defects.push(`mu: the default editor sees the page ${p}`);
    for (const leak of ['ws.test', 'Other Space', 'A space with']) if (dv.text.includes(leak)) defects.push(`mu: the default editor sees "${leak}"`);
    await walkPages(extra, ['overview', 'routes', 'security', 'rules', 'sessions', 'bans', 'logs', 'settings'], 'mu default editor ', defects, counts);
    await extra.size(1280);
    for (const page of ['security', 'settings']) {
        await extra.evaluate(`location.hash = '#/${page}'`);
        await sleep(500);
        const shown = await extra.evaluate(`[...document.querySelectorAll('#page .panel')].filter((n) => !n.hidden && n.offsetParent !== null).map((n) => (n.querySelector('h3') || n).textContent.trim()).join(' | ')`);
        if (/WAF|Bot politikası|Çalışan süreçler|Kayıtlar ve yenileme/.test(shown)) defects.push(`mu default editor ${page}: platform panels are shown (${shown.slice(0, 160)})`);
    }
    // Global stores of the default workspace: no live write control for its editor.
    for (const page of ['bans', 'rules', 'security']) {
        await extra.evaluate(`location.hash = '#/${page}'`);
        await sleep(500);
        const live = await extra.evaluate(`[...document.querySelectorAll('#page button[type="submit"], #page .btn--danger, #page .icon-btn--danger, #page .toggle input')].filter((n) => !n.disabled && n.offsetParent !== null && !n.closest('[data-read]')).length`);
        if (live) defects.push(`mu default editor ${page}: ${live} write control(s) are enabled on a global store`);
    }
    return [...admin.errors.map((e) => `mu owner: ${e}`), ...user.errors.map((e) => `mu member: ${e}`), ...viewer.errors.map((e) => `mu viewer: ${e}`), ...extra.errors.map((e) => `mu default editor: ${e}`)];
}

async function wizardRun(tab, base, dataDir, defects) {
    for (const width of WIDTHS) {
        await tab.size(width);
        await tab.goto(`${base}/`);
        await tab.waitFor(`Boolean(document.getElementById('setup-form'))`, 'setup wizard');
        await checkPage(tab, `wizard@${width}`, defects);
        if (!(await tab.evaluate(`document.getElementById('setup-form').contains(document.activeElement)`))) defects.push(`wizard@${width}: focus is not in the wizard`);
        await tab.shot(`wizard-${width}`);
    }
    const code = fs.readFileSync(path.join(dataDir, 'setup-token'), 'utf8').trim();
    await tab.setValue('#setup-form input', 0, code);
    await tab.setValue('#setup-form input', 1, 'smoke-test-password-42');
    await tab.setValue('#setup-form input', 2, 'smoke-test-password-42');
    await tab.evaluate(`[...document.querySelectorAll('#setup-form button')].find((b) => b.type === 'button' && !b.hidden).click()`);
    await sleep(100);
    await checkPage(tab, 'wizard step 2', defects);
    await tab.evaluate(`document.getElementById('setup-form').requestSubmit()`);
    await tab.waitFor(READY, 'dashboard after the wizard');
}

async function main() {
    const exe = findBrowser();
    if (!exe) {
        process.stdout.write('ui-smoke: skipped (no Chromium-based browser found; set BROWSER=<path>)\n');
        return 0;
    }
    const defects = [];
    const counts = { pages: 0, dialogs: 0 };
    const upstream = await helpers.startUpstream();
    const ctx = await helpers.startApp({
        vhosts: () => ({ 'shop.test': upstream.port, 'api.test': { port: upstream.port, upstreams: [`127.0.0.1:${upstream.port}`] }, 'averyveryverylongsubdomainname.averyveryverylongdomainname.test': upstream.port }),
        config: { enableAccessLogs: true, statusPage: { enabled: true, host: 'status.test', title: PROBE.slice(0, 80), routes: [{ domain: 'shop.test', label: PROBE.slice(0, 60) }, 'api.test'] } },
    });
    const fresh = await helpers.startApp({ config: { dashboardPassword: undefined } });
    // Multi-user instance: one extra workspace with a route, an owner and a viewer.
    const muCtx = await helpers.startApp({ vhosts: () => ({ 'default.test': upstream.port }), config: { multiUser: { enabled: true } } });
    const mu = { ctx: muCtx, ownerPassword: 'Smoke-temp-owner-pw-1', viewerPassword: 'Smoke-temp-viewer-pw-1', defaultPassword: 'Smoke-temp-default-pw-1' };
    {
        const must = async (method, p, body) => {
            const r = await helpers.admin(muCtx, method, p, body);
            if (r.status >= 300) throw new Error(`seed ${method} ${p}: ${r.status} ${r.text.slice(0, 200)}`);
            return r.json;
        };
        mu.workspaceId = (await must('POST', '/api/v1/workspaces', { name: 'A space with a rather long name to wrap' })).workspace.id;
        await must('POST', '/api/v1/workspaces', { name: 'Other Space' });
        const b = `/api/v1/workspaces/${mu.workspaceId}`;
        await must('POST', `${b}/vhosts/add`, { domain: 'ws.test', port: upstream.port });
        await must('POST', `${b}/bans/add`, { target: '198.51.100.88', reason: PROBE.slice(0, 190) });
        await must('POST', '/api/v1/users', { username: 'ws.owner', password: mu.ownerPassword, workspaceId: mu.workspaceId, role: 'owner' });
        await must('POST', '/api/v1/users', { username: 'ws.viewer', password: mu.viewerPassword, workspaceId: mu.workspaceId, role: 'viewer' });
        await must('POST', '/api/v1/users', { username: 'dflt.editor', password: mu.defaultPassword, workspaceId: 'default', role: 'editor' });
        await helpers.request(muCtx.ports.proxy, { path: '/hello', headers: helpers.cfHeaders('ws.test') });
        await must('GET', `${b}/access-logs`);
    }
    const browser = await launch(exe);
    let errors = [];
    try {
        await seed(ctx, upstream.port);
        const tab = await openTab(browser);
        if (!ONLY || ONLY.some((p) => PAGES.includes(p))) {
            await dashboardRun(tab, `http://127.0.0.1:${ctx.ports.dashboard}`, defects, counts);
            errors = errors.concat(tab.errors.map((e) => `dashboard: ${e}`));
        }

        if (!ONLY || ONLY.includes('multiuser')) errors = errors.concat(await multiUserRun(browser, mu, defects, counts));

        if (!ONLY) {
            const wizard = await openTab(browser);
            await wizardRun(wizard, `http://127.0.0.1:${fresh.ports.dashboard}`, fresh.dataDir, defects);
            errors = errors.concat(wizard.errors.map((e) => `wizard: ${e}`));

            const status = await openTab(browser, { 'cf-connecting-ip': '198.51.100.20', 'cf-ray': 'smoke' });
            for (const width of WIDTHS) {
                await status.size(width);
                await status.goto(`http://status.test:${ctx.ports.proxy}/`);
                await status.waitFor(`document.readyState === 'complete' && document.body && document.body.innerText.length > 0`, 'status page');
                await checkPage(status, `status page@${width}`, defects, { expectProbe: true });
                await status.shot(`status-${width}`);
            }
            errors = errors.concat(status.errors.map((e) => `status page: ${e}`));
        }
    } finally {
        await browser.close();
        await ctx.close();
        await fresh.close();
        await muCtx.close();
        await upstream.close();
    }
    printLayoutTable();
    const all = [...new Set([...defects, ...errors])];
    process.stdout.write(`ui-smoke: ${counts.pages} page views, ${counts.dialogs} dialogs, widths ${WIDTHS.join('/')}\n`);
    if (all.length) {
        process.stdout.write(all.map((d) => `  FAIL ${d}`).join('\n') + `\n${all.length} defect(s)\n`);
        return 1;
    }
    process.stdout.write('ui-smoke: ok\n');
    return 0;
}

main().then(
    (code) => process.exit(code),
    (e) => {
        process.stderr.write(`ui-smoke: ${e.stack || e}\n`);
        process.exit(2);
    }
);
