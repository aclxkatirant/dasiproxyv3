#!/usr/bin/env node
// Dashboard smoke test in a real headless browser. Zero dependencies: it
// talks to the DevTools protocol through Node's built-in WebSocket.
//
//   node scripts/ui-smoke.mjs [--shots DIR] [--widths 360,768] [--pages rules,certs]
//
// It starts a throwaway dasiiproxy on random ports with seeded data (routes,
// rules, bans, tokens, a status page; several values are XSS probe strings),
// then for every dashboard page and width checks:
//   - no horizontal overflow, with and without an open dialog
//   - no console errors, uncaught exceptions or CSP violations
//   - probe strings never execute and never become elements
//   - every dialog and drawer takes focus, traps Tab and closes on Escape
//   - clickable things are reachable by keyboard
// It also walks the first-run wizard and opens the public status page.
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
const WIDTHS = (argOf('--widths') || '360,768,1280,1920').split(',').map(Number);
const ONLY = argOf('--pages') ? argOf('--pages').split(',') : null;
const PAGES = ['overview', 'routes', 'security', 'rules', 'sessions', 'bans', 'logs', 'integrations', 'certs', 'settings', 'audit'];
const INTERACT_WIDTHS = new Set([360, 1280]);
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

async function openTab(browser, extraHeaders) {
    const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank' });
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
        throw new Error(`timed out waiting for ${what}`);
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

async function dashboardRun(tab, base, defects, counts) {
    await tab.size(1280);
    await tab.goto(`${base}/`);
    await tab.waitFor(`document.getElementById('login-view') && !document.getElementById('login-view').hidden`, 'login form');
    await checkPage(tab, 'login@1280', defects);
    await tab.setValue('#login-password', 0, helpers.TEST_PASSWORD);
    await tab.evaluate(`document.getElementById('login-form').requestSubmit()`);
    await tab.waitFor(READY, 'dashboard after login');
    for (const width of WIDTHS) {
        await tab.size(width);
        for (const page of PAGES) {
            if (ONLY && !ONLY.includes(page)) continue;
            const label = `${page}@${width}`;
            await tab.evaluate(`location.hash = '#/${page}'`);
            await sleep(60);
            await tab.waitFor(READY, label);
            await sleep(350); // page data requests
            counts.pages++;
            await checkPage(tab, label, defects, { expectProbe: ['rules', 'bans'].includes(page) });
            await tab.shot(label.replace('@', '-'));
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
    // Command palette and profile menu.
    await tab.size(1280);
    await tab.evaluate(`document.getElementById('profile-btn').click()`);
    await sleep(100);
    await checkPage(tab, 'profile menu@1280', defects);
    await tab.escape();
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
    const browser = await launch(exe);
    let errors = [];
    try {
        await seed(ctx, upstream.port);
        const tab = await openTab(browser);
        await dashboardRun(tab, `http://127.0.0.1:${ctx.ports.dashboard}`, defects, counts);
        errors = errors.concat(tab.errors.map((e) => `dashboard: ${e}`));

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
        await upstream.close();
    }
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
