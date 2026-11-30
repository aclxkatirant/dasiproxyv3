#!/usr/bin/env node
// Dashboard smoke test in a real headless browser. Zero dependencies: it
// talks to Chromium through the DevTools protocol and to Firefox through
// WebDriver BiDi, both over Node's built-in WebSocket.
//
//   node scripts/ui-smoke.mjs [--browser chromium|firefox] [--shots DIR] [--widths 360,768] [--pages rules,certs] [--layout-only] [--volume]
//
// --volume seeds production-sized data on top: 40 domains with 3 subdomains
// each (160 routes) and 120 rules, so long lists are checked as well.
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
// --browser picks the engine (default chromium: Edge, Chrome or Chromium);
// BROWSER=<path> picks the executable, and a path whose file name contains
// "firefox" selects Firefox without the flag. Without the requested browser
// the script prints a message and exits 0 (skipped).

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
const VOLUME = args.includes('--volume');
const ONLY = argOf('--pages') ? argOf('--pages').split(',') : null;
function updateFixture() {
    const rel = (tag, extra = {}) => ({ tag, name: `dasiiproxy ${tag}`, prerelease: false, publishedAt: '2026-11-20T10:00:00Z', notes: `### Added

- ${PROBE}
- ${'long-line-'.repeat(30)}`, url: `https://github.com/mcnkc/dasiproxyv3/releases/tag/${tag}`, ...extra });
    const now = new Date().toISOString();
    return {
        'update/agent.json': { kind: 'linux-systemd', installedAt: now },
        'update/releases.json': { checkedAt: now, error: null, releases: [rel('v3.7.0-beta.1', { prerelease: true }), rel('v3.6.0'), rel('v3.5.0'), rel('v3.4.2')] },
        'update/status.json': { id: 'abc', tag: 'v3.6.0', from: 'v3.5.0', state: 'failed', startedAt: now, finishedAt: now, message: PROBE.slice(0, 120), log: ['Hata: commit uyuşmuyor', 'x'.repeat(400)] },
    };
}

const PAGES = ['overview', 'routes', 'security', 'rules', 'sessions', 'bans', 'logs', 'integrations', 'certs', 'settings', 'audit', 'updates'];
const INTERACT_WIDTHS = new Set(LAYOUT_ONLY ? [] : [360, 1280]);
const PROBE = '<img src=x onerror="window.__xss=1">\'"><script>window.__xss=1</script>';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --browser chromium|firefox, else guessed from BROWSER's file name.
function browserKind() {
    const flag = argOf('--browser');
    if (flag && !['chromium', 'firefox'].includes(flag)) throw new Error(`--browser must be chromium or firefox, not ${flag}`);
    if (flag) return flag;
    return /firefox/i.test(path.basename(process.env.BROWSER || '')) ? 'firefox' : 'chromium';
}

function findBrowser(kind) {
    // BROWSER is used when it is the requested kind (a Chrome path is not
    // taken for --browser firefox, nor the other way round).
    const env = process.env.BROWSER;
    if (env && fs.existsSync(env) && (kind === 'firefox') === /firefox/i.test(path.basename(env))) return env;
    const pf = [process.env['PROGRAMFILES(X86)'], process.env.PROGRAMFILES, process.env.LOCALAPPDATA].filter(Boolean);
    const candidates =
        kind === 'firefox'
            ? [
                  ...pf.flatMap((d) => ['Mozilla Firefox', 'Firefox Developer Edition', 'Firefox Nightly'].map((n) => path.join(d, n, 'firefox.exe'))),
                  '/Applications/Firefox.app/Contents/MacOS/firefox',
                  '/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox',
                  '/Applications/Firefox Nightly.app/Contents/MacOS/firefox',
                  '/usr/lib/firefox/firefox',
                  '/usr/bin/firefox',
                  '/usr/bin/firefox-esr',
                  '/usr/local/bin/firefox',
                  '/opt/firefox/firefox',
                  '/snap/bin/firefox',
              ]
            : [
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

// --------------------------------------------------------------- driver
// Both browser drivers return the same shape:
//   browser: { kind, newPage({ isolated, extraHeaders }), close() }
//   page:    { errors, headersApplied, evaluate(expr), callFunction(fn, args),
//              key('Tab' | 'Escape'), setViewport(w, h), navigate(url), screenshot() }
// errors collects console errors, uncaught exceptions and failed loads as
// strings. CSP violations are recorded in the page by CSP_HOOK (both
// browsers) and drained by openTab; Chromium also reports them as log entries.

// Runs before any page script. Records CSP violations into window.__dasiiCsp.
const CSP_HOOK = `() => {
    document.addEventListener('securitypolicyviolation', (e) => {
        (window.__dasiiCsp = window.__dasiiCsp || []).push(e.effectiveDirective + ' blocked ' + (e.blockedURI || 'inline') + (e.sourceFile ? ' (' + e.sourceFile + ':' + e.lineNumber + ')' : '') + (e.disposition === 'report' ? ' [report-only]' : ''));
    }, true);
}`;
const CSP_DRAIN = `(() => { const v = window.__dasiiCsp || []; window.__dasiiCsp = []; return v; })()`;

async function removeProfile(profile) {
    for (let i = 0; i < 20; i++) {
        try {
            fs.rmSync(profile, { recursive: true, force: true });
            break;
        } catch {
            await sleep(150); // the browser releases its profile slowly on Windows
        }
    }
}

async function connect(url, what) {
    const ws = new WebSocket(url);
    await new Promise((resolve, reject) => {
        ws.addEventListener('open', resolve, { once: true });
        ws.addEventListener('error', () => reject(new Error(`${what} connection failed`)), { once: true });
    });
    return ws;
}

// ------------------------------------------------------------------ CDP
async function launchChromium(exe) {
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
    const ws = await connect(`ws://127.0.0.1:${lines[0].trim()}${lines[1].trim()}`, 'DevTools');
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
    const browserSend = (method, params = {}, sessionId) =>
        new Promise((resolve, reject) => {
            const id = nextId++;
            pending.set(id, { resolve, reject });
            ws.send(JSON.stringify(sessionId ? { id, method, params, sessionId } : { id, method, params }));
        });

    // isolated: a tab with its own cookies (another signed-in user).
    async function newPage({ isolated = false, extraHeaders = null } = {}) {
        const context = isolated ? (await browserSend('Target.createBrowserContext')).browserContextId : undefined;
        const { targetId } = await browserSend('Target.createTarget', { url: 'about:blank', ...(context ? { browserContextId: context } : {}) });
        const { sessionId } = await browserSend('Target.attachToTarget', { targetId, flatten: true });
        const send = (method, params) => browserSend(method, params, sessionId);
        const errors = [];
        listeners.add((msg) => {
            if (msg.sessionId !== sessionId) return;
            const p = msg.params;
            // A 4xx from the admin API is an answer (the walk presses buttons with
            // empty forms), not a defect; everything else logged as an error is.
            if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${(p.exceptionDetails.exception && p.exceptionDetails.exception.description) || p.exceptionDetails.text}`);
            else if (msg.method === 'Runtime.consoleAPICalled' && p.type === 'error') errors.push(`console.error: ${p.args.map((a) => a.value || a.description || '').join(' ')}`);
            else if (msg.method === 'Log.entryAdded' && p.entry.level === 'error' && !(p.entry.source === 'network' && /status of 4\d\d/.test(p.entry.text) && (p.entry.url || '').includes('/api/'))) errors.push(`${p.entry.source}: ${p.entry.text}${p.entry.url ? ` (${p.entry.url})` : ''}`);
        });
        await send('Page.enable');
        await send('Page.addScriptToEvaluateOnNewDocument', { source: `(${CSP_HOOK})()` });
        await send('Runtime.enable');
        await send('Log.enable');
        if (extraHeaders) {
            await send('Network.enable');
            await send('Network.setExtraHTTPHeaders', { headers: extraHeaders });
        }
        const KEYS = { Tab: ['Tab', 9], Escape: ['Escape', 27] };
        return {
            errors,
            headersApplied: true,
            async evaluate(expression) {
                const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
                if (r.exceptionDetails) throw new Error(`evaluate failed: ${(r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text}`);
                return r.result.value;
            },
            // Arguments travel as protocol values, never as part of evaluated code.
            async callFunction(functionDeclaration, args) {
                const { result } = await send('Runtime.evaluate', { expression: 'document' });
                const r = await send('Runtime.callFunctionOn', { objectId: result.objectId, functionDeclaration, arguments: args.map((value) => ({ value })), returnByValue: true, awaitPromise: true });
                if (r.exceptionDetails) throw new Error(`callFunction failed: ${(r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text}`);
                return r.result.value;
            },
            async key(name) {
                const [code, keyCode] = KEYS[name];
                const base = { key: name, code, windowsVirtualKeyCode: keyCode, nativeVirtualKeyCode: keyCode };
                await send('Input.dispatchKeyEvent', { type: 'keyDown', ...base });
                await send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
            },
            setViewport: (width, height) => send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false }),
            navigate: (url) => send('Page.navigate', { url }),
            screenshot: async () => (await send('Page.captureScreenshot', { format: 'png' })).data,
        };
    }

    async function close() {
        try {
            await browserSend('Browser.close');
        } catch {
            // already gone
        }
        ws.close();
        child.kill();
        await removeProfile(profile);
    }
    return { kind: 'chromium', newPage, close };
}

// ------------------------------------------------------- WebDriver BiDi
// Firefox: https://w3c.github.io/webdriver-bidi/. Commands are
// { id, method, params }; replies { type: 'success', id, result } or
// { type: 'error', id, error, message }; events { type: 'event', method, params }.

// Profile preferences: *.test resolves to 127.0.0.1 (the counterpart of
// Chromium's --host-resolver-rules), plain http is not upgraded, and Tab
// moves through every focusable element on every OS.
const FIREFOX_PREFS = {
    'remote.active-protocols': 1, // WebDriver BiDi only
    'network.dns.forceResolve': '127.0.0.1',
    'network.dns.localDomains': 'status.test,shop.test,api.test,default.test,ws.test',
    'network.dns.disablePrefetch': true,
    'network.trr.mode': 5,
    'network.proxy.type': 0,
    'dom.security.https_first': false,
    'dom.security.https_first_schemeless': false,
    'dom.security.https_only_mode': false,
    'accessibility.tabfocus': 7,
    'browser.shell.checkDefaultBrowser': false,
    'browser.startup.page': 0,
    'browser.startup.homepage_override.mstone': 'ignore',
    'browser.aboutwelcome.enabled': false,
    'browser.tabs.warnOnClose': false,
    'datareporting.policy.dataSubmissionEnabled': false,
    'toolkit.telemetry.reportingpolicy.firstRun': false,
    'app.update.disabledForTesting': true,
    'app.update.auto': false,
};
const BIDI_KEYS = { Tab: '', Escape: '' };

// script.RemoteValue to a plain value (what CDP's returnByValue gives).
function fromRemote(v) {
    if (!v) return undefined;
    switch (v.type) {
        case 'undefined':
            return undefined;
        case 'null':
            return null;
        case 'string':
        case 'boolean':
        case 'date':
            return v.value;
        case 'number':
            return typeof v.value === 'number' ? v.value : { NaN, '-0': -0, Infinity, '-Infinity': -Infinity }[v.value];
        case 'bigint':
            return BigInt(v.value);
        case 'array':
        case 'set':
            return (v.value || []).map(fromRemote);
        case 'object':
        case 'map':
            return Object.fromEntries((v.value || []).map(([k, val]) => [typeof k === 'string' ? k : fromRemote(k), fromRemote(val)]));
        default:
            return {}; // nodes, functions, windows: like returnByValue
    }
}
// A plain value to a script.LocalValue.
function toLocal(v) {
    if (v === undefined) return { type: 'undefined' };
    if (v === null) return { type: 'null' };
    if (typeof v === 'string') return { type: 'string', value: v };
    if (typeof v === 'boolean') return { type: 'boolean', value: v };
    if (typeof v === 'number') return { type: 'number', value: Object.is(v, -0) ? '-0' : Number.isFinite(v) ? v : String(v) };
    if (Array.isArray(v)) return { type: 'array', value: v.map(toLocal) };
    return { type: 'object', value: Object.entries(v).map(([k, val]) => [k, toLocal(val)]) };
}

async function launchFirefox(exe) {
    // A snap-packaged Firefox can only read profiles under the home directory.
    const tmpRoot = exe.includes('/snap/') ? os.homedir() : os.tmpdir();
    const profile = fs.mkdtempSync(path.join(tmpRoot, 'dasii-ui-smoke-'));
    fs.writeFileSync(path.join(profile, 'user.js'), Object.entries(FIREFOX_PREFS).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`).join(''));
    const child = spawn(exe, ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port=0', ...(process.platform === 'darwin' ? ['--foreground'] : []), 'about:blank'], {
        stdio: ['ignore', 'ignore', 'pipe'],
        env: { ...process.env, MOZ_CRASHREPORTER_DISABLE: '1' },
    });
    const endpoint = await new Promise((resolve, reject) => {
        let seen = '';
        let settled = false;
        const timer = setTimeout(() => done(new Error('Firefox did not open a WebDriver BiDi port')), 30000);
        function done(err, url) {
            settled = true;
            clearTimeout(timer);
            child.off('exit', onExit);
            if (err) reject(err);
            else resolve(url);
        }
        function onExit(code) {
            done(new Error(`Firefox exited (${code}) before WebDriver BiDi was ready: ${seen.slice(-300)}`));
        }
        child.on('exit', onExit);
        // Keep reading stderr for the whole run, or a full pipe stalls Firefox.
        child.stderr.on('data', (chunk) => {
            if (settled) return;
            seen += chunk;
            const m = /WebDriver BiDi listening on (ws:\/\/\S+)/.exec(seen);
            if (m) done(null, m[1]);
        });
    }).catch(async (e) => {
        child.kill();
        await removeProfile(profile);
        throw e;
    });
    const ws = await connect(`${endpoint.replace(/\/$/, '')}/session`, 'WebDriver BiDi');
    let nextId = 1;
    const pending = new Map();
    const listeners = new Set();
    ws.addEventListener('message', (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'event') {
            for (const fn of listeners) fn(msg);
        } else if (msg.id != null && pending.has(msg.id)) {
            const { resolve, reject, method } = pending.get(msg.id);
            pending.delete(msg.id);
            if (msg.type === 'error') reject(Object.assign(new Error(`${method}: ${msg.error}: ${msg.message}`), { code: msg.error }));
            else resolve(msg.result);
        }
    });
    const send = (method, params = {}) =>
        new Promise((resolve, reject) => {
            const id = nextId++;
            pending.set(id, { resolve, reject, method });
            ws.send(JSON.stringify({ id, method, params }));
        });

    await send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
    await send('session.subscribe', { events: ['log.entryAdded', 'network.responseCompleted', 'network.fetchError'] });
    await send('script.addPreloadScript', { functionDeclaration: CSP_HOOK });

    // Background tabs get throttled timers and no keyboard focus: the page
    // being driven is made the active tab first.
    let active = null;
    const activate = async (context) => {
        if (active === context) return;
        active = context;
        await send('browsingContext.activate', { context }).catch(() => {});
    };
    let interceptSubscribed = false;

    async function newPage({ isolated = false, extraHeaders = null } = {}) {
        const userContext = isolated ? (await send('browser.createUserContext', {})).userContext : undefined;
        const { context } = await send('browsingContext.create', { type: 'tab', ...(userContext ? { userContext } : {}) });
        const errors = [];
        listeners.add((msg) => {
            const p = msg.params;
            if (msg.method === 'log.entryAdded') {
                if (!p.source || p.source.context !== context || p.level !== 'error') return;
                if (p.type === 'javascript') errors.push(`exception: ${p.text}`);
                else if (p.type === 'console') errors.push(`console.error: ${p.text}`);
                else errors.push(`${p.type}: ${p.text}`);
            } else if (msg.method === 'network.responseCompleted') {
                // Same rule as the Chromium log: a 4xx from the admin API is an answer.
                if (p.context !== context) return;
                const status = p.response.status;
                const url = p.request.url;
                if (status >= 400 && !(status < 500 && url.includes('/api/')) && !/\/favicon\.ico(\?|$)/.test(url)) errors.push(`network: status ${status} (${url})`);
            } else if (msg.method === 'network.fetchError') {
                if (p.context !== context || /ABORT/i.test(p.errorText)) return; // navigation cancels in-flight requests
                errors.push(`network: ${p.errorText} (${p.request.url})`);
            }
        });
        let headersApplied = true;
        if (extraHeaders) {
            const headers = Object.entries(extraHeaders).map(([name, value]) => ({ name, value: { type: 'string', value } }));
            try {
                await send('network.setExtraHeaders', { headers, contexts: [context] });
            } catch (e) {
                // Older Firefox: add the headers to each request through an intercept.
                process.stdout.write(`ui-smoke: network.setExtraHeaders unavailable (${e.code || e.message}); adding headers through a network intercept\n`);
                try {
                    if (!interceptSubscribed) await send('session.subscribe', { events: ['network.beforeRequestSent'] });
                    interceptSubscribed = true;
                    const names = new Set(headers.map((h) => h.name.toLowerCase()));
                    listeners.add((msg) => {
                        if (msg.method !== 'network.beforeRequestSent' || msg.params.context !== context || !msg.params.isBlocked) return;
                        const merged = [...msg.params.request.headers.filter((h) => !names.has(h.name.toLowerCase())), ...headers];
                        send('network.continueRequest', { request: msg.params.request.request, headers: merged }).catch(() => {});
                    });
                    await send('network.addIntercept', { phases: ['beforeRequestSent'], contexts: [context] });
                } catch (e2) {
                    process.stdout.write(`ui-smoke: cannot add request headers in this Firefox (${e2.code || e2.message})\n`);
                    headersApplied = false;
                }
            }
        }
        const unwrap = (r, what) => {
            if (r.type === 'exception') throw new Error(`${what} failed: ${(r.exceptionDetails && r.exceptionDetails.text) || 'exception'}`);
            return fromRemote(r.result);
        };
        return {
            errors,
            headersApplied,
            async evaluate(expression) {
                await activate(context);
                return unwrap(await send('script.evaluate', { expression, target: { context }, awaitPromise: true, resultOwnership: 'none' }), 'evaluate');
            },
            async callFunction(functionDeclaration, args) {
                await activate(context);
                return unwrap(await send('script.callFunction', { functionDeclaration, target: { context }, arguments: args.map(toLocal), awaitPromise: true, resultOwnership: 'none' }), 'callFunction');
            },
            async key(name) {
                await activate(context);
                const value = BIDI_KEYS[name];
                await send('input.performActions', { context, actions: [{ type: 'key', id: 'keyboard', actions: [{ type: 'keyDown', value }, { type: 'keyUp', value }] }] });
            },
            async setViewport(width, height) {
                await activate(context);
                await send('browsingContext.setViewport', { context, viewport: { width, height }, devicePixelRatio: 1 });
            },
            async navigate(url) {
                await activate(context);
                await send('browsingContext.navigate', { context, url, wait: 'interactive' });
            },
            async screenshot() {
                await activate(context);
                return (await send('browsingContext.captureScreenshot', { context, origin: 'viewport' })).data;
            },
        };
    }

    async function close() {
        try {
            await send('browser.close', {});
        } catch {
            // already gone
        }
        ws.close();
        const exited = child.exitCode !== null ? Promise.resolve() : new Promise((r) => child.once('exit', r));
        await Promise.race([exited, sleep(5000)]);
        child.kill();
        await removeProfile(profile);
    }
    return { kind: 'firefox', newPage, close };
}

// ------------------------------------------------------------------ tab
// The helpers the scenario uses, on top of either driver.
// isolated: a tab with its own cookies (another signed-in user).
async function openTab(browser, extraHeaders, { isolated = false } = {}) {
    const page = await browser.newPage({ isolated, extraHeaders });
    const errors = page.errors;
    const evaluate = (expression) => page.evaluate(expression);
    // Moves CSP violations recorded in the page into errors. Called before
    // every check and before leaving a document.
    async function drainCsp() {
        const found = await evaluate(CSP_DRAIN).catch(() => []);
        for (const v of found || []) errors.push(`csp: ${v}`);
    }
    // Sets the value of the element matched by a fixed selector. The value
    // travels as a protocol argument, never as part of evaluated code.
    async function setValue(selector, index, value) {
        await page.callFunction('function (selector, index, value) { document.querySelectorAll(selector)[index].value = value; }', [selector, index, value]);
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
    return {
        evaluate,
        setValue,
        waitFor,
        drainCsp,
        errors,
        headersApplied: page.headersApplied,
        tab: () => page.key('Tab'),
        escape: () => page.key('Escape'),
        size: (width) => page.setViewport(width, 900),
        async goto(url) {
            await drainCsp();
            await page.navigate(url);
        },
        async shot(name) {
            if (!SHOTS) return;
            fs.mkdirSync(SHOTS, { recursive: true });
            fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(await page.screenshot(), 'base64'));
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
    if (VOLUME) {
        for (let i = 0; i < 120; i++) {
            await must('POST', '/api/v1/rules', { id: `volume-${i}`, name: `Volume rule ${i} ${'x'.repeat(i % 40)}`, mode: i % 3 ? 'enforce' : 'monitor', when: { all: [{ field: 'path', op: 'startsWith', value: `/volume/${i}` }] }, action: { type: 'block', status: 403 } });
        }
    }
    void upstreamPort;
}

// --volume: 40 domains, each with three subdomains (one in maintenance).
function volumeRoutes(port) {
    const out = {};
    for (let i = 0; i < 40; i++) {
        const d = `site-${String(i).padStart(2, '0')}.test`;
        out[d] = i % 4 ? port : { port, catchAll: true };
        out[`www.${d}`] = port;
        out[`api.${d}`] = port;
        out[`old.${d}`] = 'maintenance';
    }
    return out;
}

async function checkPage(tab, label, defects, { expectProbe = false } = {}) {
    await tab.drainCsp();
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
    // The visible sign is the pill itself (warning colour and "Yönetici modu");
    // the full sentence is in its panel.
    if (!(await admin.evaluate(`(() => { const p = document.querySelector('.ws-pill--admin'); return Boolean(p && p.getClientRects().length && document.querySelector('.ws-bar__admin')); })()`))) defects.push('mu: no visible "admin mode" sign while the owner is in another workspace');
    // The pill opens its panel, Escape closes it, a drag moves it and keeps
    // the place, a double click puts it back.
    const pill = JSON.parse(
        await admin.evaluate(`(() => {
            const bar = document.getElementById('ws-bar');
            const b = bar.querySelector('.ws-pill');
            const panel = document.getElementById('ws-panel');
            b.click();
            const open = !panel.hidden;
            panel.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            const closed = panel.hidden;
            const r = b.getBoundingClientRect();
            const ev = (type, x, y) => b.dispatchEvent(new PointerEvent(type, { bubbles: true, clientX: x, clientY: y, pointerId: 7, button: 0 }));
            ev('pointerdown', r.left + 10, r.top + 10);
            ev('pointermove', r.left - 300, r.top - 300);
            ev('pointerup', r.left - 300, r.top - 300);
            const moved = bar.classList.contains('ws-bar--moved') && Boolean(localStorage.getItem('wsPillPos')) && bar.getBoundingClientRect().left < r.left - 100;
            b.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
            const back = !bar.classList.contains('ws-bar--moved') && !localStorage.getItem('wsPillPos');
            return JSON.stringify({ open, closed, moved, back });
        })()`)
    );
    for (const [k, v] of Object.entries(pill)) if (!v) defects.push(`mu: workspace pill: ${k} failed`);
    await walkPages(admin, ['overview', 'routes', 'security', 'rules', 'bans', 'logs', 'integrations', 'certs', 'settings', 'users', 'access'], 'mu owner in workspace ', defects, counts, { probePages: ['bans'] });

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
    for (const p of ['workspaces', 'platformaudit', 'updates']) if (view.nav.includes(p)) defects.push(`mu: a member sees the platform page ${p}`);
    for (const leak of ['default.test', 'Other Space']) if (view.text.includes(leak)) defects.push(`mu: a member sees "${leak}"`);
    await walkPages(user, ['overview', 'routes', 'security', 'rules', 'bans', 'logs', 'integrations', 'settings', 'users', 'access'], 'mu member ', defects, counts, { probePages: ['bans'] });
    // A workspace owner's Kullanıcılar page holds the members only, never every account.
    await user.evaluate(`location.hash = '#/users'`);
    await user.waitFor(`Boolean(document.querySelector('#page table'))`, 'members table of a workspace owner');
    if (await user.evaluate(`Boolean(document.querySelector('#page [data-section="accounts"]'))`)) defects.push('mu: a workspace owner sees every account on the users page');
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
    if (await viewer.evaluate(`[...document.querySelectorAll('#nav .nav-item')].some((a) => ['users', 'access', 'audit'].includes(a.dataset.page))`)) defects.push('mu: a viewer sees owner pages in the menu');

    // The default workspace's members page (owner row locked) and the
    // "Kullanıcı Ekle" dialog offering default with editor and viewer only.
    await admin.size(1280);
    await pick(admin, 'default');
    await walkPages(admin, ['users'], 'mu owner default ', defects, counts);
    await admin.size(1280);
    await admin.evaluate(`location.hash = '#/users'`);
    await admin.waitFor(`Boolean(document.querySelector('#page table'))`, 'members table of default');
    const rows = JSON.parse(await admin.evaluate(`JSON.stringify([...document.querySelector('#page table').querySelectorAll('tbody tr')].map((tr) => ({ text: tr.innerText, controls: tr.querySelectorAll('select, button').length })))`));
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
    for (const p of ['workspaces', 'users', 'platformaudit', 'audit', 'access', 'integrations', 'certs', 'updates']) if (dv.nav.includes(p)) defects.push(`mu: the default editor sees the page ${p}`);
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
    for (const t of [admin, user, viewer, extra]) await t.drainCsp();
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
    const kind = browserKind();
    const exe = findBrowser(kind);
    if (!exe) {
        process.stdout.write(`ui-smoke: skipped (no ${kind === 'firefox' ? 'Firefox' : 'Chromium-based browser'} found; set BROWSER=<path>)\n`);
        return 0;
    }
    process.stdout.write(`ui-smoke: ${kind} (${exe})\n`);
    const defects = [];
    const counts = { pages: 0, dialogs: 0 };
    const upstream = await helpers.startUpstream();
    const ctx = await helpers.startApp({
        vhosts: () => ({
            'shop.test': { port: upstream.port, catchAll: true },
            'www.shop.test': upstream.port,
            'eu.api.shop.test': 'maintenance',
            'api.test': { port: upstream.port, upstreams: [`127.0.0.1:${upstream.port}`] },
            'averyveryverylongsubdomainname.averyveryverylongdomainname.test': upstream.port,
            ...(VOLUME ? volumeRoutes(upstream.port) : {}),
        }),
        config: { enableAccessLogs: true, statusPage: { enabled: true, host: 'status.test', title: PROBE.slice(0, 80), routes: [{ domain: 'shop.test', label: PROBE.slice(0, 60) }, 'api.test'] } },
        // Updates page: an agent, a known release list and a failed run, so
        // every part of the page is drawn (the app never reaches GitHub).
        files: updateFixture(),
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
    const browser = kind === 'firefox' ? await launchFirefox(exe) : await launchChromium(exe);
    let errors = [];
    try {
        await seed(ctx, upstream.port);
        const tab = await openTab(browser);
        if (!ONLY || ONLY.some((p) => PAGES.includes(p))) {
            await dashboardRun(tab, `http://127.0.0.1:${ctx.ports.dashboard}`, defects, counts);
            await tab.drainCsp();
            errors = errors.concat(tab.errors.map((e) => `dashboard: ${e}`));
        }

        if (!ONLY || ONLY.includes('multiuser')) errors = errors.concat(await multiUserRun(browser, mu, defects, counts));

        if (!ONLY) {
            const wizard = await openTab(browser);
            await wizardRun(wizard, `http://127.0.0.1:${fresh.ports.dashboard}`, fresh.dataDir, defects);
            await wizard.drainCsp();
            errors = errors.concat(wizard.errors.map((e) => `wizard: ${e}`));

            // The status page is served by the proxy, which wants the Cloudflare headers.
            const status = await openTab(browser, { 'cf-connecting-ip': '198.51.100.20', 'cf-ray': 'smoke' });
            if (!status.headersApplied) process.stdout.write(`ui-smoke: status page checks skipped in ${kind}: the browser cannot add request headers\n`);
            else for (const width of WIDTHS) {
                await status.size(width);
                await status.goto(`http://status.test:${ctx.ports.proxy}/`);
                await status.waitFor(`document.readyState === 'complete' && document.body && document.body.innerText.length > 0`, 'status page');
                await checkPage(status, `status page@${width}`, defects, { expectProbe: true });
                await status.shot(`status-${width}`);
            }
            await status.drainCsp();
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
