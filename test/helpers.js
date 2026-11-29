'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { createApp } = require('../src/app');

const BASE_CONFIG = {
    hotDomainDetect: false,
    enableAccessLogs: false,
    enableDpSessionApi: false,
    dashboardPassword: 'test-password-123',
    dpSessionApiDomain: '',
    dpSessionApiKey: '',
    blockAIBots: false,
    preferDefaultStaticPages: true,
    maintenanceMode: false,
    ipWhitelist: [],
    discordWebhook: '',
    serverPublicIp: '203.0.113.10',
    enableCloudflare: false,
    cfApiToken: '',
    cfZoneId: '',
    // Tests reach the proxy from 127.0.0.1, standing in for a local
    // cloudflared tunnel that forwards CF-Connecting-IP.
    cloudflareTunnelProxies: ['127.0.0.1'],
    trustedProxies: [],
    requireCloudflare: true,
};

function makeDataDir({ config = {}, vhosts = {}, blacklist = [], files = {} } = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasiiproxy-test-'));
    fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ ...BASE_CONFIG, ...config }, null, 4));
    fs.writeFileSync(path.join(dir, 'vhosts.json'), JSON.stringify(vhosts));
    fs.writeFileSync(path.join(dir, 'blacklist.json'), JSON.stringify(blacklist));
    for (const [name, content] of Object.entries(files)) {
        fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
        fs.writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content));
    }
    return dir;
}

// Fake upstream that echoes what it received.
async function startUpstream(handler) {
    const server = http.createServer(
        handler ||
            ((req, res) => {
                let body = '';
                req.on('data', (c) => (body += c));
                req.on('end', () => {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body }));
                });
            })
    );
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return {
        server,
        port: server.address().port,
        close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }),
    };
}

async function startApp(opts = {}) {
    const { vhosts = {}, ...rest } = opts;
    const resolvedVhosts = typeof vhosts === 'function' ? vhosts() : vhosts;
    const dataDir = makeDataDir({ ...rest, vhosts: resolvedVhosts });
    // Tests never reach GitHub: no background release checks, and a manual
    // check fails as if offline unless a test passes its own updateFetch.
    const app = createApp({ dataDir, silent: true, detectPublicIp: false, refreshCloudflareRanges: false, updateChecks: false, updateFetch: async () => { throw new Error('offline'); }, ...(opts.appOptions || {}) });
    const ports = await app.start({
        proxyPort: 0,
        proxyHost: '127.0.0.1',
        dashboardPort: 0,
        dashboardHost: '127.0.0.1',
        httpsPort: 0,
        httpsHost: '127.0.0.1',
    });
    return {
        app,
        dataDir,
        ports,
        close: async () => {
            await app.close();
            fs.rmSync(dataDir, { recursive: true, force: true });
        },
    };
}

// Minimal HTTP client with full control over headers (incl. Host).
function request(port, { method = 'GET', path: p = '/', headers = {}, body } = {}) {
    return new Promise((resolve, reject) => {
        const payload = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
        const h = { ...headers };
        if (payload !== undefined && !h['content-type']) h['content-type'] = 'application/json';
        if (payload !== undefined) h['content-length'] = Buffer.byteLength(payload);
        const req = http.request({ host: '127.0.0.1', port, method, path: p, headers: h, agent: false }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json;
                try {
                    json = JSON.parse(text);
                } catch {
                    json = undefined;
                }
                resolve({ status: res.statusCode, headers: res.headers, text, json });
            });
        });
        req.on('error', reject);
        if (payload !== undefined) req.write(payload);
        req.end();
    });
}

const BROWSER_UA = 'Mozilla/5.0 (X11; Linux x86_64) Test';
const TEST_PASSWORD = 'test-password-123';

// Logs in to the dashboard; returns headers for authenticated calls.
async function login(ctx, password = TEST_PASSWORD) {
    const res = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/login', body: { password } });
    if (res.status !== 200) throw new Error(`login failed: ${res.status} ${res.text}`);
    const cookie = String(res.headers['set-cookie'][0]).split(';')[0];
    return { cookie, 'x-csrf-token': res.json.csrfToken };
}

// Authenticated dashboard request (logs in once per ctx).
async function admin(ctx, method, p, body) {
    if (!ctx.authHeaders) ctx.authHeaders = await login(ctx);
    return request(ctx.ports.dashboard, { method, path: p, headers: ctx.authHeaders, body });
}

// Headers of a normal browser request arriving through Cloudflare.
function cfHeaders(host, extra = {}) {
    return { host, 'cf-ray': 'test', 'cf-connecting-ip': '198.51.100.20', 'user-agent': BROWSER_UA, ...extra };
}

module.exports = { makeDataDir, startUpstream, startApp, request, cfHeaders, login, admin, BASE_CONFIG, BROWSER_UA, TEST_PASSWORD };
