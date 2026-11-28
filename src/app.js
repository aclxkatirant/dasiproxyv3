'use strict';

// dasiiproxy application factory.
// createApp() builds the proxy server and the dashboard server without
// listening, so tests can start isolated instances on random ports.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createLogger } = require('./logging/logger');
const { createAccessLog } = require('./logging/access-log');
const { createMetrics } = require('./stats/metrics');
const { createDecisionLog } = require('./stats/decisions');
const { createVerifier } = require('./security/bots');
const { createHealth } = require('./proxy/health');
const { createNotifier } = require('./integrations/notifier');
const { createIpResolver, canonicalIp, buildBlockList, contains } = require('./security/ip');
const { createBanStore } = require('./security/bans');
const { createRateLimiter } = require('./security/ratelimit');
const { createVhostStore } = require('./config/vhosts');
const { createSettings } = require('./config/settings');
const { createPipeline } = require('./proxy/pipeline');
const { createForwarder } = require('./proxy/forward');
const { createDebouncedWriter } = require('./util/atomic-write');
const { createDpSessionApi, generateApiKey } = require('./sessions/api');
const { createAuth } = require('./admin/auth');
const { createAuditLog } = require('./admin/audit');
const { createDashboardServer } = require('./admin/server');
const { hashPasswordSync } = require('./admin/password');
const { t } = require('./i18n');
const { version } = require('../package.json');

const ROOT_DIR = path.join(__dirname, '..');
const MAX_DP_SESSIONS = 50000;
const CF_COMMENT = 'Added via dasiiproxy';
const CHEAP_REJECT = new Set(['blacklist', 'origin.notCloudflare', 'host.invalid', 'honeypot']);
const ERROR_PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const ERROR_CODES = [400, 401, 403, 404, 405, 413, 414, 429, 500, 502, 503, 504, 505];
const MAX_FINGERPRINT_PART = 512;

function readJson(file, fallback) {
    try {
        if (!fs.existsSync(file)) return { value: fallback };
        return { value: JSON.parse(fs.readFileSync(file, 'utf8')) };
    } catch (e) {
        return { error: e, value: fallback };
    }
}

function createApp(options = {}) {
    const dataDir = options.dataDir || ROOT_DIR;
    const assetsDir = options.assetsDir || ROOT_DIR;
    const log = options.logger || createLogger({ silent: Boolean(options.silent) });
    const timers = [];
    const watchers = [];
    const writers = [];
    let dashboardPort = 8081;

    const settings = createSettings({ dataDir, env: options.env || process.env, log, hashLegacyPassword: hashPasswordSync });
    settings.load();
    const cfg = () => settings.get();

    const ipResolver = createIpResolver({ getSettings: cfg, dataDir, log, fetcher: options.fetcher });


    const logsDir = path.join(dataDir, 'logs');
    if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir);

    const accessLog = createAccessLog({ dir: logsDir, log, getRetentionDays: () => cfg().accessLogRetentionDays });
    writers.push(accessLog);
    function logRequest(ip, method, host, url, sessionId) {
        accessLog.write(`[SESSION: ${sessionId}] IP: ${ip} | METHOD: ${method} | URL: ${host}${url}`);
    }

    // Error pages are loaded once and pre-split at their placeholders
    // ({{requestId}}, {{host}}, {{time}}) into ready Buffers (P12), so a
    // rejection costs a Buffer.concat, not a regex over a 40 KB page.
    const staticPagesCache = {};
    for (const code of ERROR_CODES) {
        try {
            const html = fs.readFileSync(path.join(assetsDir, 'staticPages', `${code}.html`), 'utf8');
            staticPagesCache[code] = html.split(/\{\{(requestId|host|time)\}\}/).map((part, i) => (i % 2 ? part : Buffer.from(part)));
        } catch {
            staticPagesCache[code] = null;
        }
    }
    const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
    function renderErrorPage(code, ctx) {
        const parts = staticPagesCache[code];
        if (!parts) return code + ' ' + (http.STATUS_CODES[code] || '') + '\nRequest ID: ' + ctx.requestId + '\n';
        const vars = { requestId: ctx.requestId, host: ctx.host || '', time: new Date().toISOString() };
        return Buffer.concat(parts.map((p) => (typeof p === 'string' ? Buffer.from(escapeHtml(vars[p])) : p)));
    }

    // Upstream error responses are replaced with dasiiproxy pages only when
    // that is the route's mode and the body is HTML or empty, so JSON API
    // errors pass through untouched (B2).
    function shouldReplace(status, headers, route) {
        if (status < 400 || !ERROR_CODES.includes(status)) return false;
        const mode = route.options.errorPages || (cfg().preferDefaultStaticPages === false ? 'passthrough' : 'replace');
        if (mode !== 'replace') return false;
        // JSON/XML API errors pass through; pages and plain-text stack traces do not.
        const type = String(headers['content-type'] || '').toLowerCase();
        return type === '' || type.startsWith('text/') || headers['content-length'] === '0';
    }

    // Generic error body; never includes internal details such as ports.
    function sendError(res, status, ctx, extraHeaders = {}) {
        if (res.headersSent) return res.destroy();
        const headers = { 'Cache-Control': 'no-store', 'X-Request-Id': ctx.requestId, ...extraHeaders };
        if (status === 429) headers['Retry-After'] = '60';
        if (status === 503) headers['Retry-After'] = '300';
        if (cfg().preferDefaultStaticPages === false || !staticPagesCache[status]) {
            res.writeHead(status, { ...headers, 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end(status + ' ' + http.STATUS_CODES[status] + '\nRequest ID: ' + ctx.requestId + '\n');
        }
        // Error pages are self-contained: inline CSS, no scripts, no requests.
        res.writeHead(status, { ...headers, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': ERROR_PAGE_CSP });
        res.end(renderErrorPage(status, ctx));
    }

    const notifier = createNotifier({ getConfig: cfg, log, timeZone: () => cfg().timezone });

    const forwarder = createForwarder({
        log,
        shouldReplace,
        errorResponse: (res, status, ctx) => sendError(res, status, ctx),
        onUpstreamError(err, ctx, status) {
            metrics.upstreamError();
            ctx.upstreamFailed = true;
            log.error('[UPSTREAM ERROR]', ctx.host, status, err.code || err.message, ctx.requestId);
            health.markFailure(ctx.host, err.code);
        },
    });

    // ---- Blacklist (IPs and CIDR ranges, optional expiry) ----
    const blacklistPath = path.join(dataDir, 'blacklist.json');
    const banStore = createBanStore({ file: blacklistPath, log });
    banStore.load();
    writers.push(banStore);

    // Whitelist entries may be IPs or CIDR ranges. settings.get() returns a
    // new array after every reload, so the list is rebuilt only then.
    let whitelistSource = null;
    let whitelistList = null;
    function whitelist() {
        const entries = cfg().ipWhitelist;
        if (entries !== whitelistSource) {
            whitelistSource = entries;
            whitelistList = buildBlockList(entries).list;
        }
        return whitelistList;
    }

    const lists = {
        isWhitelisted: (ip) => contains(whitelist(), ip),
        isBlacklisted: (ip) => banStore.isBanned(ip),
        blacklistArray: () => banStore.list().map((e) => e.target),
        blacklistEntries: () => banStore.list(),
        // true when a new or longer ban was stored. banStore.ban never shortens
        // a ban; a range covering the IP does not stop an exact entry.
        ban(ip, opts) {
            const before = banStore.get(ip);
            const entry = banStore.ban(ip, opts);
            return Boolean(entry) && entry !== before;
        },
        unban: (ip) => banStore.remove(ip),
    };

    const limiter = createRateLimiter({
        getSettings: cfg,
        onBan(ip, key, durationMs, strike) {
            // Ban the whole IPv6 /64, since the limiter counts it as one client.
            const target = key.includes('/') ? key : ip;
            banStore.ban(target, { reason: `rate limit (strike ${strike})`, source: 'rateLimit', durationMs });
            log.warn('[AUTO BAN]', target, `${Math.round(durationMs / 60000)} min`);
        },
    });
    timers.push(
        setInterval(() => {
            limiter.sweep();
            banStore.sweep();
        }, 30000)
    );

    const rateLimiter = {
        isLimited: (ip) => limiter.hit(ip).limited,
    };

    // ---- Vhosts ----
    const vhostsPath = path.join(dataDir, 'vhosts.json');
    const vhosts = createVhostStore({ file: vhostsPath, log });
    vhosts.load();

    // Active + passive upstream health; alerts on down/up transitions.
    const health = createHealth({
        vhosts,
        intervalMs: options.healthIntervalMs || 30000,
        onChange(host, status) {
            log.warn('[HEALTH]', host, status);
            notifier.notify(status === 'down' ? 'upstream.down' : 'upstream.up', host, status === 'down' ? t('notify.upstreamDown') : null);
        },
    });

    // Watches the data directory, not single files: atomic saves replace the
    // file (rename), and a watch on the old file would stop firing.
    // hotDomainDetect is read per event so it can be switched at runtime.
    function startWatchers() {
        const reloaders = {
            [path.basename(vhostsPath)]: () => vhosts.load(),
            [path.basename(blacklistPath)]: () => banStore.load(),
            [path.basename(settings.paths.configPath)]: () => {
                try {
                    settings.load();
                    log.info('[CONFIG] config.json reloaded');
                } catch (e) {
                    log.error('[CONFIG ERROR]', e.message);
                }
            },
        };
        const pending = new Map();
        const dirs = new Set([dataDir, path.dirname(settings.paths.configPath)]);
        for (const dir of dirs) {
            try {
                const w = fs.watch(dir, (eventType, filename) => {
                    const fn = filename && reloaders[String(filename)];
                    if (!fn || !cfg().hotDomainDetect) return;
                    clearTimeout(pending.get(fn));
                    pending.set(fn, setTimeout(fn, 150));
                });
                w.on('error', (e) => log.error('[WATCH ERROR]', dir, e.message));
                watchers.push({ close: () => { w.close(); for (const t of pending.values()) clearTimeout(t); } });
            } catch (e) {
                log.error('[WATCH ERROR]', dir, e.message);
            }
        }
    }

    // ---- dpsession: fingerprint -> session UUID ----
    const dpSessionsPath = path.join(dataDir, 'dpsessions.json');
    let dpSessions = new Map();
    {
        const { value, error } = readJson(dpSessionsPath, {});
        if (error) log.error('[dpSession ERROR] dpsessions.json could not be read:', error.message);
        else dpSessions = new Map(Object.entries(value || {}));
        log.info('[dpSession] loaded', dpSessions.size, 'session(s)');
    }
    const sessionsWriter = createDebouncedWriter(dpSessionsPath, () => JSON.stringify(Object.fromEntries(dpSessions)), {
        delayMs: 2000,
        onError: (e) => log.error('[dpSession ERROR] save failed:', e.message),
    });
    writers.push(sessionsWriter);
    function getDpSession(ip, req) {
        const ua = String(req.headers['user-agent'] || 'unknown').slice(0, MAX_FINGERPRINT_PART);
        const acceptLang = String(req.headers['accept-language'] || 'unknown').slice(0, 128);
        const fingerprint = `${ip}|${ua}|${acceptLang}`;
        const existing = dpSessions.get(fingerprint);
        if (existing) return existing;
        if (dpSessions.size >= MAX_DP_SESSIONS) {
            // Drop the oldest 10% (Map keeps insertion order), not everything.
            let n = MAX_DP_SESSIONS / 10;
            for (const k of dpSessions.keys()) {
                dpSessions.delete(k);
                if (--n <= 0) break;
            }
        }
        const sessionId = crypto.randomUUID();
        dpSessions.set(fingerprint, sessionId);
        sessionsWriter.schedule();
        return sessionId;
    }
    const sessionsView = {
        size: () => dpSessions.size,
        entries: () => dpSessions.entries(),
        toObject: () => Object.fromEntries(dpSessions),
    };

    // ---- Metrics (live, rolling window, history) ----
    const metrics = createMetrics({ isKnownHost: (h) => Boolean(vhosts.get(h)) });
    const metricsPath = path.join(dataDir, 'stats.json');
    metrics.restore(readJson(metricsPath, null).value);
    const metricsWriter = createDebouncedWriter(metricsPath, () => JSON.stringify(metrics), {
        delayMs: 1000,
        onError: (e) => log.error('[STATS] save failed:', e.message),
    });
    writers.push(metricsWriter);
    timers.push(setInterval(() => metricsWriter.schedule(), 5 * 60 * 1000));

    const dpSessionApi = createDpSessionApi({
        getConfig: cfg,
        log,
        findIpsForSession(sid) {
            const ips = new Set();
            for (const [fingerprint, id] of dpSessions) if (id === sid) ips.add(fingerprint.split('|')[0]);
            return Array.from(ips);
        },
        ban: (ips) => ips.filter((ip) => lists.ban(ip, { source: 'dpsession', reason: 'dpsession API' })),
        unban: (ips) => ips.filter((ip) => lists.unban(ip)),
    });

    // Block log aggregation (P4): during an attack every blocked request
    // would print a line. The first block per reason in a 10 s window is
    // logged in full, the rest only counted and summarised. Details stay
    // available per request in the decision log.
    const blockWindow = new Map(); // reason -> count after the first
    function logBlock(decision, ctx) {
        const n = blockWindow.get(decision.reason);
        if (n === undefined) {
            blockWindow.set(decision.reason, 0);
            log.warn('[BLOCK]', decision.reason, decision.rule || '', ctx.ip, ctx.host || '-');
        } else blockWindow.set(decision.reason, n + 1);
    }
    timers.push(
        setInterval(() => {
            for (const [reason, n] of blockWindow) if (n > 0) log.warn('[BLOCK]', reason, `x${n} more in 10 s`);
            blockWindow.clear();
        }, 10000)
    );

    // ---- Proxy server ----
    const decisions = createDecisionLog();
    const botVerifier = options.botVerifier || createVerifier();
    const pipeline = createPipeline({
        botVerifier,
        onHoneypot(ip) {
            const minutes = cfg().honeypotBanMinutes;
            if (minutes > 0) {
                const durationMs = minutes * 60 * 1000;
                if (lists.ban(ip, { source: 'honeypot', reason: 'honeypot', durationMs })) log.warn('[HONEYPOT BAN]', ip, `${minutes} min`);
            }
        },
        ipResolver,
        lists,
        vhosts,
        rateLimiter,
        getConfig: cfg,
        dashboardPort: () => dashboardPort,
        onBlock(decision, ctx) {
            metrics.requestBlocked(decision.reason, ctx.ip);
            if (decision.reason !== 'host.unknown') logBlock(decision, ctx);
        },
        onWafMatch(rule, ctx) {
            log.warn('[WAF MONITOR]', rule, ctx.ip, ctx.host || '-');
        },
    });

    function sendRejection(res, decision) {
        const ctx = decision.ctx;
        // Cheap rejection (P11): clients already banned, scanners and direct
        // non-Cloudflare hits get a tiny body instead of the full page; the
        // request ID is still there to contest a block. The connection stays
        // open: behind Cloudflare, closing it would only make the edge
        // reconnect to the origin.
        if (CHEAP_REJECT.has(decision.reason)) {
            res.writeHead(decision.status, {
                'Cache-Control': 'no-store',
                'X-Request-Id': ctx.requestId,
                'Content-Type': 'text/plain; charset=utf-8',
            });
            return res.end(t('proxy.blockedShort', { requestId: ctx.requestId }) + '\n');
        }
        if (decision.textKey) {
            res.writeHead(decision.status, {
                'Cache-Control': 'no-store',
                'X-Request-Id': ctx.requestId,
                'Content-Type': 'text/plain; charset=utf-8',
            });
            return res.end(t(decision.textKey));
        }
        return sendError(res, decision.status, ctx, decision.allow ? { Allow: decision.allow } : {});
    }

    function securityHeaders(route) {
        const h = {
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'Permissions-Policy': 'geolocation=(), camera=()',
        };
        // Upstream values win; per-route frameOptions replaces the v2 global DENY.
        const frame = route.options.frameOptions || 'DENY';
        if (frame !== 'off') h['x-frame-options'] = frame;
        return h;
    }

    const proxyServer = http.createServer((req, res) => {
        const reqStartTime = Date.now();
        metrics.requestStarted();
        let proxied = false;
        let finishedHost = null;
        res.once('close', () => {
            metrics.requestFinished(res.statusCode, Date.now() - reqStartTime, finishedHost, proxied);
            if (proxied && !decision.ctx.upstreamFailed && res.headersSent) health.markSuccess(finishedHost);
        });

        const decision = pipeline.evaluate(req);
        finishedHost = decision.ctx.host;
        const ctx = decision.ctx;
        ctx.requestId = crypto.randomUUID();
        res.setHeader('X-Request-Id', ctx.requestId);
        decisions.record(ctx.requestId, decision, req);
        const { ip, host, route } = ctx;

        // The dpsession API lives on its own domain, which need not be a vhost.
        // It only runs after the IP, blacklist, origin and rate-limit checks.
        if ((decision.action === 'proxy' || decision.reason === 'host.unknown') && dpSessionApi.matches(req, host)) {
            return dpSessionApi.handle(req, res, ip);
        }
        if (decision.action === 'reject') return sendRejection(res, decision);

        const maxBody = route.options.maxBodyBytes ?? cfg().maxBodyBytes;
        const declared = Number(req.headers['content-length'] || 0);
        if (maxBody && declared > maxBody) return sendError(res, 413, ctx, { Connection: 'close' });

        const dpSessionId = getDpSession(ip, req);
        if (cfg().enableAccessLogs) logRequest(ip, req.method, host, req.url, dpSessionId);

        ctx.responseHeaders = securityHeaders(route);
        ctx.maxBodyBytes = maxBody;
        // Circuit breaker: a target known to be down fails fast.
        if (health.isDown(host)) return sendError(res, 502, ctx);
        proxied = true;
        forwarder.web(req, res, route, ctx);
    });

    // Timeouts and limits (B16). keepAliveTimeout stays above Cloudflare's
    // usual reuse so the origin does not drop sockets Cloudflare still uses.
    proxyServer.keepAliveTimeout = 75000;
    proxyServer.headersTimeout = 80000;
    proxyServer.requestTimeout = 300000;
    proxyServer.maxHeadersCount = 200;
    proxyServer.on('clientError', (err, socket) => {
        if (socket.writable && !socket.destroyed) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        else socket.destroy();
    });

    // Upgraded (WebSocket) sockets are not covered by closeAllConnections(),
    // so track every client socket to be able to shut down cleanly.
    const clientSockets = new Set();
    proxyServer.on('connection', (socket) => {
        clientSockets.add(socket);
        metrics.connectionOpened();
        socket.on('close', () => {
            clientSockets.delete(socket);
            metrics.connectionClosed();
        });
    });

    // Per-IP cap on open WebSocket connections (B16).
    const wsPerIp = new Map();
    proxyServer.on('upgrade', (req, socket, head) => {
        socket.on('error', (e) => log.warn('[WS SOCKET ERROR]', e.code || e.message));
        const decision = pipeline.evaluate(req);
        decision.ctx.requestId = crypto.randomUUID();
        decisions.record(decision.ctx.requestId, decision, req);
        const reject = (status) =>
            socket.end('HTTP/1.1 ' + status + ' ' + http.STATUS_CODES[status] + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        if (decision.action === 'reject') return reject(decision.status);
        const ip = decision.ctx.ip;
        const open = wsPerIp.get(ip) || 0;
        if (open >= (cfg().maxWebSocketsPerIp || 50)) return reject(429);
        wsPerIp.set(ip, open + 1);
        socket.once('close', () => {
            const n = (wsPerIp.get(ip) || 1) - 1;
            if (n <= 0) wsPerIp.delete(ip);
            else wsPerIp.set(ip, n);
        });
        if (health.isDown(decision.ctx.host)) return reject(502);
        forwarder.ws(req, socket, head, decision.ctx.route, decision.ctx);
    });

    // ---- Dashboard ----
    // Cloudflare API call; resolves { status, body } and never rejects on HTTP errors.
    function cloudflareApi(method, apiPath, payload) {
        const data = payload ? JSON.stringify(payload) : null;
        return new Promise((resolve, reject) => {
            const req = https.request(
                {
                    method,
                    hostname: 'api.cloudflare.com',
                    path: `/client/v4${apiPath}`,
                    timeout: 15000,
                    headers: {
                        Authorization: `Bearer ${cfg().cfApiToken}`,
                        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}),
                    },
                },
                (res) => {
                    let body = '';
                    res.setEncoding('utf8');
                    res.on('data', (c) => {
                        if (body.length < 1024 * 1024) body += c;
                    });
                    res.on('end', () => resolve({ status: res.statusCode, body }));
                }
            );
            req.on('timeout', () => req.destroy(new Error('timeout')));
            req.on('error', reject);
            req.end(data);
        });
    }

    // Creates a proxied A record unless one with this name already exists.
    async function createCloudflareRecord(domain) {
        const c = cfg();
        if (!(c.enableCloudflare && c.cfApiToken && c.cfZoneId && c.serverPublicIp)) return;
        const zone = `/zones/${encodeURIComponent(c.cfZoneId)}/dns_records`;
        try {
            const found = await cloudflareApi('GET', `${zone}?name=${encodeURIComponent(domain)}`);
            if (found.status === 200) {
                const records = JSON.parse(found.body).result || [];
                if (records.some((r) => ['A', 'AAAA', 'CNAME'].includes(r.type))) {
                    log.info('[CLOUDFLARE] DNS record already exists:', domain);
                    return;
                }
            }
            const wanted = [['A', c.serverPublicIp]];
            if (c.serverPublicIpv6) wanted.push(['AAAA', c.serverPublicIpv6]);
            for (const [type, content] of wanted) {
                const res = await cloudflareApi('POST', zone, { type, name: domain, content, proxied: true, comment: CF_COMMENT });
                if (res.status === 200 || res.status === 201) log.info('[CLOUDFLARE] DNS record created:', type, domain);
                else log.error('[CLOUDFLARE ERROR]', res.status, res.body.slice(0, 500));
            }
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
        }
    }

    const audit = createAuditLog({ file: path.join(dataDir, 'audit.log'), log });
    writers.push(audit);
    // On route removal, delete only the records dasiiproxy created itself
    // (marked by their comment); hand-made records are never touched.
    async function deleteCloudflareRecords(domain) {
        const c = cfg();
        if (!(c.enableCloudflare && c.cfApiToken && c.cfZoneId)) return;
        const zone = `/zones/${encodeURIComponent(c.cfZoneId)}/dns_records`;
        try {
            const found = await cloudflareApi('GET', `${zone}?name=${encodeURIComponent(domain)}`);
            if (found.status !== 200) return log.error('[CLOUDFLARE ERROR]', found.status, found.body.slice(0, 500));
            for (const r of JSON.parse(found.body).result || []) {
                if (r.comment !== CF_COMMENT || !/^[a-f0-9]{32}$/.test(String(r.id))) continue;
                const del = await cloudflareApi('DELETE', `${zone}/${r.id}`);
                if (del.status === 200) log.info('[CLOUDFLARE] DNS record deleted:', r.type, domain);
                else log.error('[CLOUDFLARE ERROR]', del.status, del.body.slice(0, 500));
            }
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
        }
    }

    const auth = createAuth();
    const authSweep = setInterval(() => auth.sweep(), 60 * 1000);
    authSweep.unref();
    timers.push(authSweep);

    const dashboardServer = createDashboardServer({
        settings,
        auth,
        lists,
        vhosts,
        dpSessions: sessionsView,
        log,
        metrics,
        decisions,
        pipeline,
        health,
        onVhostRemoved: (domain) => deleteCloudflareRecords(domain),
        audit,
        reload: () => reload(),
        logsDir,
        assetsDir,
        ipResolver,
        version,
        generateApiKey,
        onVhostAdded: createCloudflareRecord,
        getDashboardPort: () => dashboardPort,
        isReady: () => ready,
    });

    function detectPublicIp() {
        if (cfg().serverPublicIp) return;
        https
            .get('https://api.ipify.org', (res) => {
                let ip = '';
                res.on('data', (d) => (ip += d));
                res.on('end', () => {
                    const clean = canonicalIp(ip.trim());
                    if (clean && !clean.includes(':')) {
                        try {
                            settings.update({ serverPublicIp: clean });
                            log.info('[AUTO-IP] public IP detected:', clean);
                        } catch (e) {
                            log.error('[AUTO-IP ERROR]', e.message);
                        }
                    }
                });
            })
            .on('error', (e) => log.error('[AUTO-IP ERROR]', e.message));
    }

    function listen(server, port, host) {
        return new Promise((resolve, reject) => {
            server.once('error', reject);
            server.listen(port, host, () => {
                server.off('error', reject);
                resolve(server.address().port);
            });
        });
    }

    let ready = false;
    async function start({
        proxyPort = 80,
        proxyHost = '0.0.0.0',
        dashboardPort: dPort = cfg().dashboardPort,
        dashboardHost = cfg().dashboardHost,
    } = {}) {
        startWatchers();
        if (options.healthChecks !== false) health.start();
        if (options.detectPublicIp !== false) detectPublicIp();
        if (options.refreshCloudflareRanges !== false && cfg().cloudflareIpRefresh !== false) {
            ipResolver.refresh();
            const timer = setInterval(() => ipResolver.refresh(), 24 * 60 * 60 * 1000);
            timer.unref();
            timers.push(timer);
        }
        if (!cfg().dashboardPasswordHash) {
            log.warn('[DASHBOARD] no password set; run: node bin/dasiiproxy.js set-password');
        }
        const ports = {
            proxy: await listen(proxyServer, proxyPort, proxyHost),
            dashboard: await listen(dashboardServer, dPort, dashboardHost),
        };
        dashboardPort = ports.dashboard;
        ready = true;
        log.info('[START] dasiiproxy', version, 'proxy:', ports.proxy, 'dashboard:', `${dashboardHost}:${ports.dashboard}`);
        return ports;
    }

    // Re-reads config.json, secrets, vhosts.json and blacklist.json (SIGHUP).
    function reload() {
        try {
            settings.load();
        } catch (e) {
            log.error('[CONFIG ERROR]', e.message);
        }
        vhosts.load();
        banStore.load();
        log.info('[RELOAD] configuration reloaded');
    }

    async function close() {
        for (const timer of timers) clearInterval(timer);
        health.stop();
        for (const w of watchers) w.close();
        forwarder.close();
        const stop = (s) =>
            new Promise((resolve) => {
                if (!s.listening) return resolve();
                s.close(() => resolve());
                s.closeAllConnections();
            });
        const stopped = Promise.all([stop(proxyServer), stop(dashboardServer)]);
        for (const socket of clientSockets) socket.destroy();
        await stopped;
        metricsWriter.schedule();
        await Promise.all(writers.map((w) => w.flush()));
        metrics.close();
    }

    return { proxyServer, dashboardServer, start, close, reload, log, ipResolver, settings, auth, getConfig: cfg };
}

module.exports = { createApp };
