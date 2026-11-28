'use strict';

// dasiiproxy application factory.
// createApp() builds the proxy server and the dashboard server without
// listening, so tests can start isolated instances on random ports.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const httpProxy = require('http-proxy');
const { createLogger } = require('./logging/logger');
const { createIpResolver, canonicalIp } = require('./security/ip');
const { createVhostStore } = require('./config/vhosts');
const { createSettings } = require('./config/settings');
const { createPipeline } = require('./proxy/pipeline');
const { createDebouncedWriter } = require('./util/atomic-write');
const { createDpSessionApi, generateApiKey } = require('./sessions/api');
const { createAuth } = require('./admin/auth');
const { createDashboardServer } = require('./admin/server');
const { hashPasswordSync } = require('./admin/password');
const { t } = require('./i18n');
const { version } = require('../package.json');

const ROOT_DIR = path.join(__dirname, '..');
const ERROR_CODES = [400, 401, 403, 404, 429, 500, 502, 503, 504, 505];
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

    const hotDomainDetect = cfg().hotDomainDetect;
    const enableAccessLogs = cfg().enableAccessLogs;

    const logsDir = path.join(dataDir, 'logs');
    if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir);

    function logRequest(ip, method, host, url, sessionId) {
        const iso = new Date().toISOString();
        const ymd = iso.slice(0, 10);
        const logLine = `[${ymd} ${iso.slice(11, 19)}] [SESSION: ${sessionId}] IP: ${ip} | METHOD: ${method} | URL: ${host}${url}\n`;
        fs.appendFile(path.join(logsDir, `access-${ymd}.log`), logLine, (err) => {
            if (err) log.error('[LOG ERROR]', err.message);
        });
    }

    const staticPagesCache = {};
    for (const code of ERROR_CODES) {
        try {
            staticPagesCache[code] = fs.readFileSync(path.join(assetsDir, 'staticPages', `${code}.html`), 'utf8');
        } catch {
            staticPagesCache[code] = `Error ${code}`;
        }
    }
    function errorPage(code) {
        if (cfg().preferDefaultStaticPages === false) return undefined;
        return staticPagesCache[code];
    }

    const proxy = httpProxy.createProxyServer({
        proxyTimeout: 30000,
        timeout: 30000,
        changeOrigin: true,
        xfwd: true,
        selfHandleResponse: true,
    });

    const discordAlertCooldown = new Map();
    function notifyDiscordWebhook(domain, errMessage) {
        const webhook = cfg().discordWebhook;
        if (!webhook || !webhook.startsWith('https://')) return;
        const now = Date.now();
        if (now - (discordAlertCooldown.get(domain) || 0) < 5 * 60 * 1000) return;
        discordAlertCooldown.set(domain, now);

        const embed = {
            content: '@here',
            embeds: [
                {
                    title: t('notify.alertTitle'),
                    color: 0xff0000,
                    fields: [
                        { name: t('notify.domain'), value: `\`${domain}\``, inline: true },
                        { name: t('notify.time'), value: `\`${new Date().toLocaleString('tr-TR')}\``, inline: true },
                        { name: t('notify.error'), value: `\`${errMessage}\``, inline: false },
                    ],
                    footer: { text: t('notify.footer') },
                },
            ],
        };
        const webhookReq = https.request(webhook, { method: 'POST', headers: { 'Content-Type': 'application/json' } });
        webhookReq.on('error', (e) => log.error('[DISCORD WEBHOOK ERROR]', e.message));
        webhookReq.end(JSON.stringify(embed));
    }

    proxy.on('error', (err, req, res) => {
        const host = (req.headers.host || '').split(':')[0] || '-';
        log.error('[PROXY ERROR]', host, err.message);
        notifyDiscordWebhook(host, err.code || 'upstream error');
        // For WebSocket upgrades `res` is the client socket, not a response.
        if (typeof res.writeHead !== 'function') {
            if (!res.destroyed) res.destroy();
            return;
        }
        if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        }
        res.end(errorPage(502) || 'Bad Gateway');
    });

    proxy.on('proxyRes', (proxyRes, req, res) => {
        const page = errorPage(proxyRes.statusCode);
        if (page) {
            proxyRes.resume(); // drain the upstream body so the socket is freed
            res.writeHead(proxyRes.statusCode, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
            return res.end(page);
        }
        res.writeHead(proxyRes.statusCode, proxyRes.headers);
        proxyRes.pipe(res);
    });

    // ---- Blacklist ----
    const blacklistPath = path.join(dataDir, 'blacklist.json');
    let blacklist = new Set();
    const blacklistWriter = createDebouncedWriter(blacklistPath, () => JSON.stringify(Array.from(blacklist), null, 4), {
        delayMs: 200,
        onError: (e) => log.error('[BLACKLIST ERROR] save failed:', e.message),
    });
    writers.push(blacklistWriter);
    function loadBlacklist() {
        const { value, error } = readJson(blacklistPath, []);
        if (error || !Array.isArray(value)) {
            log.error('[BLACKLIST ERROR] blacklist.json could not be read:', error ? error.message : 'not an array');
            return;
        }
        blacklist = new Set(value.map(canonicalIp).filter(Boolean));
        log.info('[BLACKLIST] loaded', blacklist.size, 'IP(s)');
    }
    loadBlacklist();

    const lists = {
        isWhitelisted: (ip) => cfg().ipWhitelist.includes(ip),
        isBlacklisted: (ip) => blacklist.has(ip),
        blacklistArray: () => Array.from(blacklist),
        ban(ip) {
            if (blacklist.has(ip)) return false;
            blacklist.add(ip);
            blacklistWriter.schedule();
            return true;
        },
        unban(ip) {
            if (!blacklist.delete(ip)) return false;
            blacklistWriter.schedule();
            return true;
        },
    };

    // ---- Rate limit (v2 behaviour; reworked in Phase 1) ----
    const rateLimit = new Map();
    const LIMIT = 120;
    const WINDOW = 60 * 1000;
    timers.push(
        setInterval(() => {
            const now = Date.now();
            for (const [ip, data] of rateLimit.entries()) {
                if (now - data.time > WINDOW) rateLimit.delete(ip);
            }
        }, 30000)
    );

    // ---- dasii Adaptive Traffic Router (ATR): visit stats and priority sites ----
    const visitStats = readJson(path.join(dataDir, 'visit_stats.json'), {}).value || {};
    const topSites = new Set(readJson(path.join(dataDir, 'priority_sites.json'), []).value || []);
    function recordVisit(host) {
        visitStats[host] = (visitStats[host] || 0) + 1;
    }

    const rateLimiter = {
        isLimited(ip) {
            if (rateLimit.size > 10000) rateLimit.clear();
            const record = rateLimit.get(ip);
            if (!record) {
                rateLimit.set(ip, { count: 1, time: Date.now() });
                return false;
            }
            record.count++;
            if (record.count > LIMIT * 5 && lists.ban(ip)) log.warn('[AUTO BAN]', ip);
            return record.count > LIMIT;
        },
        allowPriority(host) {
            return Boolean(cfg().enablePriorityByTraffic && options.isHighTraffic && topSites.has(host));
        },
    };

    // ---- Vhosts ----
    const vhostsPath = path.join(dataDir, 'vhosts.json');
    const vhosts = createVhostStore({ file: vhostsPath, log });
    vhosts.load();

    function startWatchers() {
        if (!hotDomainDetect) return;
        const watch = (file, fn) => {
            try {
                const w = fs.watch(file, (eventType) => {
                    if (eventType === 'change') setTimeout(fn, 100);
                });
                watchers.push(w);
            } catch (e) {
                log.error('[WATCH ERROR]', file, e.message);
            }
        };
        watch(vhostsPath, () => vhosts.load());
        if (fs.existsSync(blacklistPath)) watch(blacklistPath, loadBlacklist);
        watch(settings.paths.configPath, () => {
            try {
                settings.load();
                log.info('[CONFIG] config.json reloaded');
            } catch (e) {
                log.error('[CONFIG ERROR]', e.message);
            }
        });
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
        if (dpSessions.size >= 50000) dpSessions.clear();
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

    const stats = { totalRequests: 0, aiBotBlocks: 0, totalResponseTime: 0, completedRequests: 0 };

    const dpSessionApi = createDpSessionApi({
        getConfig: cfg,
        log,
        findIpsForSession(sid) {
            const ips = new Set();
            for (const [fingerprint, id] of dpSessions) if (id === sid) ips.add(fingerprint.split('|')[0]);
            return Array.from(ips);
        },
        ban: (ips) => ips.filter((ip) => lists.ban(ip)),
        unban: (ips) => ips.filter((ip) => lists.unban(ip)),
    });

    // ---- Proxy server ----
    const pipeline = createPipeline({
        ipResolver,
        lists,
        vhosts,
        rateLimiter,
        getConfig: cfg,
        dashboardPort: () => dashboardPort,
        onBlock(decision, ctx) {
            if (decision.reason === 'bot.ai') stats.aiBotBlocks++;
            if (decision.reason !== 'host.unknown') log.warn('[BLOCK]', decision.reason, ctx.ip, ctx.host || '-');
        },
    });

    function sendRejection(res, decision) {
        const headers = { 'Cache-Control': 'no-store' };
        if (decision.status === 429) headers['Retry-After'] = '60';
        if (decision.status === 503) headers['Retry-After'] = '300';
        if (decision.textKey) {
            res.writeHead(decision.status, { ...headers, 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end(t(decision.textKey));
        }
        res.writeHead(decision.status, { ...headers, 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(errorPage(decision.status) || http.STATUS_CODES[decision.status]);
    }

    const proxyServer = http.createServer((req, res) => {
        stats.totalRequests++;
        const reqStartTime = Date.now();
        res.on('finish', () => {
            stats.completedRequests++;
            stats.totalResponseTime += Date.now() - reqStartTime;
        });

        const decision = pipeline.evaluate(req);
        const { ip, host, route } = decision.ctx;

        // The dpsession API lives on its own domain, which need not be a vhost.
        // It only runs after the IP, blacklist, origin and rate-limit checks.
        if ((decision.action === 'proxy' || decision.reason === 'host.unknown') && dpSessionApi.matches(req, host)) {
            return dpSessionApi.handle(req, res, ip);
        }
        if (decision.action === 'reject') return sendRejection(res, decision);

        recordVisit(host);
        const dpSessionId = getDpSession(ip, req);
        if (enableAccessLogs) logRequest(ip, req.method, host, req.url, dpSessionId);

        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Permissions-Policy', 'geolocation=(), camera=()');
        proxy.web(req, res, { target: route.target });
    });

    proxyServer.keepAliveTimeout = 75000;
    proxyServer.headersTimeout = 80000;

    // Upgraded (WebSocket) sockets are not covered by closeAllConnections(),
    // so track every client socket to be able to shut down cleanly.
    const clientSockets = new Set();
    proxyServer.on('connection', (socket) => {
        clientSockets.add(socket);
        socket.on('close', () => clientSockets.delete(socket));
    });

    proxyServer.on('upgrade', (req, socket, head) => {
        socket.on('error', (e) => log.warn('[WS SOCKET ERROR]', e.code || e.message));
        const decision = pipeline.evaluate(req);
        if (decision.action === 'reject') {
            const status = decision.status;
            socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
            return;
        }
        proxy.ws(req, socket, head, { target: decision.ctx.route.target });
    });

    // ---- Dashboard ----
    function createCloudflareRecord(domain) {
        const c = cfg();
        if (!(c.enableCloudflare && c.cfApiToken && c.cfZoneId && c.serverPublicIp)) return;
        const cfData = JSON.stringify({ type: 'A', name: domain, content: c.serverPublicIp, proxied: true, comment: 'Added via dasiiproxy' });
        const cfReq = https.request(
            {
                method: 'POST',
                hostname: 'api.cloudflare.com',
                path: `/client/v4/zones/${encodeURIComponent(c.cfZoneId)}/dns_records`,
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${c.cfApiToken}`,
                    'Content-Length': Buffer.byteLength(cfData),
                },
            },
            (cfRes) => {
                let cfBody = '';
                cfRes.on('data', (chunk) => (cfBody += chunk));
                cfRes.on('end', () => {
                    if (cfRes.statusCode === 200 || cfRes.statusCode === 201) log.info('[CLOUDFLARE] DNS record created:', domain);
                    else log.error('[CLOUDFLARE ERROR]', cfRes.statusCode, cfBody.slice(0, 500));
                });
            }
        );
        cfReq.on('error', (err) => log.error('[CLOUDFLARE ERROR] request failed:', err.message));
        cfReq.end(cfData);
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
        stats,
        logsDir,
        assetsDir,
        ipResolver,
        version,
        generateApiKey,
        onVhostAdded: createCloudflareRecord,
        getDashboardPort: () => dashboardPort,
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

    async function start({
        proxyPort = 80,
        proxyHost = '0.0.0.0',
        dashboardPort: dPort = cfg().dashboardPort,
        dashboardHost = cfg().dashboardHost,
    } = {}) {
        startWatchers();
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
        log.info('[START] dasiiproxy', version, 'proxy:', ports.proxy, 'dashboard:', `${dashboardHost}:${ports.dashboard}`);
        return ports;
    }

    async function close() {
        for (const timer of timers) clearInterval(timer);
        for (const w of watchers) w.close();
        proxy.close();
        const stop = (s) =>
            new Promise((resolve) => {
                if (!s.listening) return resolve();
                s.close(() => resolve());
                s.closeAllConnections();
            });
        const stopped = Promise.all([stop(proxyServer), stop(dashboardServer)]);
        for (const socket of clientSockets) socket.destroy();
        await stopped;
        await Promise.all(writers.map((w) => w.flush()));
    }

    return { proxyServer, dashboardServer, start, close, log, ipResolver, settings, auth, getConfig: cfg };
}

module.exports = { createApp };
