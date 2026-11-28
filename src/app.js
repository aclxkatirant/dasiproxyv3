'use strict';

// dasiiproxy application factory.
// createApp() builds the proxy server and the dashboard server without
// listening, so tests can start isolated instances on random ports.

const http = require('http');
const https = require('https');
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const httpProxy = require('http-proxy');
const { createLogger } = require('./logging/logger');
const { createIpResolver, canonicalIp } = require('./security/ip');
const { createVhostStore } = require('./config/vhosts');
const { createPipeline } = require('./proxy/pipeline');
const { createDebouncedWriter, writeJsonAtomic } = require('./util/atomic-write');
const { t } = require('./i18n');

const ROOT_DIR = path.join(__dirname, '..');
const ERROR_CODES = [400, 401, 403, 404, 429, 500, 502, 503, 504, 505];
const MAX_FINGERPRINT_PART = 512;

function readJson(file, fallback) {
    try {
        if (!fs.existsSync(file)) {
            fs.writeFileSync(file, JSON.stringify(fallback, null, 4));
            return { value: fallback };
        }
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

    const configPath = path.join(dataDir, 'config.json');
    let config = JSON.parse(fs.readFileSync(configPath, 'utf8'));

    function persistConfig() {
        writeJsonAtomic(configPath, config);
    }

    const ipResolver = createIpResolver({ getSettings: () => config, dataDir, log, fetcher: options.fetcher });
    function getClientIp(req) {
        return ipResolver.resolve(req).ip;
    }

    function sanitizeIpList(list) {
        if (!Array.isArray(list)) return [];
        return Array.from(new Set(list.map(canonicalIp).filter(Boolean)));
    }

    let whitelist = new Set();
    function loadWhitelist() {
        whitelist = new Set(sanitizeIpList(config.ipWhitelist));
        config.ipWhitelist = Array.from(whitelist);
    }
    function isWhitelisted(ip) {
        return whitelist.has(ip);
    }
    function saveWhitelist() {
        config.ipWhitelist = Array.from(whitelist);
        persistConfig();
    }

    function applyConfigDefaults() {
        if (!Array.isArray(config.ipWhitelist)) config.ipWhitelist = [];
        if (typeof config.maintenanceMode !== 'boolean') config.maintenanceMode = false;
    }
    applyConfigDefaults();
    loadWhitelist();

    const hotDomainDetect = config.hotDomainDetect;
    const enableAccessLogs = config.enableAccessLogs;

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
    const errorPagesDir = path.join(assetsDir, 'staticPages');
    for (const code of ERROR_CODES) {
        let content = null;
        try {
            content = fs.readFileSync(path.join(errorPagesDir, `${code}.html`), 'utf8');
        } catch {
            // page missing: plain fallback below
        }
        staticPagesCache[code] = content || `Error ${code}`;
    }
    function errorPage(code) {
        if (config.preferDefaultStaticPages === false) return undefined;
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
        if (!config.discordWebhook || !config.discordWebhook.startsWith('https://')) return;
        const now = Date.now();
        const lastAlert = discordAlertCooldown.get(domain) || 0;
        if (now - lastAlert < 5 * 60 * 1000) return;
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
        const webhookReq = https.request(config.discordWebhook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
        });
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

    // ---- Lists ----
    const blacklistPath = path.join(dataDir, 'blacklist.json');
    let blacklist = new Set();
    const blacklistWriter = createDebouncedWriter(blacklistPath, () => JSON.stringify(Array.from(blacklist), null, 4), {
        delayMs: 200,
        onError: (e) => log.error('[BLACKLIST ERROR] save failed:', e.message),
    });
    writers.push(blacklistWriter);
    function loadBlacklist() {
        const { value, error } = readJson(blacklistPath, []);
        if (error) {
            log.error('[BLACKLIST ERROR] blacklist.json could not be read:', error.message);
            return;
        }
        blacklist = new Set(sanitizeIpList(value));
        log.info('[BLACKLIST] loaded', blacklist.size, 'IP(s)');
    }
    const saveBlacklist = () => blacklistWriter.schedule();
    loadBlacklist();

    const lists = { isWhitelisted, isBlacklisted: (ip) => blacklist.has(ip) };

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
    const dashboardExemptIPs = new Set();

    // ---- dasii Adaptive Traffic Router (ATR): visit stats and priority sites ----
    let visitStats = readJson(path.join(dataDir, 'visit_stats.json'), {}).value || {};
    const topSites = new Set(readJson(path.join(dataDir, 'priority_sites.json'), []).value || []);
    function recordVisit(host) {
        visitStats[host] = (visitStats[host] || 0) + 1;
    }

    const rateLimiter = {
        isLimited(ip) {
            if (dashboardExemptIPs.has(ip)) return false;
            if (rateLimit.size > 10000) rateLimit.clear();
            const record = rateLimit.get(ip);
            if (!record) {
                rateLimit.set(ip, { count: 1, time: Date.now() });
                return false;
            }
            record.count++;
            if (record.count > LIMIT * 5 && !blacklist.has(ip)) {
                blacklist.add(ip);
                saveBlacklist();
                log.warn('[AUTO BAN]', ip);
            }
            return record.count > LIMIT;
        },
        allowPriority(host) {
            return Boolean(config.enablePriorityByTraffic && options.isHighTraffic && topSites.has(host));
        },
    };

    // ---- Vhosts ----
    const vhostsPath = path.join(dataDir, 'vhosts.json');
    const vhosts = createVhostStore({ file: vhostsPath, log });
    vhosts.load();

    function reloadConfigFromDisk() {
        try {
            config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
            applyConfigDefaults();
            loadWhitelist();
            log.info('[CONFIG] config.json reloaded');
        } catch (e) {
            log.error('[CONFIG ERROR]', e.message);
        }
    }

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
        watch(blacklistPath, loadBlacklist);
        watch(configPath, reloadConfigFromDisk);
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

    const stats = { totalRequests: 0, aiBotBlocks: 0, totalResponseTime: 0, completedRequests: 0 };

    function handleDpSessionApi(req, res, host) {
        const urlParams = new URL(req.url, `http://${host}`).searchParams;
        const banUUID = urlParams.get('ban');
        const unbanUUID = urlParams.get('unban');
        const auth = urlParams.get('auth');

        if (auth !== config.dpSessionApiKey) {
            res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end(t('dpsession.authMismatch'));
        }
        const target = banUUID || unbanUUID;
        if (!target) {
            res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end(t('dpsession.missingParam'));
        }
        const changed = [];
        for (const [fingerprint, sid] of dpSessions.entries()) {
            if (sid !== target) continue;
            const ip = fingerprint.split('|')[0];
            if (banUUID && !blacklist.has(ip)) {
                blacklist.add(ip);
                changed.push(ip);
            } else if (!banUUID && blacklist.has(ip)) {
                blacklist.delete(ip);
                changed.push(ip);
            }
        }
        if (changed.length > 0) saveBlacklist();
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end(t(banUUID ? 'dpsession.banned' : 'dpsession.unbanned', { sid: target, ips: changed.join(', ') }));
    }

    // ---- Proxy server ----
    const pipeline = createPipeline({
        ipResolver,
        lists,
        vhosts,
        rateLimiter,
        getConfig: () => config,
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

    function isDpSessionApi(req, host) {
        return config.enableDpSessionApi && host && host === config.dpSessionApiDomain && req.url.startsWith('/dpsession/api/');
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
        if (decision.reason === 'host.unknown' && isDpSessionApi(req, host)) return handleDpSessionApi(req, res, host);
        if (decision.action === 'reject') return sendRejection(res, decision);
        if (isDpSessionApi(req, host)) return handleDpSessionApi(req, res, host);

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
    const loginRateLimit = new Map();
    function isLoginRateLimited(ip) {
        const now = Date.now();
        const record = loginRateLimit.get(ip) || { count: 0, time: now };
        if (now - record.time > 60000) {
            record.count = 0;
            record.time = now;
        }
        record.count++;
        loginRateLimit.set(ip, record);
        return record.count > 5;
    }

    function todayLogFile() {
        return path.join(logsDir, `access-${new Date().toISOString().slice(0, 10)}.log`);
    }

    function createCloudflareRecord(domain) {
        if (!(config.enableCloudflare && config.cfApiToken && config.cfZoneId && config.serverPublicIp)) return;
        const cfData = JSON.stringify({
            type: 'A',
            name: domain,
            content: config.serverPublicIp,
            proxied: true,
            comment: 'Added via dasiiproxy',
        });
        const cfReq = https.request(
            {
                method: 'POST',
                hostname: 'api.cloudflare.com',
                path: `/client/v4/zones/${encodeURIComponent(config.cfZoneId)}/dns_records`,
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${config.cfApiToken}`,
                    'Content-Length': Buffer.byteLength(cfData),
                },
            },
            (cfRes) => {
                let cfBody = '';
                cfRes.on('data', (chunk) => (cfBody += chunk));
                cfRes.on('end', () => {
                    if (cfRes.statusCode === 200 || cfRes.statusCode === 201) {
                        log.info('[CLOUDFLARE] DNS record created:', domain);
                    } else {
                        log.error('[CLOUDFLARE ERROR]', cfRes.statusCode, cfBody.slice(0, 500));
                    }
                });
            }
        );
        cfReq.on('error', (err) => log.error('[CLOUDFLARE ERROR] request failed:', err.message));
        cfReq.end(cfData);
    }

    const dashboardServer = http.createServer((req, res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS, DELETE');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, authorization');
        if (req.method === 'OPTIONS') {
            res.writeHead(204);
            return res.end();
        }

        const realIP = getClientIp(req);
        const json = (code, body) => {
            res.writeHead(code);
            res.end(JSON.stringify(body));
        };
        function parseBody(callback) {
            let body = '';
            req.on('data', (chunk) => (body += chunk));
            req.on('end', () => {
                let data;
                try {
                    data = JSON.parse(body);
                } catch {
                    return json(400, { error: 'Invalid JSON' });
                }
                callback(data || {});
            });
        }

        res.setHeader('Content-Type', 'application/json; charset=utf-8');

        const requestPassword = req.headers['x-dashboard-password'];
        const hasDashboardAuth = requestPassword && requestPassword === config.dashboardPassword;

        if (config.maintenanceMode && !isWhitelisted(realIP)) {
            const isControl =
                req.url === '/api/login' || req.url === '/api/logout' || (req.url.startsWith('/api/') && hasDashboardAuth);
            if (!isControl) {
                res.writeHead(503, { 'Content-Type': 'application/json; charset=utf-8' });
                return res.end(JSON.stringify({ error: 'Maintenance mode active' }));
            }
        }

        if (req.url === '/api/login' && req.method === 'POST') {
            if (isLoginRateLimited(realIP)) return json(429, { error: 'Too many login attempts. Please try again later.' });
            return parseBody((data) => {
                if (data.password && data.password === config.dashboardPassword) {
                    dashboardExemptIPs.add(realIP);
                    return json(200, { success: true });
                }
                return json(401, { error: 'Invalid password' });
            });
        }
        if (req.url === '/api/logout' && req.method === 'POST') {
            dashboardExemptIPs.delete(realIP);
            return json(200, { success: true });
        }
        if (req.url.startsWith('/api/') && !hasDashboardAuth) return json(401, { error: 'Unauthorized' });

        if (req.url === '/api/status' && req.method === 'GET') {
            return json(200, {
                uptime: Math.floor(process.uptime()),
                totalMemory: os.totalmem(),
                freeMemory: os.freemem(),
                loadAvg: os.loadavg(),
                cpus: os.cpus().length,
                connections: dpSessions.size,
                totalRequests: stats.totalRequests,
                aiBotBlocks: stats.aiBotBlocks,
                avgResponseTime: stats.completedRequests
                    ? Math.floor(stats.totalResponseTime / stats.completedRequests)
                    : 0,
                maintenanceMode: Boolean(config.maintenanceMode),
                whitelistCount: whitelist.size,
            });
        }
        if (req.url === '/api/config' && req.method === 'GET') return json(200, config);
        if (req.url === '/api/config' && req.method === 'POST') {
            return parseBody((data) => {
                for (const key in data) config[key] = data[key];
                applyConfigDefaults();
                loadWhitelist();
                persistConfig();
                json(200, { success: true, config });
            });
        }
        if (req.url === '/api/whitelist' && req.method === 'GET') return json(200, Array.from(whitelist));
        if ((req.url === '/api/whitelist/add' || req.url === '/api/whitelist/delete') && req.method === 'POST') {
            return parseBody((data) => {
                const ip = canonicalIp(data.ip);
                if (!ip) return json(400, { error: t('errors.ipInvalid', { ip: String(data.ip ?? '') }) });
                if (req.url.endsWith('/add')) whitelist.add(ip);
                else whitelist.delete(ip);
                saveWhitelist();
                json(200, { success: true, whitelist: Array.from(whitelist) });
            });
        }
        if (req.url === '/api/blacklist' && req.method === 'GET') return json(200, Array.from(blacklist));
        if (req.url === '/api/vhosts' && req.method === 'GET') return json(200, vhosts.toJSON());
        if (req.url === '/api/vhosts/add' && req.method === 'POST') {
            return parseBody((data) => {
                if (!(data.domain && data.port !== undefined)) return json(400, { error: t('errors.domainRequired') });
                const result = vhosts.set(data.domain, data.port);
                if (!result.ok) {
                    const error =
                        result.error === 'port' ? t('errors.portInvalid') : t('errors.domainInvalid', { domain: String(data.domain) });
                    return json(400, { error });
                }
                vhosts.save();
                json(200, { success: true, vhosts: vhosts.toJSON() });
                createCloudflareRecord(result.host);
            });
        }
        if (req.url === '/api/vhosts/delete' && req.method === 'POST') {
            return parseBody((data) => {
                if (!vhosts.remove(data.domain)) return json(404, { error: t('errors.domainNotFound') });
                vhosts.save();
                json(200, { success: true, vhosts: vhosts.toJSON() });
            });
        }
        if (req.url === '/api/logs' && req.method === 'GET') return json(200, log.recent());
        if (req.url === '/api/access-logs' && req.method === 'GET') {
            return fs.readFile(todayLogFile(), 'utf8', (err, data) => {
                if (err) return json(200, []);
                json(200, data.split('\n').filter((l) => l.trim() !== '').slice(-80));
            });
        }
        if (req.url === '/api/sessions' && req.method === 'GET') return json(200, Object.fromEntries(dpSessions));
        if (req.url.startsWith('/api/sessions/logs') && req.method === 'GET') {
            const sid = new URL(req.url, 'http://localhost').searchParams.get('sid');
            return fs.readFile(todayLogFile(), 'utf8', (err, data) => {
                if (err) return json(200, []);
                json(
                    200,
                    data
                        .split('\n')
                        .filter((l) => l.includes(`[SESSION: ${sid}]`) && l.trim() !== '')
                        .slice(-50)
                );
            });
        }
        if (req.url.startsWith('/api/sessions/list') && req.method === 'GET') {
            const urlObj = new URL(req.url, 'http://localhost');
            const page = parseInt(urlObj.searchParams.get('page')) || 1;
            const search = (urlObj.searchParams.get('search') || '').toLowerCase();
            const results = [];
            for (const [fingerprint, sid] of dpSessions.entries()) {
                if (!search || fingerprint.toLowerCase().includes(search) || sid.toLowerCase().includes(search)) {
                    const ip = fingerprint.split('|')[0];
                    results.push({ fingerprint, sid, ip, isBanned: blacklist.has(ip) });
                }
            }
            const total = results.length;
            return json(200, {
                items: results.slice((page - 1) * 20, page * 20),
                total,
                page,
                totalPages: Math.ceil(total / 20) || 1,
            });
        }
        if ((req.url === '/api/sessions/ban' || req.url === '/api/sessions/unban') && req.method === 'POST') {
            return parseBody((data) => {
                const ip = canonicalIp(data.ip);
                if (!ip) return json(400, { error: t('errors.ipInvalid', { ip: String(data.ip ?? '') }) });
                if (req.url.endsWith('/ban')) blacklist.add(ip);
                else blacklist.delete(ip);
                saveBlacklist();
                json(200, { success: true });
            });
        }
        return fs.readFile(path.join(assetsDir, 'dashboard.html'), 'utf8', (err, content) => {
            if (err) {
                res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
                return res.end('dashboard.html not found');
            }
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
            res.end(content);
        });
    });

    function detectPublicIp() {
        if (config.serverPublicIp) return;
        https
            .get('https://api.ipify.org', (res) => {
                let ip = '';
                res.on('data', (d) => (ip += d));
                res.on('end', () => {
                    const clean = canonicalIp(ip.trim());
                    if (clean && !clean.includes(':')) {
                        config.serverPublicIp = clean;
                        persistConfig();
                        log.info('[AUTO-IP] public IP detected:', clean);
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
        dashboardPort: dPort = 8081,
        dashboardHost = '0.0.0.0',
    } = {}) {
        startWatchers();
        if (options.detectPublicIp !== false) detectPublicIp();
        if (options.refreshCloudflareRanges !== false && config.cloudflareIpRefresh !== false) {
            ipResolver.refresh();
            const timer = setInterval(() => ipResolver.refresh(), 24 * 60 * 60 * 1000);
            timer.unref();
            timers.push(timer);
        }
        const ports = {
            proxy: await listen(proxyServer, proxyPort, proxyHost),
            dashboard: await listen(dashboardServer, dPort, dashboardHost),
        };
        dashboardPort = ports.dashboard;
        log.info('[START] dasiiproxy proxy:', ports.proxy, 'dashboard:', ports.dashboard);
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

    return { proxyServer, dashboardServer, start, close, log, ipResolver, getConfig: () => config };
}

module.exports = { createApp };
