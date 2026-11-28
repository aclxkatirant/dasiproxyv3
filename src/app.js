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

const ROOT_DIR = path.join(__dirname, '..');
const ERROR_CODES = [400, 401, 403, 404, 429, 500, 502, 503, 504, 505];

function readJson(file, fallback) {
    try {
        if (!fs.existsSync(file)) {
            fs.writeFileSync(file, JSON.stringify(fallback, null, 4));
            return fallback;
        }
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
        return { __error: e, value: fallback };
    }
}


function createApp(options = {}) {
    const dataDir = options.dataDir || ROOT_DIR;
    const assetsDir = options.assetsDir || ROOT_DIR;
    const log = options.logger || createLogger({ silent: Boolean(options.silent) });
    const timers = [];
    const watchers = [];

    const configPath = path.join(dataDir, 'config.json');
    let config = JSON.parse(fs.readFileSync(configPath, 'utf8'));

    function persistConfig() {
        fs.writeFileSync(configPath, JSON.stringify(config, null, 4));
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
        const date = new Date();
        const ymd = date.toISOString().split('T')[0];
        const time = date.toISOString().split('T')[1].split('.')[0];
        const logLine = `[${ymd} ${time}] [SESSION: ${sessionId}] IP: ${ip} | METHOD: ${method} | URL: ${host}${url}\n`;
        fs.appendFile(path.join(logsDir, `access-${ymd}.log`), logLine, (err) => {
            if (err) log.error('[LOG ERROR]', err.message);
        });
    }

    const staticPagesCache = {};
    const errorPagesDir = path.join(assetsDir, 'staticPages');
    for (const code of ERROR_CODES) {
        let content = null;
        for (const candidate of [path.join(errorPagesDir, `${code}.html`), path.join(assetsDir, `${code}.html`)]) {
            try {
                content = fs.readFileSync(candidate, 'utf8');
                break;
            } catch {
                // try next candidate
            }
        }
        staticPagesCache[code] = content || `Error ${code} / Hatali sayfa dosyasi bulunamadi.`;
    }

    const supportedErrorCodes = new Set(ERROR_CODES.map(String));
    const errorPages = new Proxy(staticPagesCache, {
        get(target, prop) {
            if (!supportedErrorCodes.has(String(prop))) return undefined;
            if (config.preferDefaultStaticPages === false) return undefined;
            return target[prop] || `Error ${prop}`;
        },
    });

    const proxy = httpProxy.createProxyServer({
        proxyTimeout: 30000,
        timeout: 30000,
        changeOrigin: true,
        xfwd: true,
        selfHandleResponse: true,
    });

    const discordAlertCooldown = new Map();
    function notifyDiscordWebhook(domain, errMessage) {
        if (!config.discordWebhook || !config.discordWebhook.startsWith('http')) return;
        const now = Date.now();
        const lastAlert = discordAlertCooldown.get(domain) || 0;
        if (now - lastAlert < 5 * 60 * 1000) return;
        discordAlertCooldown.set(domain, now);

        const embed = {
            content: '@here',
            embeds: [
                {
                    title: 'dasiiProxy Uyarı',
                    color: 0xff0000,
                    fields: [
                        { name: 'Domain', value: `\`${domain}\``, inline: true },
                        { name: 'Zaman', value: `\`${new Date().toLocaleString('tr-TR')}\``, inline: true },
                        { name: 'Hata', value: `\`${errMessage}\``, inline: false },
                    ],
                    footer: { text: 'dasiiproxy v2 - otomatik uyarı sistemi' },
                },
            ],
        };
        const client = config.discordWebhook.startsWith('https') ? https : http;
        const webhookReq = client.request(config.discordWebhook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
        });
        webhookReq.on('error', (e) => log.error('[DISCORD WEBHOOK ERROR]', e.message));
        webhookReq.write(JSON.stringify(embed));
        webhookReq.end();
    }

    proxy.on('error', (err, req, res) => {
        const rawHost = req.headers.host || '';
        const host = rawHost.split(':')[0] || 'Bilinmeyen Domain';
        log.error('[PROXY ERROR]', err.message);
        notifyDiscordWebhook(host, err.message);
        if (!res.headersSent) {
            res.writeHead(503, {
                'Content-Type': 'text/html; charset=utf-8',
                'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
            });
        }
        res.end(errorPages[502] || `502 Bad Gateway - Vhost Offline (${err.message})`);
    });

    proxy.on('proxyRes', (proxyRes, req, res) => {
        if (errorPages[proxyRes.statusCode]) {
            res.writeHead(proxyRes.statusCode, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(errorPages[proxyRes.statusCode]);
        }
        res.writeHead(proxyRes.statusCode, proxyRes.headers);
        proxyRes.pipe(res);
    });

    // Rate limit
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

    const vhostsPath = path.join(dataDir, 'vhosts.json');
    let vhosts = {};
    const blacklistPath = path.join(dataDir, 'blacklist.json');
    let blacklist = new Set();

    const dashboardExemptIPs = new Set();
    function isRateLimited(ip) {
        if (isWhitelisted(ip)) return false;
        if (dashboardExemptIPs.has(ip)) return false;
        if (blacklist.has(ip)) return true;
        if (rateLimit.size > 10000) rateLimit.clear();

        const record = rateLimit.get(ip);
        if (!record) {
            rateLimit.set(ip, { count: 1, time: Date.now() });
            return false;
        }
        record.count++;
        if (record.count > LIMIT * 5) {
            if (!blacklist.has(ip)) {
                blacklist.add(ip);
                saveBlacklist();
                log.info('[AUTO BAN] Aşırı spam algılandı, IP kara listeye alındı:', ip);
            }
            return true;
        }
        return record.count > LIMIT;
    }

    function loadBlacklist() {
        const data = readJson(blacklistPath, []);
        if (data && data.__error) {
            log.error('[BLACKLIST ERROR] blacklist.json okunamadı veya hatalı:', data.__error.message);
            return;
        }
        blacklist = new Set(sanitizeIpList(data));
        log.info('[BLACKLIST] Liste yüklendi. Yasaklı IP sayısı:', blacklist.size);
    }
    function saveBlacklist() {
        try {
            fs.writeFileSync(blacklistPath, JSON.stringify(Array.from(blacklist), null, 4));
        } catch (e) {
            log.error('[BLACKLIST ERROR] Kaydedilemedi:', e.message);
        }
    }

    function loadVhosts() {
        try {
            vhosts = JSON.parse(fs.readFileSync(vhostsPath, 'utf8'));
            log.info('[dasiHotProxy] Domain listesi yüklendi. Aktif domain sayısı:', Object.keys(vhosts).length);
        } catch (e) {
            log.error('[dasiHP ERROR] vhosts.json okunamadı veya JSON hatalı:', e.message);
        }
    }
    function saveVhosts() {
        fs.writeFileSync(vhostsPath, JSON.stringify(vhosts, null, 4));
    }

    loadVhosts();
    loadBlacklist();

    // dasii Adaptive Traffic Router (ATR): visit stats and priority sites.
    const statsPath = path.join(dataDir, 'visit_stats.json');
    const priorityPath = path.join(dataDir, 'priority_sites.json');
    let visitStats = {};
    let topSites = new Set();
    {
        const s = readJson(statsPath, {});
        visitStats = s && s.__error ? {} : s || {};
        const p = readJson(priorityPath, []);
        topSites = new Set(p && p.__error ? [] : p || []);
    }
    function recordVisit(host) {
        if (!host) return;
        visitStats[host] = (visitStats[host] || 0) + 1;
    }

    function reloadConfigFromDisk() {
        try {
            config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
            applyConfigDefaults();
            loadWhitelist();
            log.info('[CONFIG] config.json değişikliği yüklendi.');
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
        watch(vhostsPath, loadVhosts);
        watch(blacklistPath, loadBlacklist);
        watch(configPath, reloadConfigFromDisk);
    }

    const dpSessionsPath = path.join(dataDir, 'dpsessions.json');
    let dpSessions = new Map();
    {
        const d = readJson(dpSessionsPath, {});
        if (d && d.__error) log.error('[dpSession ERROR] dpsessions.json okunamadı:', d.__error.message);
        else dpSessions = new Map(Object.entries(d));
        log.info('[dpSession] Session listesi yüklendi. Kayıtlı session sayısı:', dpSessions.size);
    }
    function saveDpSessions() {
        try {
            fs.writeFileSync(dpSessionsPath, JSON.stringify(Object.fromEntries(dpSessions), null, 4));
        } catch (e) {
            log.error('[dpSession ERROR] Kaydedilemedi:', e.message);
        }
    }
    function getDpSession(ip, req) {
        const ua = req.headers['user-agent'] || 'unknown';
        const acceptLang = req.headers['accept-language'] || 'unknown';
        const fingerprint = `${ip}|${ua}|${acceptLang}`;
        if (dpSessions.size > 50000) {
            dpSessions.clear();
            saveDpSessions();
        }
        if (dpSessions.has(fingerprint)) return dpSessions.get(fingerprint);
        const sessionId = crypto.randomUUID();
        dpSessions.set(fingerprint, sessionId);
        saveDpSessions();
        return sessionId;
    }

    const stats = { totalRequests: 0, aiBotBlocks: 0, totalResponseTime: 0, completedRequests: 0 };

    function sendPage(res, code, contentType = 'text/html; charset=utf-8') {
        res.writeHead(code, { 'Content-Type': contentType });
        return res.end(errorPages[code]);
    }

    function handleDpSessionApi(req, res, host) {
        const urlParams = new URL(req.url, `http://${host}`).searchParams;
        const banUUID = urlParams.get('ban');
        const unbanUUID = urlParams.get('unban');
        const auth = urlParams.get('auth');

        if (auth !== config.dpSessionApiKey) {
            res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end('Geçersiz Yetki Kodu (Auth Mismatch)');
        }
        const target = banUUID || unbanUUID;
        if (!target) {
            res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end('Geçersiz İstek (Parametre Eksik)');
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
        return res.end(
            banUUID
                ? `Session [ ${banUUID} ] BANLANDI. Yasaklanan IP'ler: ${changed.join(', ')}`
                : `Session [ ${unbanUUID} ] BAN KALDIRILDI. Izin acilan IP'ler: ${changed.join(', ')}`
        );
    }

    const proxyServer = http.createServer((req, res) => {
        stats.totalRequests++;
        const reqStartTime = Date.now();
        res.on('finish', () => {
            stats.completedRequests++;
            stats.totalResponseTime += Date.now() - reqStartTime;
        });

        const rawHost = req.headers.host || '';
        const host = rawHost.split(':')[0];
        const targetPort = vhosts[host];
        const client = ipResolver.resolve(req);
        const realIP = client.ip;
        const dpSessionId = getDpSession(realIP, req);
        recordVisit(host);

        if (config.enableDpSessionApi && host === config.dpSessionApiDomain && req.url.startsWith('/dpsession/api/')) {
            return handleDpSessionApi(req, res, host);
        }

        if (enableAccessLogs) logRequest(realIP, req.method, host, req.url, dpSessionId);

        if (config.maintenanceMode && !isWhitelisted(realIP) && targetPort !== '8081') return sendPage(res, 503);

        if (blacklist.has(realIP) && !isWhitelisted(realIP)) {
            log.warn('[dasiproxy BL] HTTP İstemi reddedildi:', realIP);
            return sendPage(res, 403);
        }

        // Only traffic whose TCP peer is Cloudflare (or a trusted proxy that
        // forwarded CF-Connecting-IP) passes; a cf-ray header alone proves nothing.
        if (ipResolver.requireCloudflare() && !client.viaCloudflare) return sendPage(res, 403);

        if (!host || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return sendPage(res, 403);

        try {
            const urlDecoded = decodeURIComponent(req.url).toLowerCase();
            const wafPatterns = /(\.\.\/|\.env|union\s+select|<script>|javascript:|base64_decode|etc\/passwd)/i;
            if (wafPatterns.test(urlDecoded)) {
                log.warn('[WAF BLOCKED]', realIP, req.url);
                return sendPage(res, 403);
            }
        } catch {
            return sendPage(res, 400);
        }

        if (isRateLimited(realIP)) {
            const hostIsTop = topSites.has(host);
            if (!(config.enablePriorityByTraffic && options.isHighTraffic && hostIsTop)) {
                log.warn('[RATE LIMIT]', realIP);
                return sendPage(res, 429);
            }
            log.info('[PRIORITY ALLOW]', host, realIP);
        }

        if (!['GET', 'POST', 'HEAD', 'OPTIONS'].includes(req.method)) return sendPage(res, 403);

        const ua = req.headers['user-agent'];
        if (!ua || ua.length < 5) return sendPage(res, 403);

        if (config.blockAIBots) {
            const aiPattern =
                /(claude|searchbot|gptbot|chatgpt|anthropic|bytespider|diffbot|applebot|amazonbot|perplexity|meta-externalfetcher|meta-externalagent|oai-searchbot|bingbot|googlebot|google-cloudvertexbot|googleother|duckassistbot|petalbot|tiktokspider|ccbot)/i;
            if (aiPattern.test(ua)) {
                stats.aiBotBlocks++;
                log.warn('[AI BOT BLOCKED] İstek reddedildi:', realIP, ua);
                res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
                return res.end(
                    "Bu sitede dasiiproxy ile AI erişimi engellenmiş, dasiiproxy'i sende denemek istiyorsan proxy.dasii.live adresini ziyaret et!"
                );
            }
        }

        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Permissions-Policy', 'geolocation=(), camera=()');

        if (targetPort === 'maintenance') return sendPage(res, 503);
        if (targetPort) return proxy.web(req, res, { target: `http://127.0.0.1:${targetPort}` });
        return sendPage(res, 404);
    });

    proxyServer.keepAliveTimeout = 75000;
    proxyServer.headersTimeout = 80000;

    proxyServer.on('upgrade', (req, socket, head) => {
        const client = ipResolver.resolve(req);
        const realIP = client.ip;
        if (ipResolver.requireCloudflare() && !client.viaCloudflare) return socket.destroy();
        if (!isWhitelisted(realIP) && blacklist.has(realIP)) {
            log.warn('[BLACKLIST BLOCKED] WS İsteği reddedildi:', realIP);
            return socket.destroy();
        }
        if (config.maintenanceMode && !isWhitelisted(realIP)) return socket.destroy();
        const host = (req.headers.host || '').split(':')[0];
        const targetPort = vhosts[host];
        if (targetPort && targetPort !== 'maintenance') {
            return proxy.ws(req, socket, head, { target: `http://127.0.0.1:${targetPort}` });
        }
        socket.destroy();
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
        return path.join(logsDir, `access-${new Date().toISOString().split('T')[0]}.log`);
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
                path: `/client/v4/zones/${config.cfZoneId}/dns_records`,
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
                        log.info(`[CLOUDFLARE] Başarıyla DNS kaydı oluşturuldu: ${domain}`);
                    } else {
                        log.error(`[CLOUDFLARE HATA] ${cfRes.statusCode} - ${cfBody}`);
                    }
                });
            }
        );
        cfReq.on('error', (err) => log.error('[CLOUDFLARE HATA] API isteği başarısız:', err.message));
        cfReq.write(cfData);
        cfReq.end();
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
                if (!ip) return json(400, { error: 'IP required' });
                if (req.url.endsWith('/add')) whitelist.add(ip);
                else whitelist.delete(ip);
                saveWhitelist();
                json(200, { success: true, whitelist: Array.from(whitelist) });
            });
        }
        if (req.url === '/api/blacklist' && req.method === 'GET') return json(200, Array.from(blacklist));
        if (req.url === '/api/vhosts' && req.method === 'GET') return json(200, vhosts);
        if (req.url === '/api/vhosts/add' && req.method === 'POST') {
            return parseBody((data) => {
                if (!(data.domain && data.port)) return json(400, { error: 'Domain and port required' });
                vhosts[data.domain] = data.port.toString();
                saveVhosts();
                json(200, { success: true, vhosts });
                createCloudflareRecord(data.domain);
            });
        }
        if (req.url === '/api/vhosts/delete' && req.method === 'POST') {
            return parseBody((data) => {
                if (!(data.domain && vhosts[data.domain])) return json(404, { error: 'Domain not found' });
                delete vhosts[data.domain];
                saveVhosts();
                json(200, { success: true, vhosts });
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
                if (!ip) return json(400, { error: 'IP required' });
                if (req.url.endsWith('/ban')) blacklist.add(ip);
                else blacklist.delete(ip);
                saveBlacklist();
                json(200, { success: true });
            });
        }
        return fs.readFile(path.join(assetsDir, 'dashboard.html'), 'utf8', (err, content) => {
            if (err) {
                res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
                return res.end('<h1>Dashboard (dashboard.html not found)</h1>');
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
                    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip.trim())) {
                        config.serverPublicIp = ip.trim();
                        persistConfig();
                        log.info('[AUTO-IP] Sunucu Public IP Adresi Algılandı: ' + config.serverPublicIp);
                    }
                });
            })
            .on('error', (e) => log.error('[AUTO-IP HATA]', e.message));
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
        dashboardPort = 8081,
        dashboardHost = '0.0.0.0',
    } = {}) {
        startWatchers();
        if (options.detectPublicIp !== false) detectPublicIp();
        if (options.refreshCloudflareRanges !== false && config.cloudflareIpRefresh !== false) {
            ipResolver.refresh();
            const t = setInterval(() => ipResolver.refresh(), 24 * 60 * 60 * 1000);
            t.unref();
            timers.push(t);
        }
        const ports = {
            proxy: await listen(proxyServer, proxyPort, proxyHost),
            dashboard: await listen(dashboardServer, dashboardPort, dashboardHost),
        };
        log.info('[START] dasiiproxy proxy:', ports.proxy, 'dashboard:', ports.dashboard);
        return ports;
    }

    async function close() {
        for (const t of timers) clearInterval(t);
        for (const w of watchers) w.close();
        proxy.close();
        const stop = (s) =>
            new Promise((resolve) => {
                if (!s.listening) return resolve();
                s.close(() => resolve());
                if (s.closeAllConnections) s.closeAllConnections();
            });
        await Promise.all([stop(proxyServer), stop(dashboardServer)]);
    }

    return { proxyServer, dashboardServer, start, close, log, ipResolver, getConfig: () => config };
}

module.exports = { createApp };
