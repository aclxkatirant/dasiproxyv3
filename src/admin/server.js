'use strict';

// Dashboard HTTP server: static UI plus the admin JSON API.
// Every /api route except session/login needs a valid session cookie, and
// every state-changing route also needs the session's CSRF token.

const http = require('http');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { t } = require('../i18n');
const { canonicalIp } = require('../security/ip');
const { normalizeTarget } = require('../security/bans');
const { safeEqual } = require('../sessions/api');
const { RuleError, LIMITS: RULE_LIMITS } = require('../rules/schema');
const { ValidationError, SECRET_KEYS } = require('../config/settings');
const { scopeFor, scopesForDoc, ADMIN_SETTINGS } = require('./tokens');
const { redactUrl } = require('../integrations/webhooks');
const ascode = require('../config/ascode');
const { hashPassword, verifyPassword, passwordProblem } = require('./password');
const { generateSecret, verifyTotp, otpauthUrl } = require('./totp');
const { OWNER_USER } = require('../workspaces/ids');

const MAX_BODY = 64 * 1024;
// Multi-user API: answers 404 while multiUser.enabled is false.
const MULTI_USER_PREFIXES = ['/api/v1/workspaces', '/api/v1/users', '/api/v1/platform', '/api/v1/me'];
const isMultiUserPath = (p) => MULTI_USER_PREFIXES.some((x) => p === x || p.startsWith(`${x}/`));
// What a signed-in user who is not the platform owner may call outside a
// workspace; everything else on the legacy paths belongs to the owner.
const ACCOUNT_ROUTES = new Set(['POST /api/logout', 'POST /api/password', 'POST /api/2fa/setup', 'POST /api/2fa/enable', 'POST /api/2fa/disable', 'GET /api/v1/me']);
// Still allowed while a first-login password change is pending.
const PASSWORD_CHANGE_ROUTES = new Set(['POST /api/logout', 'POST /api/password', 'GET /api/v1/me']);
const LOOPBACK = new Set(['127.0.0.1', '::1']);

// Admin actions written to the audit log, by route.
const AUDIT_EVENTS = {
    'POST /api/login': 'auth.login',
    'POST /api/logout': 'auth.logout',
    'POST /api/password': 'auth.password.changed',
    'POST /api/2fa/enable': 'auth.2fa.enabled',
    'POST /api/2fa/disable': 'auth.2fa.disabled',
    'POST /api/config': 'config.updated',
    'POST /api/whitelist/add': 'whitelist.added',
    'POST /api/whitelist/delete': 'whitelist.removed',
    'POST /api/vhosts/add': 'vhost.added',
    'POST /api/vhosts/delete': 'vhost.removed',
    'POST /api/dpsession/key': 'dpsession.key.rotated',
    'POST /api/sessions/ban': 'ban.created',
    'POST /api/sessions/unban': 'ban.removed',
    'POST /api/bans/add': 'ban.created',
    'POST /api/bans/remove': 'ban.removed',
    'POST /api/reload': 'config.reloaded',
    'POST /api/v1/score/reset': 'score.reset',
    'POST /api/v1/attack': 'attack.override',
    'POST /api/v1/routes/upstreams': 'vhost.upstreams',
    'POST /api/v1/routes/canary': 'vhost.canary',
    'POST /api/v1/cache/purge': 'cache.purged',
    'POST /api/v1/workers/restart': 'workers.restarted',
    'POST /api/v1/certs': 'certs.imported',
    'POST /api/v1/tokens': 'tokens.created',
    'POST /api/setup': 'setup.completed',
    'POST /api/v1/config/apply': 'config.applied',
    'POST /api/v1/tokens/revoke': 'tokens.revoked',
    'POST /api/v1/cloudflare/bans/sync': 'cloudflare.banSync',
    'POST /api/v1/cloudflare/dns/sync': 'cloudflare.dnsSync',
    'POST /api/v1/notify/test': 'notify.tested',
    'POST /api/v1/certs/delete': 'certs.deleted',
    'POST /api/v1/certs/origin-pull-ca': 'certs.originPullCa',
    'POST /api/v1/certs/acme': 'certs.acmeRequested',
    'POST /api/v1/rules': 'rule.created',
    'POST /api/v1/rules/update': 'rule.updated',
    'POST /api/v1/rules/delete': 'rule.deleted',
    'POST /api/v1/rules/toggle': 'rule.toggled',
    'POST /api/v1/rules/reorder': 'rule.reordered',
    'POST /api/v1/rules/rollback': 'rule.rolledBack',
};
// Only these body fields reach the audit log; passwords, codes and tokens never do.
const AUDIT_FIELDS = ['ip', 'domain', 'port', 'target', 'reason', 'durationMinutes', 'id', 'version', 'enabled', 'mode', 'action', 'balance', 'prefix'];
function auditDetail(key, body) {
    if (!body || typeof body !== 'object') return null;
    if (key === 'POST /api/config') return { keys: Object.keys(body) };
    const out = {};
    for (const f of AUDIT_FIELDS) if (body[f] !== undefined) out[f] = typeof body[f] === 'string' ? body[f].slice(0, 200) : body[f];
    return Object.keys(out).length ? out : null;
}

const STATIC_FILES = {
    '/': { file: 'dashboard.html', type: 'text/html; charset=utf-8' },
    '/assets/dashboard.css': { file: 'public/dashboard.css', type: 'text/css; charset=utf-8' },
    '/assets/dashboard.js': { file: 'public/dashboard.js', type: 'text/javascript; charset=utf-8' },
    '/assets/rules-form.js': { file: 'public/rules-form.js', type: 'text/javascript; charset=utf-8' },
    '/assets/tr.json': { file: 'locales/tr.json', type: 'application/json; charset=utf-8' },
    '/assets/icon.svg': { file: 'public/icon.svg', type: 'image/svg+xml' },
};

// Dashboard page policy: same-origin scripts and styles only, no inline
// script or style, no third-party requests (fonts are local or system).
const CSP = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
].join('; ');

class HttpError extends Error {
    constructor(status, code, message) {
        super(message || code);
        this.status = status;
        this.code = code;
    }
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        let size = 0;
        let tooLarge = false;
        const chunks = [];
        req.on('data', (c) => {
            if (tooLarge) return; // keep draining, stop buffering
            size += c.length;
            if (size > MAX_BODY) {
                tooLarge = true;
                chunks.length = 0;
                reject(new HttpError(413, 'body.tooLarge', t('errors.bodyTooLarge')));
                return;
            }
            chunks.push(c);
        });
        req.on('end', () => {
            if (tooLarge) return;
            if (size === 0) return resolve({});
            if (type !== 'application/json') {
                return reject(new HttpError(415, 'body.contentType', t('errors.unsupportedContentType')));
            }
            try {
                const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('not an object');
                req.parsedBody = data; // for the audit log (allow-listed fields only)
                resolve(data);
            } catch {
                reject(new HttpError(400, 'body.invalidJson', t('errors.invalidJson')));
            }
        });
        req.on('error', reject);
    });
}

function createDashboardServer(deps) {
    const { settings, auth, lists, vhosts, dpSessions, log, metrics, logsDir, assetsDir, ipResolver } = deps;
    const cfg = () => settings.get();
    let warnedInsecure = false;
    const registry = deps.registry;
    const accounts = deps.accounts;
    const multiUserOn = () => Boolean(registry && accounts && cfg().multiUser && cfg().multiUser.enabled === true);

    // Password hash and TOTP secret of the signed-in user. The platform
    // owner's live in secrets.json, as in single-user mode.
    function credentialsOf(session) {
        if (!session || !session.userId || session.userId === OWNER_USER) return { passwordHash: cfg().dashboardPasswordHash, totpSecret: cfg().totpSecret || null };
        return registry.credentials(session.userId) || { passwordHash: '', totpSecret: null };
    }
    function storePassword(session, hash) {
        if (session.userId === OWNER_USER) settings.setSecret('dashboardPasswordHash', hash);
        else registry.setPassword(session.userId, hash, { mustChangePassword: false });
    }
    function storeTotp(session, secret) {
        if (session.userId === OWNER_USER) settings.setSecret('totpSecret', secret);
        else registry.setTotp(session.userId, secret);
    }
    // The session of this request, or null. Sessions of other users only
    // count while multi-user mode is on and the account is active.
    function sessionOf(req) {
        const s = auth.getSession(req);
        if (!s || s.userId === OWNER_USER) return s;
        if (!multiUserOn()) return null;
        const user = registry.getUser(s.userId);
        return user && user.status === 'active' ? s : null;
    }

    function clientIp(req) {
        return ipResolver.resolve(req).ip || 'unknown';
    }

    // A connection made on the machine itself, not relayed by anything:
    // the socket peer is loopback and no forwarding header is present.
    function directLoopback(req) {
        const relayed = req.headers['x-forwarded-for'] || req.headers['cf-connecting-ip'] || req.headers.forwarded || req.headers['x-real-ip'];
        return !relayed && LOOPBACK.has(canonicalIp(req.socket.remoteAddress));
    }

    // Per-workspace series for the platform's /metrics. The only label is
    // the workspace id (at most 200 values); never a host, IP or URL.
    function workspaceMetrics() {
        const list = deps.workspaces ? deps.workspaces.list() : [];
        if (!list.length) return '';
        const series = [
            ['dasii_workspace_requests_total', 'counter', 'Requests received for hosts of the workspace.', (m) => m.totals.requests],
            ['dasii_workspace_blocked_total', 'counter', 'Requests rejected for hosts of the workspace.', (m) => m.totals.blocked],
            ['dasii_workspace_proxied_total', 'counter', 'Requests forwarded for hosts of the workspace.', (m) => m.totals.proxied],
            ['dasii_workspace_errors_total', 'counter', '5xx answers for hosts of the workspace.', (m) => m.totals.errors],
        ];
        const snaps = list.map((rt) => [rt.id, rt.metrics.snapshot(), rt]);
        const lines = [];
        for (const [name, type, help, pick] of series) {
            lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
            for (const [id, m] of snaps) lines.push(`${name}{workspace="${id}"} ${pick(m) || 0}`);
        }
        lines.push('# HELP dasii_workspace_in_flight Requests being forwarded for the workspace.', '# TYPE dasii_workspace_in_flight gauge');
        for (const [id, , rt] of snaps) lines.push(`dasii_workspace_in_flight{workspace="${id}"} ${rt.inFlight()}`);
        return lines.join('\n') + '\n';
    }

    // /metrics: a dashboard session, Bearer metricsToken, or a direct local
    // scraper. Requests relayed by the proxy (a vhost pointing at the
    // dashboard) arrive from loopback too, but always carry X-Forwarded-For.
    function metricsAllowed(req) {
        const relayed = req.headers['x-forwarded-for'] || req.headers['cf-connecting-ip'] || req.headers.forwarded;
        if (!relayed && cfg().metricsAllowLoopback !== false && LOOPBACK.has(canonicalIp(req.socket.remoteAddress))) return true;
        // /metrics covers the whole platform: a dashboard session counts only
        // when it is the platform owner's.
        const s = sessionOf(req);
        if (s && s.userId === OWNER_USER) return true;
        const token = cfg().metricsToken;
        const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ''));
        return Boolean(token && m && safeEqual(m[1], token));
    }

    function secureCookie(req) {
        const mode = cfg().dashboardCookieSecure;
        if (mode === true || mode === false) return mode;
        if (req.socket.encrypted) return true;
        const peer = canonicalIp(req.socket.remoteAddress);
        const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
        if (proto === 'https' && LOOPBACK.has(peer)) return true;
        if (!LOOPBACK.has(peer) && !warnedInsecure) {
            warnedInsecure = true;
            log.warn('[DASHBOARD] login over plain HTTP from a remote address; use HTTPS or an SSH tunnel');
        }
        return false;
    }

    function send(res, status, body, headers = {}) {
        res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
        res.end(JSON.stringify(body));
    }

    function fail(res, err) {
        if (err instanceof HttpError) {
            // Close the connection after an oversized body instead of reading it all.
            const extra = err.status === 413 ? { Connection: 'close' } : {};
            return send(res, err.status, { error: err.message, code: err.code, ...(Array.isArray(err.details) ? { details: err.details.slice(0, 50) } : {}) }, extra);
        }
        if (err instanceof RuleError) {
            const status = err.code === 'rule.notFound' || err.code === 'rule.version.notFound' ? 404 : 400;
            const key = err.code === 'rule.notFound' ? 'errors.rules.notFound' : err.code === 'rule.version.notFound' ? 'errors.rules.versionNotFound' : 'errors.rules.invalid';
            return send(res, status, { error: t(key, { path: err.path, code: err.code }), code: err.code, path: err.path });
        }
        if (err instanceof ValidationError) {
            return send(res, 400, { error: t('errors.validation', { field: err.field }), code: 'validation', field: err.field });
        }
        log.error('[DASHBOARD ERROR]', err && err.stack ? err.stack : err);
        return send(res, 500, { error: 'Internal error', code: 'internal' });
    }

    function todayLogFile() {
        return path.join(logsDir, `access-${new Date().toISOString().slice(0, 10)}.log`);
    }

    // Reads at most the last `bytes` of a file (no whole-file reads).
    async function tail(file, bytes = 256 * 1024) {
        let fh;
        try {
            fh = await fs.promises.open(file, 'r');
        } catch {
            return [];
        }
        try {
            const { size } = await fh.stat();
            const start = Math.max(0, size - bytes);
            const buf = Buffer.alloc(size - start);
            await fh.read(buf, 0, buf.length, start);
            const lines = buf.toString('utf8').split('\n');
            if (start > 0) lines.shift(); // first line is probably partial
            return lines.filter((l) => l.trim() !== '');
        } finally {
            await fh.close();
        }
    }

    function serveStatic(req, res, entry) {
        fs.readFile(path.join(assetsDir, entry.file), (err, content) => {
            if (err) {
                res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
                return res.end('not found');
            }
            const headers = { 'Content-Type': entry.type, 'Cache-Control': 'no-store' };
            if (entry.type.startsWith('text/html')) headers['Content-Security-Policy'] = CSP;
            res.writeHead(200, headers);
            res.end(req.method === 'HEAD' ? undefined : content);
        });
    }

    // ---- route handlers: (ctx) => result object or throw HttpError ----
    // First-run wizard: while no password is set, POST /api/setup with the
    // one-time code from <dataDir>/setup-token sets the password (and
    // optionally the time zone and the first route) and logs in.
    function setupCode() {
        if (!deps.setupTokenFile) return null;
        try {
            return fs.readFileSync(deps.setupTokenFile, 'utf8').trim() || null;
        } catch {
            return null;
        }
    }

    const publicRoutes = {
        'GET /api/setup': () => ({ needed: !cfg().dashboardPasswordHash, codeFile: !cfg().dashboardPasswordHash && deps.setupTokenFile ? path.basename(deps.setupTokenFile) : null }),
        'POST /api/setup': async ({ req, res, ip }) => {
            if (cfg().dashboardPasswordHash) throw new HttpError(409, 'setup.done', t('errors.setup_done'));
            const wait = auth.lockedFor(ip, { exempt: false });
            if (wait > 0) throw new HttpError(429, 'auth.locked', t('auth.tooManyAttempts', { minutes: Math.ceil(wait / 60000) }));
            const ticket = auth.reserveAttempt(ip);
            const body = await readBody(req);
            const code = setupCode();
            const given = Buffer.from(String(body.code || ''));
            const want = Buffer.from(code || '');
            // Constant-time compare; no code file means the wizard is closed.
            const ok = Boolean(code) && given.length === want.length && crypto.timingSafeEqual(given, want);
            if (!ok) {
                log.warn('[SETUP] wrong setup code from', ip);
                throw new HttpError(401, 'setup.code', t('errors.setup_code'));
            }
            const problem = passwordProblem(body.password);
            if (problem) {
                auth.releaseAttempt(ticket);
                throw new HttpError(400, 'password.weak', t('cli.passwordWeak', { reason: t(problem) }));
            }
            const patch = {};
            if (body.timezone !== undefined && body.timezone !== '') patch.timezone = body.timezone;
            if (Object.keys(patch).length) {
                try {
                    settings.update(patch);
                } catch (e) {
                    auth.releaseAttempt(ticket);
                    throw new HttpError(400, 'setup.timezone', t('errors.setup_timezone'));
                }
            }
            if (body.route && body.route.domain) {
                const r = vhosts.set(body.route.domain, body.route.port);
                if (!r.ok) {
                    auth.releaseAttempt(ticket);
                    throw new HttpError(400, 'setup.route', t('errors.setup_route'));
                }
                vhosts.save();
                if (deps.onVhostAdded) deps.onVhostAdded(r.host);
            }
            settings.setSecret('dashboardPasswordHash', await hashPassword(body.password));
            fs.rmSync(deps.setupTokenFile, { force: true });
            auth.releaseAttempt(ticket);
            auth.recordSuccess(ip);
            const { token, session } = auth.createSession();
            res.setHeader('Set-Cookie', auth.cookieHeader(token, { secure: secureCookie(req) }));
            log.info('[SETUP] first-run setup completed from', ip);
            return { success: true, csrfToken: session.csrf };
        },
        'GET /api/session': ({ session }) => ({
            authenticated: Boolean(session),
            csrfToken: session ? session.csrf : null,
            passwordSet: Boolean(cfg().dashboardPasswordHash),
            totpEnabled: Boolean(session ? credentialsOf(session).totpSecret : cfg().totpSecret),
            // Only whether the login form needs a user name; nothing about accounts.
            ...(multiUserOn() ? { multiUser: true, ...(session ? { user: me(session) } : {}) } : {}),
        }),

        'POST /api/login': async ({ req, res, ip }) => {
            // The installation-wide lock is a single-user device; in multi-user
            // mode the per-user lock replaces it.
            const trusted = LOOPBACK.has(ip) || lists.isWhitelisted(ip);
            const exempt = multiUserOn() || trusted;
            const wait = auth.lockedFor(ip, { exempt });
            if (wait > 0) {
                const minutes = Math.ceil(wait / 60000);
                throw new HttpError(429, 'auth.locked', t('auth.tooManyAttempts', { minutes }));
            }
            const hash = cfg().dashboardPasswordHash;
            if (!hash) throw new HttpError(409, 'auth.passwordNotSet', t('auth.passwordNotSet'));
            // Count the attempt now, before any await; only a full success
            // (password and TOTP) clears this IP's failure history.
            const on = multiUserOn();
            const badCode = on ? 'auth.invalidCredentials' : 'auth.invalidPassword';
            // Multi-user mode counts failures per user name instead of for the
            // whole installation, so one user cannot lock the others out.
            const ticket = auth.reserveAttempt(ip, { account: !on });
            const body = await readBody(req);
            // With the mode on, a login without a user name is the owner's and
            // is counted under the owner's name like any other, so the
            // per-user lock cannot be sidestepped by leaving the name out.
            const username = typeof body.username === 'string' && body.username.trim() !== '' ? body.username : on ? accounts.ownerName() : null;
            const named = Boolean(accounts) && username !== null;
            let who = { userId: OWNER_USER, totpSecret: cfg().totpSecret || null, mustChangePassword: false };
            if (named) {
                // A user name other than the owner's is only accepted while
                // multi-user mode is on. Every failure gets the same answer
                // and costs the same work.
                // Only a direct local connection (SSH tunnel, console) gets past
                // a per-user lock; a resolved or whitelisted address does not.
                const r = await accounts.verify(username, String(body.password || ''), { exempt: directLoopback(req) });
                if (!r.ok || (!on && r.userId !== OWNER_USER)) {
                    log.warn('[LOGIN] failed from', ip);
                    throw new HttpError(401, badCode, t(badCode));
                }
                who = r;
            } else {
                const okPassword = await verifyPassword(String(body.password || ''), hash);
                if (!okPassword) {
                    log.warn('[LOGIN] failed from', ip);
                    throw new HttpError(401, badCode, t(badCode));
                }
            }
            if (who.totpSecret) {
                // A missing code after a correct password is not a guess.
                if (!body.totp) {
                    // Correct password, no code yet: undo only this attempt.
                    auth.releaseAttempt(ticket);
                    throw new HttpError(401, 'auth.totpRequired', t('auth.totpRequired'));
                }
                if (!auth.acceptTotpCounter(verifyTotp(who.totpSecret, String(body.totp)), who.userId)) {
                    throw new HttpError(401, 'auth.invalidTotp', t('auth.invalidTotp'));
                }
            }
            auth.releaseAttempt(ticket);
            auth.recordSuccess(ip);
            if (named) accounts.success(username);
            const mustChange = who.userId !== OWNER_USER && who.mustChangePassword === true && cfg().multiUser.forcePasswordChange !== false;
            const { token, session } = auth.createSession({ userId: who.userId, mustChangePassword: mustChange });
            res.setHeader('Set-Cookie', auth.cookieHeader(token, { secure: secureCookie(req) }));
            log.info('[LOGIN] success from', ip);
            return { success: true, csrfToken: session.csrf, ...(mustChange ? { mustChangePassword: true } : {}) };
        },
    };

    const routes = {
        'GET /api/v1/me': ({ session, token }) => {
            if (token) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
            return me(session);
        },
        'POST /api/logout': ({ req, res, session }) => {
            auth.destroySession(session);
            res.setHeader('Set-Cookie', auth.clearCookieHeader({ secure: secureCookie(req) }));
            return { success: true };
        },

        'POST /api/password': async ({ req, res, session }) => {
            const body = await readBody(req);
            const ok = await verifyPassword(String(body.currentPassword || ''), credentialsOf(session).passwordHash);
            if (!ok) throw new HttpError(401, 'auth.invalidPassword', t('auth.invalidPassword'));
            const problem = passwordProblem(body.newPassword);
            if (problem) throw new HttpError(400, 'password.weak', t('cli.passwordWeak', { reason: t(problem) }));
            // A forced change must really change it.
            if (session.mustChangePassword && body.newPassword === body.currentPassword) throw new HttpError(400, 'password.same', t('errors.password_same'));
            storePassword(session, await hashPassword(body.newPassword));
            // Changing the password ends every other session of this user.
            auth.destroyUser(session.userId);
            const { token, session: fresh } = auth.createSession({ userId: session.userId });
            res.setHeader('Set-Cookie', auth.cookieHeader(token, { secure: secureCookie(req) }));
            return { success: true, csrfToken: fresh.csrf };
        },

        'POST /api/2fa/setup': ({ session }) => {
            session.pendingTotp = generateSecret();
            return { secret: session.pendingTotp, otpauthUrl: otpauthUrl(session.pendingTotp) };
        },
        'POST /api/2fa/enable': async ({ req, session }) => {
            const body = await readBody(req);
            const counter = session.pendingTotp ? verifyTotp(session.pendingTotp, String(body.code || '')) : null;
            if (!auth.acceptTotpCounter(counter, session.userId)) {
                throw new HttpError(400, 'auth.invalidTotp', t('auth.invalidTotp'));
            }
            storeTotp(session, session.pendingTotp);
            delete session.pendingTotp;
            return { success: true };
        },
        'POST /api/2fa/disable': async ({ req, session }) => {
            const body = await readBody(req);
            const cred = credentialsOf(session);
            const ok = await verifyPassword(String(body.password || ''), cred.passwordHash);
            if (!ok) throw new HttpError(401, 'auth.invalidPassword', t('auth.invalidPassword'));
            if (cred.totpSecret && !auth.acceptTotpCounter(verifyTotp(cred.totpSecret, String(body.code || '')), session.userId)) {
                throw new HttpError(401, 'auth.invalidTotp', t('auth.invalidTotp'));
            }
            storeTotp(session, null);
            return { success: true };
        },

        'GET /api/status': () => {
            const m = metrics.snapshot();
            return {
            version: deps.version,
            dashboardPort: deps.getDashboardPort ? deps.getDashboardPort() : null,
            uptime: Math.floor(process.uptime()),
            totalMemory: os.totalmem(),
            freeMemory: os.freemem(),
            loadAvg: os.loadavg(),
            cpus: os.cpus().length,
            connections: m.connections,
            sessions: dpSessions.size(),
            totalRequests: m.totals.requests,
            aiBotBlocks: m.blockReasons['bot.blocked'] || 0,
            avgResponseTime: m.window.latencyMs.p50 || 0,
            maintenanceMode: Boolean(cfg().maintenanceMode),
            whitelistCount: cfg().ipWhitelist.length,
            };
        },
        'GET /api/metrics': () => metrics.snapshot(),
        // "Why was this blocked?": recent decisions and one trace by request ID.
        'GET /api/decisions': ({ url }) =>
            deps.decisions.recent({
                limit: Math.min(200, Math.max(1, parseInt(url.searchParams.get('limit'), 10) || 50)),
                blockedOnly: url.searchParams.get('blocked') === '1',
                search: (url.searchParams.get('search') || '').slice(0, 200),
            }),
        'GET /api/decision': ({ url }) => {
            const entry = deps.decisions.get(String(url.searchParams.get('id') || '').trim().toLowerCase());
            if (!entry) throw new HttpError(404, 'decision.notFound', t('errors.decisionNotFound'));
            return entry;
        },
        // What-if: run the current rules on a made-up request. Nothing is
        // counted, logged or banned.
        'POST /api/decisions/test': async ({ req }) => {
            const body = await readBody(req);
            const ip = canonicalIp(body.ip);
            const str = (v, max) => (typeof v === 'string' && v.length <= max ? v : null);
            const url = str(body.url, 8192) || '/';
            const host = str(body.host, 253);
            const method = str(body.method, 16) || 'GET';
            if (!ip || !host || !url.startsWith('/') || !/^[A-Z]+$/.test(method)) {
                throw new HttpError(400, 'whatif.invalid', t('errors.whatIfInvalid'));
            }
            const fake = {
                url,
                method,
                headers: { host, 'user-agent': str(body.userAgent, 1024) || '' },
                socket: { remoteAddress: ip },
            };
            const d = deps.pipeline.evaluate(fake, { dryRun: true, client: { ip, peer: ip, viaCloudflare: true }, workspace: null });
            return { action: d.action, status: d.status || null, reason: d.reason || null, rule: d.rule || null, trace: d.ctx.trace };
        },
        'GET /api/metrics/history': ({ url }) => {
            const h = metrics.history(url.searchParams.get('range') || '1h');
            if (!h) throw new HttpError(400, 'range.invalid', t('errors.badRequest'));
            return h;
        },

        'GET /api/config': ({ token }) => (token && !token.scopes.includes('admin') ? redactSettings(settings.publicView()) : settings.publicView()),
        'POST /api/config': async ({ req, token }) => {
            const body = await readBody(req);
            // Secrets and sensitive settings only with a session or an admin token.
            if (token && !token.scopes.includes('admin') && Object.keys(body).some((k) => SECRET_KEYS.includes(k) || ADMIN_SETTINGS.has(k))) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
            const changed = settings.update(body);
            log.info('[CONFIG] updated via dashboard:', changed.join(', '));
            return { success: true, config: settings.publicView() };
        },

        'GET /api/whitelist': () => cfg().ipWhitelist,
        'POST /api/whitelist/add': async ({ req }) => {
            const ip = normalizeTarget((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            settings.update({ ipWhitelist: [...cfg().ipWhitelist, ip] });
            return { success: true, whitelist: cfg().ipWhitelist };
        },
        'POST /api/whitelist/delete': async ({ req }) => {
            const ip = normalizeTarget((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            settings.update({ ipWhitelist: cfg().ipWhitelist.filter((x) => x !== ip) });
            return { success: true, whitelist: cfg().ipWhitelist };
        },

        'GET /api/blacklist': () => lists.blacklistArray(),
        // Bans with reason, source and expiry (IPs and CIDR ranges).
        'GET /api/bans': () => lists.blacklistEntries(),
        'POST /api/bans/add': async ({ req }) => {
            const body = await readBody(req);
            const target = normalizeTarget(body.target);
            if (!target) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            const minutes = body.durationMinutes === undefined || body.durationMinutes === null ? 0 : Number(body.durationMinutes);
            if (!Number.isInteger(minutes) || minutes < 0 || minutes > 525600) throw new HttpError(400, 'ban.duration', t('errors.banDuration'));
            const reason = typeof body.reason === 'string' && body.reason.trim() ? body.reason.trim().slice(0, 200) : 'manual';
            lists.ban(target, { source: 'manual', reason, durationMs: minutes ? minutes * 60000 : null });
            return { success: true, bans: lists.blacklistEntries() };
        },
        'POST /api/bans/remove': async ({ req }) => {
            const target = normalizeTarget((await readBody(req)).target);
            if (!target || !lists.unban(target)) throw new HttpError(404, 'ban.notFound', t('errors.banNotFound'));
            return { success: true, bans: lists.blacklistEntries() };
        },
        'POST /api/reload': () => {
            deps.reload();
            return { success: true };
        },
        // ---- Attack mode (Saldiri Modu) ----
        'GET /api/v1/attack': () => deps.attack.status(),
        'POST /api/v1/attack': async ({ req, ip }) => {
            const mode = (await readBody(req)).mode;
            if (!['on', 'off', 'auto'].includes(mode)) throw new HttpError(400, 'attack.mode', t('errors.attackMode'));
            return { success: true, ...deps.attackControl(mode === 'auto' ? null : mode, `admin@${ip}`) };
        },

        // ---- Threat score (dasiiShield) ----
        'GET /api/v1/score': ({ url }) => {
            const ip = canonicalIp(url.searchParams.get('ip'));
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            const sid = String(url.searchParams.get('session') || '');
            return { ip, ...deps.threatScore.explain(ip, /^[0-9a-f-]{36}$/i.test(sid) ? sid : undefined) };
        },
        'GET /api/v1/score/top': () => ({ buckets: deps.threatScore.buckets(), top: deps.threatScore.top(20) }),
        'POST /api/v1/score/reset': async ({ req }) => {
            const ip = canonicalIp((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            return { success: true, removed: deps.threatScore.reset(ip) };
        },

        // ---- Rule engine (Kural Motoru) ----
        'GET /api/v1/rules': () => rulesView(),
        'POST /api/v1/rules': async ({ req, ip }) => {
            const body = await readBody(req);
            deps.ruleStore.create(body, `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        'POST /api/v1/rules/update': async ({ req, ip }) => {
            const body = await readBody(req);
            deps.ruleStore.update(String(body.id), body, `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        'POST /api/v1/rules/delete': async ({ req, ip }) => {
            deps.ruleStore.remove(String((await readBody(req)).id), `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        // Built-in packs are switched through the settings they stand for.
        'POST /api/v1/rules/toggle': async ({ req, ip }) => {
            const body = await readBody(req);
            const id = String(body.id);
            if (id.startsWith('builtin:')) {
                const patch = builtinPatch(id, body);
                if (!patch) throw new HttpError(409, 'rule.builtin.locked', t('errors.rules.builtinLocked'));
                settings.update(patch);
            } else {
                const current = deps.ruleStore.get().rules.find((r) => r.id === id);
                if (!current) throw new RuleError('rule.notFound', 'id');
                const next = { ...current };
                if (typeof body.enabled === 'boolean') next.enabled = body.enabled;
                if (body.mode !== undefined) next.mode = body.mode;
                deps.ruleStore.update(id, next, `admin@${ip}`);
            }
            return { success: true, ...rulesView() };
        },
        'POST /api/v1/rules/reorder': async ({ req, ip }) => {
            deps.ruleStore.reorder((await readBody(req)).order, `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        'GET /api/v1/rules/versions': () => deps.ruleStore.versions(),
        'GET /api/v1/rules/version': ({ url }) => {
            const v = deps.ruleStore.version(Number(url.searchParams.get('version')));
            if (!v) throw new RuleError('rule.version.notFound', 'version');
            return v;
        },
        'POST /api/v1/rules/rollback': async ({ req, ip }) => {
            deps.ruleStore.rollback(Number((await readBody(req)).version), `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        // Test one made-up request against the current or a candidate set.
        'POST /api/v1/rules/test': async ({ req }) => {
            const body = await readBody(req);
            const r = body.request || {};
            const ip = canonicalIp(r.ip);
            const str = (v, max) => (typeof v === 'string' && v.length <= max ? v : null);
            const host = str(r.host, 253);
            const url = str(r.url, 8192) || '/';
            const method = str(r.method, 16) || 'GET';
            if (!ip || !host || !url.startsWith('/') || !/^[A-Z]+$/.test(method)) throw new HttpError(400, 'whatif.invalid', t('errors.whatIfInvalid'));
            const fake = { url, method, headers: cleanHeaders(r.headers, host), socket: { remoteAddress: ip } };
            const matched = [];
            const d = deps.pipeline.evaluate(fake, { dryRun: true, client: { ip, peer: ip, viaCloudflare: true }, ruleSet: candidateSet(body), matched, workspace: null });
            return { action: d.action, status: d.status || null, reason: d.reason || null, rule: d.rule || null, trace: d.ctx.trace, matched };
        },
        // Replay recent traffic (summaries only) against a candidate set.
        'POST /api/v1/rules/dry-run': async ({ req }) => {
            const body = await readBody(req);
            const limit = Math.min(2000, Math.max(1, Number.isInteger(body.limit) ? body.limit : 2000));
            const set = candidateSet(body);
            const final = { proxy: 0, reject: 0, drop: 0, redirect: 0 };
            const baseline = { proxy: 0, reject: 0, drop: 0, redirect: 0 };
            const perRule = new Map();
            let changed = 0;
            const list = deps.recentSamples(limit);
            for (const s of list) {
                const fake = { url: s.url, method: s.method, headers: s.headers, socket: {} };
                const matched = [];
                const now = deps.pipeline.evaluate(fake, { dryRun: true, client: s.client, workspace: null });
                const then = deps.pipeline.evaluate(fake, { dryRun: true, client: s.client, ruleSet: set, matched, workspace: null });
                baseline[now.action]++;
                final[then.action]++;
                if (now.action !== then.action || now.status !== then.status) changed++;
                for (const m of matched) {
                    const e = perRule.get(m.id) || { id: m.id, mode: m.mode, action: m.action, matches: 0 };
                    e.matches++;
                    perRule.set(m.id, e);
                }
            }
            return { samples: list.length, final, baseline, changed, rules: [...perRule.values()].sort((a, b) => b.matches - a.matches) };
        },

        'GET /api/audit': ({ url }) => deps.audit.recent(Math.min(500, Math.max(1, parseInt(url.searchParams.get('limit'), 10) || 100))),
        'GET /api/posture': () => posture(),
        // Everything the overview needs in one call (P23).
        'GET /api/summary': () => summary(),
        // Server-sent events: a summary every few seconds instead of polling.
        'GET /api/events': ({ req, res }) => {
            if (sseClients.size >= MAX_SSE) throw new HttpError(429, 'events.tooMany', t('errors.tooManyStreams'));
            res.writeHead(200, {
                'Content-Type': 'text/event-stream; charset=utf-8',
                'Cache-Control': 'no-store',
                Connection: 'keep-alive',
                'X-Accel-Buffering': 'no',
            });
            const opened = Date.now();
            let timer = null;
            const stop = () => {
                clearInterval(timer);
                sseClients.delete(res);
            };
            // The session is checked on every push, so logout, password
            // change or expiry ends the stream; streams also have a max age.
            const push = () => {
                if (!sessionOf(req) || Date.now() - opened > SSE_MAX_AGE_MS) {
                    stop();
                    return res.end();
                }
                res.write(`event: summary\ndata: ${JSON.stringify(live())}\n\n`);
            };
            push();
            timer = setInterval(push, SSE_INTERVAL_MS);
            sseClients.add(res);
            req.on('close', stop);
            res.on('error', stop);
        },

        'GET /api/vhosts': () => vhosts.toJSON(),
        // Upstreams of every route with their live state (load balancing).
        'GET /api/v1/routes': () =>
            Object.fromEntries(
                vhosts
                    .entries()
                    .filter(([, r]) => !r.maintenance)
                    .map(([host, r]) => [host, { balance: r.options.balance || 'round-robin', canary: r.canary ? { label: r.canary.upstream.label, percent: r.canary.percent, stickyBy: r.canary.stickyBy } : null, upstreams: deps.balancer.snapshot(r) }])
            ),
        // Replace the upstream settings of a route.
        'POST /api/v1/routes/upstreams': async ({ req }) => {
            const body = await readBody(req);
            const current = vhosts.get(String(body.domain || '').toLowerCase());
            if (!current || current.maintenance) throw new HttpError(404, 'vhost.notFound', t('errors.domainNotFound'));
            const options = { ...current.options };
            for (const k of ['upstreams', 'balance', 'canary', 'maxSocketsPerUpstream', 'microcache', 'compress', 'priority', 'maxConcurrent']) {
                // null removes a key; that is how a switch returns to its default.
                if (body[k] === null) delete options[k];
                else if (body[k] !== undefined) options[k] = body[k];
            }
            const r = vhosts.setOptions(body.domain, options);
            if (!r.ok) throw new HttpError(400, 'vhost.upstreams', t('errors.upstreamsInvalid'));
            vhosts.save();
            return { success: true, vhosts: vhosts.toJSON() };
        },
        // Microcache statistics and purge (by route, optionally by path prefix).
        'GET /api/v1/cache': () => deps.microcache.stats(),
        'GET /api/v1/atr': () => deps.atr.status(),
        // Config as code (src/config/ascode.js).
        'GET /api/v1/config/export': ({ token }) => {
            const doc = ascode.exportDoc({ settings, vhostsFile: deps.vhostsFile, ruleStore: deps.ruleStore });
            return token && !token.scopes.includes('admin') ? { ...doc, settings: redactSettings(doc.settings) } : doc;
        },
        'POST /api/v1/config/validate': async ({ req }) => {
            const { errors, ok } = ascode.validateDoc((await readBody(req)).doc, { ruleStore: deps.ruleStore });
            return { ok, errors };
        },
        'POST /api/v1/config/apply': async ({ req, token }) => {
            const body = await readBody(req);
            if (token) for (const sc of scopesForDoc(body.doc)) if (!deps.tokens.allows(token, sc)) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
            const check = ascode.validateDoc(body.doc, { ruleStore: deps.ruleStore });
            if (!check.ok) throw Object.assign(new HttpError(400, 'ascode.invalid', t('errors.ascode_invalid')), { details: check.errors });
            const changes = ascode.diffDoc(ascode.exportDoc({ settings, vhostsFile: deps.vhostsFile, ruleStore: deps.ruleStore }), check.clean);
            if (body.dryRun === true) return { ok: true, dryRun: true, changes };
            const done = ascode.apply({ clean: check.clean, settings, vhostsFile: deps.vhostsFile, ruleStore: deps.ruleStore, dataDir: deps.dataDir, author: 'api' });
            if (check.clean.vhosts && deps.reloadVhosts) deps.reloadVhosts();
            return { ok: true, changes, backup: path.basename(done.backupDir) };
        },
        'GET /api/v1/plugins': () => ({ enabled: Boolean((cfg().plugins || {}).enabled), plugins: deps.plugins ? deps.plugins.status() : [] }),
        'GET /api/v1/webhooks': () => (deps.webhooks ? deps.webhooks.status() : { hooks: [], queued: 0, recent: [] }),
        // API tokens (dashboard session only; tokens cannot manage tokens).
        'GET /api/v1/tokens': () => ({ tokens: deps.tokens.list(), scopes: require('./tokens').SCOPES }),
        'POST /api/v1/tokens': async ({ req }) => {
            const body = await readBody(req);
            try {
                return { success: true, ...deps.tokens.create({ name: body.name, scopes: body.scopes, expiresDays: body.expiresDays }) };
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('tokens.')) throw new HttpError(400, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        'POST /api/v1/tokens/revoke': async ({ req }) => {
            const body = await readBody(req);
            if (!deps.tokens.revoke(String(body.id || ''))) throw new HttpError(404, 'tokens.notFound', t('errors.tokens_notFound'));
            return { success: true };
        },
        // Cloudflare ban sync: status and plan; sync runs the plan (applies it
        // only when cloudflareBanSync.mode is "apply" and apply is true).
        'GET /api/v1/cloudflare/bans': () => deps.banSync.status(),
        'POST /api/v1/cloudflare/bans/sync': async ({ req }) => {
            const body = await readBody(req);
            try {
                return await deps.banSync.run({ apply: body.apply === true });
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('cloudflare.')) throw new HttpError(409, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        // DNS state of every route (read-only), and creating missing records.
        'GET /api/v1/cloudflare/dns': async () => {
            const domains = [...deps.vhosts.entries()].map(([d]) => d).slice(0, 200);
            const out = [];
            for (const d of domains) out.push(await deps.cloudflare.dnsStatus(d));
            return { routes: out };
        },
        'POST /api/v1/cloudflare/dns/sync': async ({ req }) => {
            const body = await readBody(req);
            const domain = String(body.domain || '').toLowerCase();
            if (!deps.vhosts.get(domain)) throw new HttpError(404, 'vhost.notFound', t('errors.vhostNotFound'));
            return { domain, result: await deps.cloudflare.ensureRecords(domain), status: await deps.cloudflare.dnsStatus(domain) };
        },
        // Notification center.
        'GET /api/v1/notify': () => deps.notifier.status(),
        'POST /api/v1/notify/test': async ({ req }) => {
            const body = await readBody(req);
            const r = deps.notifier.test(String(body.channel || ''));
            if (!r.ok) throw new HttpError(400, r.code, t(`errors.${r.code.replace('.', '_')}`));
            return { success: true };
        },
        // Certificates (src/tls). Keys are written to disk and never returned.
        'GET /api/v1/certs': () => deps.tls.status(),
        'POST /api/v1/certs': async ({ req }) => {
            const body = await readBody(req);
            try {
                const info = deps.tls.store.put(String(body.name || ''), body.cert, body.key);
                deps.tls.reload();
                return { success: true, certificate: { name: body.name, ...info } };
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('certs.')) throw new HttpError(400, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        'POST /api/v1/certs/delete': async ({ req }) => {
            const body = await readBody(req);
            if (!deps.tls.store.remove(String(body.name || ''))) throw new HttpError(404, 'certs.notFound', t('errors.certs_notFound'));
            deps.tls.reload();
            return { success: true };
        },
        'POST /api/v1/certs/origin-pull-ca': async ({ req }) => {
            const body = await readBody(req);
            try {
                return { success: true, ca: deps.tls.putOriginPullCa(body.pem) };
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('certs.')) throw new HttpError(400, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        // Starts an ACME issuance in the background; status via GET /api/v1/certs.
        'POST /api/v1/certs/acme': () => {
            const s = deps.tls.acmeStatus();
            if (!s.enabled || !s.domains.length) throw new HttpError(409, 'acme.disabled', t('errors.acme_disabled'));
            deps.tls.issueNow({ force: true }).catch(() => {});
            return { success: true, started: true };
        },
        // Cluster workers (null list in single-process mode).
        'GET /api/v1/workers': () => ({ cluster: Boolean(deps.workers), workers: deps.workers ? deps.workers.status() : [] }),
        'POST /api/v1/workers/restart': () => {
            if (!deps.workers) throw new HttpError(409, 'workers.single', t('errors.workersSingle'));
            deps.workers.rollingRestart();
            return { success: true };
        },
        'POST /api/v1/cache/purge': async ({ req }) => {
            const body = await readBody(req);
            const host = body.domain === undefined || body.domain === '' ? null : String(body.domain).toLowerCase();
            const prefix = typeof body.prefix === 'string' && body.prefix.startsWith('/') && body.prefix.length <= 512 ? body.prefix : null;
            if (body.prefix !== undefined && body.prefix !== '' && !prefix) throw new HttpError(400, 'cache.prefix', t('errors.cachePrefix'));
            return { success: true, removed: deps.microcache.purge(host, prefix) };
        },
        // Canary: promote makes it the only primary; abort removes it.
        'POST /api/v1/routes/canary': async ({ req }) => {
            const body = await readBody(req);
            const current = vhosts.get(String(body.domain || '').toLowerCase());
            if (!current || !current.options.canary) throw new HttpError(404, 'vhost.canary', t('errors.canaryNotFound'));
            const options = { ...current.options };
            if (body.action === 'promote') {
                const backups = (options.upstreams || []).filter((u) => u.backup);
                options.upstreams = [{ ...options.canary.upstream }, ...backups];
            } else if (body.action !== 'abort') throw new HttpError(400, 'vhost.canary', t('errors.canaryAction'));
            delete options.canary;
            const r = vhosts.setOptions(body.domain, options);
            if (!r.ok) throw new HttpError(400, 'vhost.upstreams', t('errors.upstreamsInvalid'));
            vhosts.save();
            return { success: true, vhosts: vhosts.toJSON() };
        },
        'POST /api/vhosts/add': async ({ req }) => {
            const body = await readBody(req);
            if (!body.domain || body.port === undefined) throw new HttpError(400, 'vhost.required', t('errors.domainRequired'));
            const result = vhosts.set(body.domain, body.port);
            if (!result.ok) {
                if (result.error === 'port') throw new HttpError(400, 'vhost.port', t('errors.portInvalid'));
                throw new HttpError(400, 'vhost.domain', t('errors.domainInvalid', { domain: String(body.domain) }));
            }
            vhosts.save();
            if (deps.onVhostAdded) deps.onVhostAdded(result.host);
            return { success: true, vhosts: vhosts.toJSON() };
        },
        'POST /api/vhosts/delete': async ({ req }) => {
            const body = await readBody(req);
            if (!vhosts.remove(body.domain)) throw new HttpError(404, 'vhost.notFound', t('errors.domainNotFound'));
            vhosts.save();
            if (deps.onVhostRemoved) deps.onVhostRemoved(String(body.domain).toLowerCase());
            return { success: true, vhosts: vhosts.toJSON() };
        },

        'POST /api/dpsession/key': () => {
            // Rotates the key; the plaintext is returned exactly once.
            const key = deps.generateApiKey();
            settings.setSecret('dpSessionApiKey', key);
            log.info('[dpSession API] key rotated');
            return { success: true, key };
        },

        'GET /api/logs': () => log.recent(),
        'GET /api/access-logs': async () => (await tail(todayLogFile(), 64 * 1024)).slice(-80),
        'GET /api/sessions': () => dpSessions.toObject(),
        'GET /api/sessions/logs': async ({ url }) => {
            const sid = url.searchParams.get('sid') || '';
            if (!/^[0-9a-f-]{36}$/i.test(sid)) return [];
            const marker = `[SESSION: ${sid}]`;
            return (await tail(todayLogFile())).filter((l) => l.includes(marker)).slice(-50);
        },
        'GET /api/sessions/list': ({ url }) => {
            const page = Math.max(1, parseInt(url.searchParams.get('page'), 10) || 1);
            const search = (url.searchParams.get('search') || '').toLowerCase().slice(0, 200);
            const results = [];
            for (const [fingerprint, sid] of dpSessions.entries()) {
                if (!search || fingerprint.toLowerCase().includes(search) || sid.includes(search)) {
                    const ip = fingerprint.split('|')[0];
                    results.push({ fingerprint, sid, ip, isBanned: lists.isBlacklisted(ip) });
                }
            }
            return {
                items: results.slice((page - 1) * 20, page * 20),
                total: results.length,
                page,
                totalPages: Math.ceil(results.length / 20) || 1,
            };
        },
        'POST /api/sessions/ban': async ({ req }) => {
            const ip = canonicalIp((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            lists.ban(ip);
            return { success: true };
        },
        'POST /api/sessions/unban': async ({ req }) => {
            const ip = canonicalIp((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            lists.unban(ip);
            return { success: true };
        },
    };

    // Who is signed in and which workspaces they may open. A user sees only
    // their own workspaces; the platform owner sees all of them.
    function me(session) {
        const user = registry.getUser(session.userId);
        const isOwner = session.userId === OWNER_USER;
        const brief = (w, role) => ({ id: w.id, name: w.name, slug: w.slug, status: w.status, role });
        const mine = isOwner
            ? registry.listWorkspaces().map((w) => brief(w, 'platform'))
            : registry
                  .membershipsOf(session.userId)
                  .map((m) => [registry.getWorkspace(m.workspaceId), m.role])
                  .filter(([w]) => w)
                  .map(([w, role]) => brief(w, role));
        return { username: user.username, isPlatformAdmin: isOwner, mustChangePassword: Boolean(session.mustChangePassword), twoFactor: Boolean(credentialsOf(session).totpSecret), workspaces: mine };
    }

    // ---- rule engine helpers ----
    function rulesView() {
        const set = deps.ruleStore.get();
        return {
            version: set.version,
            limits: RULE_LIMITS,
            rules: [...set.rules].sort((a, b) => a.priority - b.priority).map((r) => ({ ...r, hits: deps.ruleEngine.hits(r.id) })),
            builtins: deps.ruleEngine
                .entries()
                .filter((e) => e.builtin)
                .map((e) => ({ id: e.id, check: e.check, enabled: e.enabled, mode: e.mode, priority: e.priority, locked: Boolean(e.locked), hits: deps.ruleEngine.hits(e.id) })),
        };
    }
    // Settings change that switches a built-in pack, or null when it is fixed.
    function builtinPatch(id, body) {
        const on = body.enabled;
        if (id === 'builtin:honeypot' && typeof on === 'boolean') return { honeypotEnabled: on };
        if (id === 'builtin:bots' && typeof on === 'boolean') return { botRulesEnabled: on };
        if (id === 'builtin:waf') {
            if (on === false) return { wafMode: 'off' };
            if (body.mode === 'monitor') return { wafMode: 'monitor' };
            if (body.mode === 'enforce' || on === true) return { wafMode: 'block' };
        }
        return null;
    }
    // The candidate rule set of a test or dry run; the current one when the
    // body has no rules.
    function candidateSet(body) {
        if (body.rules === undefined) return undefined;
        const c = deps.ruleStore.validate(body.rules, body.builtinPriority || deps.ruleStore.get().builtinPriority);
        return deps.ruleEngine.compile(c.rules, c.builtinPriority);
    }
    // Headers of a synthetic request: validated names, bounded sizes.
    function cleanHeaders(raw, host) {
        const pairs = [['host', host]];
        if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
            for (const [k, v] of Object.entries(raw).slice(0, 50)) {
                const name = String(k).toLowerCase();
                if (!/^[!#$%&'*+.^_`|~0-9a-z-]{1,64}$/.test(name) || name === 'host' || ['__proto__', 'constructor', 'prototype'].includes(name)) continue;
                if (typeof v === 'string' && v.length <= 1024) pairs.push([name, v]);
            }
        }
        return Object.assign(Object.create(null), Object.fromEntries(pairs));
    }

    const MAX_SSE = 10;
    const SSE_MAX_AGE_MS = 60 * 60 * 1000;
    const SSE_INTERVAL_MS = deps.sseIntervalMs || 3000;
    const sseClients = new Set();

    // Small, frequently refreshed part of the overview (sent over SSE).
    function live() {
        const m = metrics.snapshot();
        return {
            time: Date.now(),
            metrics: m,
            memory: { rss: process.memoryUsage().rss, total: os.totalmem(), free: os.freemem() },
            loadAvg: os.loadavg(),
            sessions: dpSessions.size(),
            bans: lists.blacklistEntries().length,
            maintenanceMode: Boolean(cfg().maintenanceMode),
            health: deps.health ? deps.health.snapshot() : {},
            workers: deps.workers ? deps.workers.status() : null,
            atr: deps.atr ? (({ enabled, inFlight, queued, use, counters }) => ({ enabled, inFlight, queued, use, shed: counters.shed + counters.rejectedFull + counters.timedOut }))(deps.atr.status()) : null,
            attack: deps.attack ? { state: deps.attack.status().state, active: deps.attack.active(), override: deps.attack.status().override, since: deps.attack.status().since } : null,
            recentBlocks: deps.decisions.recent({ limit: 10, blockedOnly: true }).map((d) => ({
                id: d.id,
                time: d.time,
                ip: d.ip,
                host: d.host,
                path: d.path,
                reason: d.reason,
                rule: d.rule,
            })),
        };
    }

    function summary() {
        return {
            version: deps.version,
            uptime: Math.floor(process.uptime()),
            cpus: os.cpus().length,
            config: settings.publicView(),
            vhosts: vhosts.toJSON(),
            whitelist: cfg().ipWhitelist,
            posture: posture(),
            live: live(),
        };
    }

    // Security posture checks (v3 feature 18). Each check has a stable id;
    // the UI maps ids to Turkish text and guidance.
    function posture() {
        const c = cfg();
        const loop = ['127.0.0.1', '::1', 'localhost'].includes(String(c.dashboardHost));
        const nodeMajor = Number(process.versions.node.split('.')[0]);
        const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : null;
        const checks = [
            { id: 'passwordSet', ok: Boolean(c.dashboardPasswordHash), weight: 3 },
            { id: 'twoFactor', ok: Boolean(c.totpSecret), weight: 2 },
            { id: 'dashboardLocal', ok: loop, weight: 2 },
            { id: 'requireCloudflare', ok: c.requireCloudflare !== false, weight: 2 },
            { id: 'secretsSeparate', ok: !settings.secretsInConfigFile(), weight: 2 },
            { id: 'wafBlocking', ok: c.wafMode === 'block' || c.wafMode === undefined, weight: 1 },
            { id: 'nonRoot', ok: isRoot === null ? null : !isRoot, weight: 2 },
            { id: 'nodeSupported', ok: nodeMajor >= 22, weight: 1 },
            { id: 'accessLogRetention', ok: !c.enableAccessLogs || c.accessLogRetentionDays > 0, weight: 1 },
        ];
        const scored = checks.filter((x) => x.ok !== null);
        const total = scored.reduce((a, x) => a + x.weight, 0);
        const got = scored.filter((x) => x.ok).reduce((a, x) => a + x.weight, 0);
        return { score: total ? Math.round((got / total) * 100) : 0, checks };
    }

    // Webhook and channel URLs can hold secrets in their path: tokens without
    // admin see only the origin.
    function redactSettings(s) {
        const out = { ...s };
        if (Array.isArray(out.webhooks)) out.webhooks = out.webhooks.map((h) => ({ ...h, url: redactUrl(h.url) }));
        if (out.notifications && Array.isArray(out.notifications.channels)) out.notifications = { ...out.notifications, channels: out.notifications.channels.map((c) => (c.url ? { ...c, url: redactUrl(c.url) } : c)) };
        return out;
    }

    function originAllowed(req) {
        const origin = req.headers.origin;
        if (!origin) return true; // same-origin fetches from older browsers, CLI tools
        try {
            return new URL(origin).host === req.headers.host;
        } catch {
            return false;
        }
    }

    async function handle(req, res) {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'no-referrer');

        let url;
        try {
            url = new URL(req.url, 'http://dashboard.invalid');
        } catch {
            return send(res, 400, { error: 'Bad request', code: 'url.invalid' });
        }
        const pathname = url.pathname;

        // Probes for load balancers, Docker and Prometheus. No secrets here.
        if (pathname === '/healthz') return send(res, 200, { status: 'ok' });
        if (pathname === '/readyz') {
            const ready = deps.isReady ? deps.isReady() : true;
            return send(res, ready ? 200 : 503, { status: ready ? 'ready' : 'starting' });
        }
        if (pathname === '/metrics') {
            if (!metricsAllowed(req)) return send(res, 401, { error: t('errors.unauthorized'), code: 'auth.required' });
            res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8', 'Cache-Control': 'no-store' });
            return res.end(metrics.prometheus() + (deps.threatScore ? deps.threatScore.prometheus() : '') + (deps.microcache ? deps.microcache.prometheus() : '') + (deps.atr ? deps.atr.prometheus() : '') + workspaceMetrics());
        }

        if (!pathname.startsWith('/api/')) {
            const entry = STATIC_FILES[pathname];
            if (entry && (req.method === 'GET' || req.method === 'HEAD')) return serveStatic(req, res, entry);
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
            return res.end('not found');
        }

        const ip = clientIp(req);
        const session = sessionOf(req);
        const key = `${req.method} ${pathname}`;
        // While multi-user mode is off its API does not exist.
        if (isMultiUserPath(pathname) && !multiUserOn()) return send(res, 404, { error: t('errors.notFound'), code: 'notFound' });
        // Bearer API token; verified on every request (cheap), used only when
        // there is no session.
        const verified = deps.tokens ? deps.tokens.verify(req.headers.authorization) : null;
        const token = session ? null : verified;
        const ctx = { req, res, url, ip, session, token };

        try {
            if (req.method !== 'GET' && req.method !== 'HEAD' && !originAllowed(req)) {
                throw new HttpError(403, 'origin', t('errors.forbidden'));
            }

            const config = cfg();
            if (config.maintenanceMode && !lists.isWhitelisted(ip) && !session && key !== 'POST /api/login' && key !== 'GET /api/session') {
                throw new HttpError(503, 'maintenance', t('errors.maintenance'));
            }

            let handler = publicRoutes[key];
            if (!handler) {
                handler = routes[key];
                if (!handler) {
                    const known = [...Object.keys(routes), ...Object.keys(publicRoutes)].some((k) => k.endsWith(` ${pathname}`));
                    throw new HttpError(known ? 405 : 404, known ? 'method' : 'notFound', t('errors.notFound'));
                }
                if (token) {
                    // Tokens send no cookies, so CSRF does not apply; the scope does.
                    if (!deps.tokens.allows(token, scopeFor(key))) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
                } else {
                    if (!session) throw new HttpError(401, 'auth.required', t('errors.unauthorized'));
                    if (req.method !== 'GET' && !auth.checkCsrf(req, session)) {
                        throw new HttpError(403, 'csrf', t('errors.csrf'));
                    }
                    if (session.mustChangePassword && !PASSWORD_CHANGE_ROUTES.has(key)) throw new HttpError(403, 'auth.passwordChangeRequired', t('errors.password_changeRequired'));
                    // The legacy paths are the platform owner's (default workspace and platform).
                    if (session.userId !== OWNER_USER && !ACCOUNT_ROUTES.has(key)) throw new HttpError(403, 'forbidden', t('errors.forbidden'));
                }
            }
            const result = await handler(ctx);
            const event = AUDIT_EVENTS[key];
            if (event && deps.audit) deps.audit.record(event, ip, token ? { ...(auditDetail(key, req.parsedBody) || {}), token: token.id } : auditDetail(key, req.parsedBody));
            if (event && deps.onEvent) deps.onEvent(event, { ip, ...(auditDetail(key, req.parsedBody) || {}) });
            if (!res.headersSent) send(res, 200, result);
        } catch (err) {
            if (key === 'POST /api/login' && deps.audit && err.code !== 'auth.locked') deps.audit.recordFailure(ip, err.code || 'error');
            if (!res.headersSent) fail(res, err);
        }
    }

    const server = http.createServer((req, res) => {
        handle(req, res).catch((err) => fail(res, err));
    });
    server.requestTimeout = 30000;
    server.headersTimeout = 20000;
    server.maxHeadersCount = 100;
    return server;
}

module.exports = { createDashboardServer, HttpError, CSP };
