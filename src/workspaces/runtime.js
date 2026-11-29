'use strict';

// Live state of the workspaces besides 'default': one runtime per workspace,
// each with its own stores, and the host index that maps a host name to the
// workspace that owns it.
//
// A runtime is a small copy of what a v3.1 installation is: routes, bans,
// whitelist, rate limiter, rules and rule engine, decision log, metrics,
// request samples, dpsession table, access log, API tokens, audit log,
// notifier, Cloudflare client. Code that works on one workspace is handed
// that workspace's runtime and nothing else, which is what keeps one
// workspace's data out of another's reach.
//
// The default workspace is not in here: it is the platform owner's and uses
// the stores src/app.js has always had.

const fs = require('fs');
const { buildBlockList, contains, subnetKey } = require('../security/ip');
const { createVhostStore, normalizeHost, catchAllParent } = require('../config/vhosts');
const { createBanStore } = require('../security/bans');
const { createRateLimiter } = require('../security/ratelimit');
const { createRuleStore } = require('../rules/store');
const { createRuleEngine } = require('../rules/engine');
const { createDecisionLog } = require('../stats/decisions');
const { createMetrics } = require('../stats/metrics');
const { createAccessLog } = require('../logging/access-log');
const { createSessionTable } = require('../sessions/table');
const { createTokenStore } = require('../admin/tokens');
const { createAuditLog } = require('../admin/audit');
const { createNotifier } = require('../integrations/notifier');
const { createCloudflareClient } = require('../integrations/cloudflare');
const { createBanSync } = require('../integrations/cfbans');
const { createWebhooks } = require('../integrations/webhooks');
const { createStatusPage } = require('../status/page');
const path = require('path');
const { createWorkspaceSettings } = require('./settings');
const { ValidationError } = require('../config/settings');
const { DEFAULT_WORKSPACE } = require('./ids');
const { DEFAULT_QUOTAS } = require('./registry');

const SAMPLE_MAX = 500;
const SEEN_MAX = 20000;
// Status codes a workspace may supply its own error page for.
const ERROR_PAGE_CODES = [400, 401, 403, 404, 405, 413, 414, 429, 500, 502, 503, 504, 505];
const MAX_ERROR_PAGE_BYTES = 48 * 1024;
const NO_WRITER = { schedule() {}, flush: () => Promise.resolve() };
// Workspace rule engines compile user rules only, so the configuration they
// are given never changes (a new object would recompile the set).
const RULES_ONLY_CONFIG = Object.freeze({});

// Custom error pages are static HTML built from this short list. Anything
// else (scripts, frames, forms, links, images, event handlers, comments,
// URL-bearing attributes, meta refresh, CSS that loads something) is refused.
const PAGE_TAGS = new Set(['html', 'head', 'body', 'title', 'meta', 'style', 'main', 'section', 'header', 'footer', 'div', 'span', 'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'br', 'hr', 'strong', 'em', 'b', 'i', 'small', 'code', 'pre', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'blockquote']);
const PAGE_ATTRS = new Set(['class', 'id', 'lang', 'dir']);
const META_NAMES = new Set(['viewport', 'robots', 'color-scheme']);
const TAG = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)((?:\s+[a-zA-Z][a-zA-Z0-9-]*(?:\s*=\s*(?:"[^"<>]*"|'[^'<>]*'))?)*)\s*\/?>/g;
const ATTR = /([a-zA-Z][a-zA-Z0-9-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'))?/g;
function staticHtmlOk(html) {
    const body = html.replace(/^\s*<!doctype html>/i, '');
    let ok = true;
    const rest = body.replace(TAG, (all, slash, rawName, rawAttrs) => {
        const name = rawName.toLowerCase();
        if (!PAGE_TAGS.has(name)) ok = false;
        const attrs = [...String(rawAttrs || '').matchAll(ATTR)].map((m) => [m[1].toLowerCase(), m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : '']);
        if (slash && attrs.length) ok = false;
        if (name === 'meta') {
            // <meta charset> or <meta name="viewport|robots|color-scheme" content>; never http-equiv.
            const names = attrs.map((a) => a[0]);
            const named = attrs.find((a) => a[0] === 'name');
            if (!names.every((n) => ['charset', 'name', 'content'].includes(n)) || (named && !META_NAMES.has(named[1].toLowerCase())) || (names.includes('content') && !named)) ok = false;
        } else if (!attrs.every((a) => PAGE_ATTRS.has(a[0]))) ok = false;
        return '';
    });
    // Whatever is left is text: no other markup, comment or declaration.
    if (!ok || rest.includes('<')) return false;
    // Inline CSS may style the page but not load or run anything.
    for (const m of body.matchAll(/<style[^>]*>([\s\S]*?)<\/style\s*>/gi)) if (/url\s*\(|@import|expression\s*\(|\\|javascript:|behavior\s*:/i.test(m[1])) return false;
    return true;
}

function createWorkspaces({
    repo,
    registry,
    log,
    follower = false,
    defaultVhosts,
    getPlatformConfig,
    getPlatformSecret,
    getStorage,
    workerCount = 1,
    getRuleDeps = () => ({}), // { botVerifier, getScore, validateOptions }; read when a runtime is made
    hooks = {}, // { onBan(rt, target, opts), onRuleLog(rt, id, ctx), rateFactor(), notifierOptions, cloudflareBaseUrl, webhookSend }
    now = () => Date.now(),
}) {
    const runtimes = new Map(); // id -> runtime
    let index = new Map(); // host -> runtime
    let conflicts = [];
    // Access log lines of the workspace's own files stay quiet in the system log.
    const quiet = { info() {}, warn: (...a) => log.warn(...a), error: (...a) => log.error(...a) };

    function createRuntime(id) {
        const ctx = repo.context(id);
        if (ctx.isDefault) throw new Error('the default workspace has no runtime');
        if (!follower) repo.ensure(ctx);
        const meta = { status: 'active', quotas: { ...DEFAULT_QUOTAS }, name: '', slug: '', portAllowlist: [] };
        const writers = [];

        const vhosts = createVhostStore({ file: repo.file(ctx, 'routes'), log: quiet });
        const rt = { id, ctx, meta };
        // A status page lives on a sub-domain of one of the workspace's own
        // hosts, lists only its own routes, and its host is nobody's route
        // or status page. Checked on every write of the setting.
        const statusHostOk = (host) => vhosts.entries().some(([h]) => host.endsWith(`.${h}`)) && !ownerOf(host) && !statusHostTaken(host, rt) && ((getPlatformConfig().statusPage || {}).host || '') !== host;
        function guard(clean) {
            const sp = clean.statusPage;
            if (!sp) return;
            if (sp.host && !statusHostOk(sp.host)) throw new ValidationError('statusPage.host');
            for (const r of Array.isArray(sp.routes) ? sp.routes : []) if (!vhosts.get(typeof r === 'string' ? r : r.domain)) throw new ValidationError('statusPage.routes');
        }
        const settings = createWorkspaceSettings({ repo, ctx, getPlatformConfig, getPlatformSecret, getQuotas: () => meta.quotas, guard, log, readOnly: follower });
        const bans = createBanStore({ file: repo.file(ctx, 'bans'), log, readOnly: follower, now });
        writers.push(bans);

        // Whitelist (IPs and CIDR ranges), rebuilt when the settings object changes.
        let wlSource = null;
        let wlList = null;
        function whitelist() {
            const entries = settings.get().ipWhitelist;
            if (entries !== wlSource) {
                wlSource = entries;
                wlList = buildBlockList(entries).list;
            }
            return wlList;
        }

        // Per-client limit of this workspace: its own table, so a client's
        // requests to another workspace never count here. Attack mode
        // tightens it by the platform's factor.
        let limitBase = null;
        let limitFactor = null;
        let limitOut = null;
        function limiterSettings() {
            const s = settings.get();
            const f = hooks.rateFactor ? hooks.rateFactor() : null;
            if (!f) return s;
            if (s !== limitBase || f !== limitFactor) {
                limitBase = s;
                limitFactor = f;
                limitOut = { ...s, rateLimit: { ...s.rateLimit, limit: Math.max(1, Math.floor(s.rateLimit.limit * f)) } };
            }
            return limitOut;
        }
        const limiter = createRateLimiter({
            getSettings: limiterSettings,
            now,
            onBan(ip, key, durationMs, strike) {
                const target = key.includes('/') ? key : ip;
                const opts = { reason: `rate limit (strike ${strike})`, source: 'rateLimit', durationMs };
                bans.ban(target, opts);
                if (hooks.onBan) hooks.onBan(rt, target, opts);
            },
        });

        const ruleDeps = getRuleDeps();
        const ownsHost = (h) => Boolean(vhosts.get(h));
        const ruleStore = createRuleStore({
            file: repo.file(ctx, 'rules'),
            historyFile: repo.file(ctx, 'rulesHistory'),
            log,
            now,
            maxRules: () => meta.quotas.maxRules,
            validateOptions: () => ({ ...(ruleDeps.validateOptions ? ruleDeps.validateOptions() : {}), normalizeHost, ownsHost }),
        });

        // Sessions and statistics through the storage adapter, keyed by workspace.
        const store = getStorage().scoped(id, (name) => repo.file(ctx, name === 'dpsessions' ? 'sessions' : 'stats'));
        const sessionsRead = store.read('dpsessions');
        if (sessionsRead.error) log.error('[WORKSPACE]', id, 'sessions could not be read:', sessionsRead.error.message);
        let sessionsWriter = NO_WRITER;
        const sessions = createSessionTable({ initial: sessionsRead.value, now, onNew: () => hooks.onNewSession && hooks.onNewSession(rt), onChange: () => sessionsWriter.schedule() });
        if (!follower) sessionsWriter = store.writer('dpsessions', () => JSON.stringify(sessions.toObject()), { delayMs: 2000, onError: (e) => log.error('[WORKSPACE]', id, 'session save failed:', e.message) });
        writers.push(sessionsWriter);

        const metrics = createMetrics({ now, isKnownHost: ownsHost });
        metrics.restore(store.read('stats').value || null);
        const metricsWriter = follower ? NO_WRITER : store.writer('stats', () => JSON.stringify(metrics), { delayMs: 1000, onError: (e) => log.error('[WORKSPACE]', id, 'stats save failed:', e.message) });
        writers.push(metricsWriter);

        const ruleEngine = createRuleEngine({
            getConfig: () => RULES_ONLY_CONFIG,
            getRuleSet: () => ruleStore.get(),
            vhosts, // a `route` action can only reach this workspace's routes
            botVerifier: ruleDeps.botVerifier,
            getScore: ruleDeps.getScore,
            getSessionAge: (ip, req) => sessions.age(ip, req),
            onRuleLog: (ruleId, c) => hooks.onRuleLog && hooks.onRuleLog(rt, ruleId, c),
            builtins: false,
            now,
        });

        const decisions = createDecisionLog({ now });
        // Recent request summaries for rule dry runs (this workspace's only).
        const samples = new Array(SAMPLE_MAX);
        let sampleNext = 0;
        let sampleCount = 0;

        const accessLog = createAccessLog({ dir: follower ? repo.dir(ctx, 'logs') : repo.ensure(ctx, 'logs'), log, now, getRetentionDays: () => meta.quotas.logRetentionDays });
        writers.push(accessLog);

        const tokens = createTokenStore({ file: repo.file(ctx, 'tokens'), log, now });
        if (!follower) writers.push(tokens);
        // Workspace audit log, and the append-only record of platform-owner access.
        const audit = createAuditLog({ file: repo.file(ctx, 'audit'), log, now });
        const adminAccess = createAuditLog({ file: repo.file(ctx, 'adminAccess'), log, now });
        writers.push(audit, adminAccess);

        const notifier = follower
            ? { notify() {}, tick() {}, test: () => ({ ok: false, code: 'notify.notConfigured' }), status: () => null }
            : createNotifier({ getConfig: () => settings.get(), log, now, timeZone: () => settings.get().timezone, ...(hooks.notifierOptions || {}) });
        // Bound to this workspace's token and zone; cloudflareFor(domain)
        // picks the zone the domain lives in.
        const cfClient = (getConfig) => createCloudflareClient({ getConfig, log, ...(hooks.cloudflareBaseUrl ? { baseUrl: hooks.cloudflareBaseUrl } : {}) });
        const cloudflare = cfClient(() => settings.get());
        const cloudflareFor = (domain) => cfClient(() => ({ ...settings.get(), cfZoneId: settings.zoneFor(domain) }));
        const banSync = createBanSync({ getConfig: () => settings.get(), request: cloudflare.request, listBans: () => bans.list(), log, now });

        // Outbound webhooks of this workspace: only its own events.
        const webhooks = follower ? null : createWebhooks({ getConfig: () => settings.get(), log, ...(hooks.webhookSend ? { send: hooks.webhookSend } : {}) });
        // Status page on a host name of this workspace, listing its routes only.
        const statusPage = createStatusPage({
            getConfig: () => settings.get(),
            normalizeHost,
            now,
            attackActive: () => Boolean(hooks.attackActive && hooks.attackActive()),
            stateOf(domain) {
                const r = vhosts.get(domain);
                if (!r) return 'unknown';
                if (r.maintenance) return 'maintenance';
                return hooks.routeState ? hooks.routeState(domain, r) : 'unknown';
            },
        });

        // Custom error pages (error-pages/<code>.html), pre-split at their
        // placeholders like the platform pages. Code comes from a fixed list.
        const errorPages = new Map();
        const errorPageFile = (code) => path.join(repo.dir(ctx, 'errorPages'), `${code}.html`);
        const splitPage = (html) => html.split(/\{\{(requestId|host|time)\}\}/).map((part, i) => (i % 2 ? part : Buffer.from(part)));
        function loadErrorPages() {
            errorPages.clear();
            for (const code of ERROR_PAGE_CODES) {
                try {
                    const html = fs.readFileSync(errorPageFile(code), 'utf8');
                    // A file put there by hand gets the same check as an upload.
                    if (Buffer.byteLength(html) <= MAX_ERROR_PAGE_BYTES && staticHtmlOk(html)) errorPages.set(code, splitPage(html));
                } catch {
                    // no custom page for this code
                }
            }
        }

        // Clients seen in this workspace (bounded), for the scoped score view.
        const seen = new Map();
        // Quota counters.
        let inFlight = 0;
        let rpsStart = 0;
        let rpsCount = 0;
        const perWorker = (n) => (n > 0 ? Math.max(1, Math.floor(n / Math.max(1, workerCount))) : 0);

        Object.assign(rt, {
            settings,
            vhosts,
            bans,
            limiter,
            ruleStore,
            ruleEngine,
            decisions,
            metrics,
            sessions,
            accessLog,
            tokens,
            audit,
            adminAccess,
            notifier,
            cloudflare,
            cloudflareFor,
            banSync,
            webhooks,
            statusPage,
            // Events of this workspace go to its own webhooks.
            onEvent: (event, data) => webhooks && webhooks.emit(event, data),
            // The parts of this workspace's page for a status code, or null
            // (then the platform page is used).
            errorPage: (code) => (settings.get().customErrorPages ? errorPages.get(code) || null : null),
            errorPageCodes: () => [...errorPages.keys()],
            setErrorPage(code, html) {
                if (!ERROR_PAGE_CODES.includes(code)) return { ok: false, error: 'code' };
                if (html === null || html === '') {
                    fs.rmSync(errorPageFile(code), { force: true });
                    errorPages.delete(code);
                    return { ok: true };
                }
                // A page is static HTML from a short allowlist of tags and attributes.
                if (typeof html !== 'string' || Buffer.byteLength(html) > MAX_ERROR_PAGE_BYTES || !staticHtmlOk(html)) return { ok: false, error: 'content' };
                repo.ensure(ctx, 'errorPages');
                fs.writeFileSync(errorPageFile(code), html, { mode: 0o600 });
                errorPages.set(code, splitPage(html));
                return { ok: true };
            },
            ownsHost,
            isWhitelisted: (ip) => contains(whitelist(), ip),
            isBanned: (ip) => bans.isBanned(ip),
            suspended: () => meta.status === 'suspended',
            // Soft requests-per-second budget (0: none); a fixed one-second window.
            overBudget() {
                const max = perWorker(meta.quotas.requestsPerSecond);
                if (!max) return false;
                const t = now();
                if (t - rpsStart >= 1000) {
                    rpsStart = t;
                    rpsCount = 0;
                }
                return ++rpsCount > max;
            },
            // Concurrent proxied requests (0: no limit). acquire() answers
            // false when the workspace is at its limit; release() gives one back.
            acquire() {
                const max = perWorker(meta.quotas.maxConnections);
                if (max && inFlight >= max) return false;
                inFlight++;
                return true;
            },
            release() {
                if (inFlight > 0) inFlight--;
            },
            inFlight: () => inFlight,
            recordSample(req, ctx2, whitelisted) {
                samples[sampleNext] = { method: req.method, url: req.url.length > 2048 ? req.url.slice(0, 2048) : req.url, headers: req.headers, client: ctx2.client, whitelisted };
                sampleNext = (sampleNext + 1) % SAMPLE_MAX;
                if (sampleCount < SAMPLE_MAX) sampleCount++;
            },
            recentSamples(n) {
                const out = [];
                for (let i = 1; i <= Math.min(n, sampleCount); i++) out.push(samples[(sampleNext - i + SAMPLE_MAX) % SAMPLE_MAX]);
                return out;
            },
            // Keyed like the threat score table: IPv4 address or IPv6 /64.
            sawClient(ip) {
                const key = subnetKey(ip);
                if (!seen.has(key) && seen.size >= SEEN_MAX) seen.delete(seen.keys().next().value);
                seen.set(key, now());
            },
            hasSeen: (ip) => seen.has(subnetKey(ip)),
            hasSeenKey: (key) => seen.has(key),
            seenClients: () => [...seen.keys()],
            logRequest(ip, method, host, url, sessionId) {
                accessLog.write(`[SESSION: ${sessionId}] IP: ${ip} | METHOD: ${method} | URL: ${host}${url}`);
            },
            logsDir: () => repo.dir(ctx, 'logs'),
            // Re-reads this workspace's files (hot reload, SIGHUP, followers).
            loadFiles() {
                settings.load();
                vhosts.load();
                bans.load();
                ruleStore.load();
                tokens.load();
                loadErrorPages();
            },
            saveStats: () => metricsWriter.schedule(),
            sweep() {
                limiter.sweep();
                bans.sweep();
                ruleEngine.sweep();
            },
            async close() {
                metricsWriter.schedule();
                await Promise.all(writers.map((w) => w.flush()));
                metrics.close();
            },
        });
        rt.loadFiles();
        return rt;
    }

    // Brings the runtimes in line with the registry, then rebuilds the host
    // index. Returns the ids that were added and removed.
    function sync() {
        const wanted = new Map(registry.listWorkspaces().filter((w) => w.id !== DEFAULT_WORKSPACE).map((w) => [w.id, w]));
        const added = [];
        const removed = [];
        for (const [id, rt] of runtimes) {
            if (wanted.has(id)) continue;
            runtimes.delete(id);
            removed.push(id);
            rt.close().catch(() => {});
        }
        for (const [id, w] of wanted) {
            let rt = runtimes.get(id);
            if (!rt) {
                try {
                    rt = createRuntime(id);
                } catch (e) {
                    log.error('[WORKSPACE]', id, 'could not be started:', e.message);
                    continue;
                }
                runtimes.set(id, rt);
                added.push(id);
            }
            const quotasChanged = JSON.stringify(rt.meta.quotas) !== JSON.stringify(w.quotas);
            Object.assign(rt.meta, { status: w.status, quotas: { ...w.quotas }, name: w.name, slug: w.slug, portAllowlist: [...w.portAllowlist], createdAt: w.createdAt });
            if (quotasChanged) rt.settings.refresh();
        }
        reindex();
        return { added, removed };
    }

    // host -> owning runtime. A host name belongs to one workspace: one that
    // also exists in the default workspace or in an older workspace is left
    // out (and reported), so a hand-edited file cannot take a host over.
    function reindex() {
        const next = new Map();
        const dropped = [];
        const ordered = [...runtimes.values()].sort((a, b) => (a.meta.createdAt || 0) - (b.meta.createdAt || 0) || (a.id < b.id ? -1 : 1));
        for (const rt of ordered) {
            for (const [host] of rt.vhosts.entries()) {
                if (defaultVhosts.get(host) || next.has(host)) dropped.push({ host, workspace: rt.id });
                else next.set(host, rt);
            }
        }
        if (dropped.length && JSON.stringify(dropped) !== JSON.stringify(conflicts)) log.error('[WORKSPACE] host assigned twice, ignoring the later one:', dropped.map((d) => d.host).join(', '));
        conflicts = dropped;
        index = next;
    }

    // Is this host name taken as a status page host by a workspace other than `except`?
    function statusHostTaken(host, except) {
        for (const rt of runtimes.values()) if (rt !== except && rt.settings.get().statusPage && rt.settings.get().statusPage.host === host) return true;
        return false;
    }

    // Who owns a host: 'default', a workspace id, or null.
    function ownerOf(host) {
        if (!host) return null;
        if (defaultVhosts.get(host)) return DEFAULT_WORKSPACE;
        const rt = index.get(host);
        if (rt) return rt.id;
        // Not serving (conflict or not indexed yet) but present in a file.
        for (const r of runtimes.values()) if (r.vhosts.get(host)) return r.id;
        return null;
    }

    // The route key serving a host (v3.3): the host itself when any
    // workspace has a route for it, else a catch-all parent domain. Exact
    // routes always win, so a catch-all never takes another workspace's host.
    function matchHost(host) {
        if (!host) return null;
        if (defaultVhosts.get(host) || index.has(host)) return host;
        return catchAllParent(host, (h) => allRoutes.get(h));
    }

    // Routes of every workspace, the default one included (health checks,
    // upstream agents and the balancer work on all of them).
    const allRoutes = {
        get(host) {
            const rt = index.get(host);
            return rt ? rt.vhosts.get(host) : defaultVhosts.get(host);
        },
        entries() {
            const out = defaultVhosts.entries();
            for (const [host, rt] of index) out.push([host, rt.vhosts.get(host)]);
            return out;
        },
    };

    // Adds or changes a route of a workspace (platform owner action). The
    // host must be free or already this workspace's.
    // Returns { ok, host } or { ok: false, error: 'domain'|'port'|'options'|'taken'|'quota' }.
    function setRoute(rt, domain, value, options) {
        const host = normalizeHost(domain);
        if (!host) return { ok: false, error: 'domain' };
        const owner = ownerOf(host);
        if (owner && owner !== rt.id) return { ok: false, error: 'taken' };
        if (!owner && rt.vhosts.size() >= rt.meta.quotas.maxRoutes) return { ok: false, error: 'quota' };
        const r = rt.vhosts.set(host, value, options);
        if (!r.ok) return r;
        rt.vhosts.save();
        reindex();
        return r;
    }
    function removeRoute(rt, domain) {
        const ok = rt.vhosts.remove(domain);
        if (ok) {
            rt.vhosts.save();
            reindex();
        }
        return ok;
    }

    // Deletes a workspace's runtime and files. The caller has checked that
    // it has no routes and has removed it from the registry.
    async function destroy(id) {
        const rt = runtimes.get(id);
        if (!rt) return false;
        runtimes.delete(id);
        reindex();
        await rt.close();
        try {
            getStorage().scoped(id, () => '').remove();
        } catch (e) {
            log.error('[WORKSPACE]', id, 'stored documents could not be removed:', e.message);
        }
        repo.remove(rt.ctx);
        return true;
    }

    // Watches the workspace directories for changes made by hand, the CLI or
    // (for followers) the leader. cb is debounced by the caller.
    function watch(cb) {
        try {
            fs.mkdirSync(repo.root, { recursive: true, mode: 0o700 });
            const w = fs.watch(repo.root, { recursive: true }, () => cb());
            w.on('error', (e) => log.error('[WATCH ERROR]', e.message));
            return w;
        } catch (e) {
            log.error('[WATCH ERROR]', e.message);
            return null;
        }
    }

    return {
        sync,
        reindex,
        ownerOf,
        matchHost,
        allRoutes,
        setRoute,
        removeRoute,
        destroy,
        watch,
        // Hot path: the runtime that owns a host, or undefined (default workspace or unknown).
        byHost: (host) => index.get(host),
        get: (id) => runtimes.get(id) || null,
        list: () => [...runtimes.values()],
        size: () => runtimes.size,
        conflicts: () => conflicts.slice(),
        reloadFiles() {
            for (const rt of runtimes.values()) rt.loadFiles();
            reindex();
        },
        sweep() {
            for (const rt of runtimes.values()) rt.sweep();
        },
        tick() {
            for (const rt of runtimes.values()) {
                rt.notifier.tick();
                rt.statusPage.tick();
            }
        },
        // The status page served on this host name, if a workspace has one.
        // Checked again here, so a setting that got in another way (a file
        // edited by hand) cannot put a page on a host outside the workspace.
        // Returns the runtime whose status page it is (rt.statusPage answers).
        statusFor(host) {
            if (!host || ownerOf(host)) return null;
            for (const rt of runtimes.values()) if (rt.statusPage.matches(host) && rt.vhosts.entries().some(([h]) => host.endsWith(`.${h}`))) return rt;
            return null;
        },
        statusHostTaken,
        saveStats() {
            for (const rt of runtimes.values()) rt.saveStats();
        },
        async close() {
            await Promise.all([...runtimes.values()].map((rt) => rt.close()));
        },
    };
}

module.exports = { createWorkspaces, SAMPLE_MAX, ERROR_PAGE_CODES, staticHtmlOk };
