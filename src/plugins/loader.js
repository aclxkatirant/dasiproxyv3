'use strict';

// Plugins: trusted JavaScript modules loaded from <dataDir>/plugins/.
// A plugin runs inside the dasiiproxy process with full access to it, so
// only install code you would run as the service user. Off by default:
//   "plugins": { "enabled": true, "list": ["geo-block"] }
// loads <dataDir>/plugins/geo-block.js (or geo-block/index.js).
//
// A plugin exports { name?, version?, setup(api) }. api:
//   onRequest(fn)  fn({ ip, host, method, path, headers }) runs for every
//                  request the pipeline lets through, synchronously; return
//                  { action: 'block', status?: 403|429|451|503, reason? } to
//                  refuse it, anything else to continue
//   onEvent(fn)    fn(event, data) for the events outbound webhooks get
//   log            info/warn/error with the plugin name
//   getConfig()    current settings (read only; secrets are not included)
// Errors thrown by hooks are caught and counted; a plugin whose request
// hook fails 100 times is switched off until the next restart.

const fs = require('fs');
const path = require('path');

const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,40}$/;
const BLOCK_STATUS = new Set([403, 429, 451, 503]);
const MAX_ERRORS = 100;

function createPluginHost({ dataDir, getConfig, getPublicConfig = getConfig, log }) {
    const dir = path.join(dataDir, 'plugins');
    const plugins = []; // { name, version, file, error, errors, requestHook, eventHook, disabled }
    let requestHooks = [];

    function resolveFile(name) {
        let real;
        try {
            real = fs.realpathSync(dir);
        } catch {
            return null;
        }
        for (const candidate of [path.join(dir, `${name}.js`), path.join(dir, name, 'index.js')]) {
            let file;
            try {
                file = fs.realpathSync(candidate);
            } catch {
                continue;
            }
            // Symlinks must not lead outside the plugins directory.
            if (file.startsWith(real + path.sep)) return file;
        }
        return null;
    }

    function load() {
        const s = getConfig().plugins || {};
        if (!s.enabled || !Array.isArray(s.list)) return plugins;
        for (const name of s.list) {
            const entry = { name, version: null, file: null, error: null, errors: 0, requestHook: null, eventHook: null, disabled: false };
            plugins.push(entry);
            if (!NAME_RE.test(String(name))) {
                entry.error = 'plugins.name';
                continue;
            }
            const file = resolveFile(name);
            if (!file) {
                entry.error = 'plugins.missing';
                log.error('[PLUGIN] not found:', name);
                continue;
            }
            entry.file = path.relative(dataDir, file);
            const prefix = `[PLUGIN ${name}]`;
            const api = {
                onRequest(fn) {
                    if (typeof fn === 'function') entry.requestHook = fn;
                },
                onEvent(fn) {
                    if (typeof fn === 'function') entry.eventHook = fn;
                },
                log: { info: (...a) => log.info(prefix, ...a), warn: (...a) => log.warn(prefix, ...a), error: (...a) => log.error(prefix, ...a) },
                getConfig: () => getPublicConfig(),
            };
            try {
                const mod = require(file);
                if (!mod || typeof mod.setup !== 'function') throw Object.assign(new Error('no setup()'), { code: 'plugins.noSetup' });
                entry.version = typeof mod.version === 'string' ? mod.version.slice(0, 32) : null;
                mod.setup(api);
                log.info('[PLUGIN] loaded:', name, entry.version || '');
            } catch (e) {
                entry.error = e.code && String(e.code).startsWith('plugins.') ? e.code : 'plugins.setup';
                entry.requestHook = null;
                entry.eventHook = null;
                log.error('[PLUGIN] failed to load:', name, e.message);
            }
        }
        requestHooks = plugins.filter((p) => p.requestHook);
        return plugins;
    }

    // Hot path: returns null (continue) or { status, reason, plugin }.
    function checkRequest(info) {
        for (const p of requestHooks) {
            if (p.disabled) continue;
            let r;
            try {
                r = p.requestHook(info);
            } catch (e) {
                if (++p.errors >= MAX_ERRORS) {
                    p.disabled = true;
                    log.error('[PLUGIN] request hook switched off after errors:', p.name);
                } else if (p.errors <= 3) log.error('[PLUGIN] request hook error:', p.name, e.message);
                continue;
            }
            if (r && r.action === 'block') return { status: BLOCK_STATUS.has(r.status) ? r.status : 403, reason: typeof r.reason === 'string' ? r.reason.slice(0, 100) : '', plugin: p.name };
        }
        return null;
    }

    function emit(event, data) {
        for (const p of plugins) {
            if (!p.eventHook) continue;
            try {
                p.eventHook(event, data);
            } catch (e) {
                p.errors++;
                if (p.errors <= 3) log.error('[PLUGIN] event hook error:', p.name, e.message);
            }
        }
    }

    const status = () => plugins.map((p) => ({ name: p.name, version: p.version, file: p.file, loaded: !p.error, error: p.error, errors: p.errors, disabled: p.disabled, hooks: { request: Boolean(p.requestHook), event: Boolean(p.eventHook) } }));

    return { load, checkRequest, emit, status, active: () => requestHooks.length > 0 };
}

module.exports = { createPluginHost, NAME_RE };
