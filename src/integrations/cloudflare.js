'use strict';

// Cloudflare DNS adapter: keeps proxied A/AAAA records for routes.
//   ensureRecords(domain)  create missing records; update the content of
//                          records dasiiproxy created; never touch records
//                          made by hand (no dasiiproxy comment)
//   deleteRecords(domain)  delete only records dasiiproxy created
// Every call resolves to a list of { type, action, status } and never
// throws; action is created | updated | kept | foreign | deleted | failed.
// baseUrl is injectable so tests run against a local mock server.

const http = require('http');
const https = require('https');

const COMMENT = 'Added via dasiiproxy';
const RECORD_ID = /^[a-f0-9]{32}$/;
const MAX_BODY = 1024 * 1024;

function createCloudflareClient({ getConfig, log, baseUrl = 'https://api.cloudflare.com/client/v4', timeoutMs = 15000 }) {
    const base = new URL(baseUrl);
    const transport = base.protocol === 'http:' ? http : https;

    // Resolves { status, json } (json is null when the body is not JSON).
    function call(method, apiPath, payload) {
        const data = payload ? JSON.stringify(payload) : null;
        return new Promise((resolve, reject) => {
            const req = transport.request(
                {
                    method,
                    hostname: base.hostname,
                    port: base.port || undefined,
                    path: base.pathname.replace(/\/$/, '') + apiPath,
                    timeout: timeoutMs,
                    headers: {
                        Authorization: `Bearer ${getConfig().cfApiToken}`,
                        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}),
                    },
                },
                (res) => {
                    let body = '';
                    res.setEncoding('utf8');
                    res.on('data', (c) => {
                        if (body.length < MAX_BODY) body += c;
                    });
                    res.on('end', () => {
                        let json = null;
                        try {
                            json = JSON.parse(body);
                        } catch {
                            json = null;
                        }
                        resolve({ status: res.statusCode, json });
                    });
                }
            );
            req.on('timeout', () => req.destroy(new Error('timeout')));
            req.on('error', reject);
            req.end(data);
        });
    }

    const ok = (r) => r.status >= 200 && r.status < 300 && (!r.json || r.json.success !== false);
    const zonePath = (c) => `/zones/${encodeURIComponent(c.cfZoneId)}/dns_records`;

    async function list(c, domain) {
        const r = await call('GET', `${zonePath(c)}?name=${encodeURIComponent(domain)}`);
        if (!ok(r) || !r.json || !Array.isArray(r.json.result)) return { error: r.status };
        return { records: r.json.result };
    }

    async function ensureRecords(domain) {
        const c = getConfig();
        if (!(c.enableCloudflare && c.cfApiToken && c.cfZoneId && c.serverPublicIp)) return [];
        const wanted = [['A', c.serverPublicIp]];
        if (c.serverPublicIpv6) wanted.push(['AAAA', c.serverPublicIpv6]);
        const out = [];
        try {
            const found = await list(c, domain);
            if (found.error) {
                log.error('[CLOUDFLARE ERROR] list failed:', found.error);
                return [{ type: '*', action: 'failed', status: found.error }];
            }
            const cname = found.records.some((r) => r.type === 'CNAME');
            for (const [type, content] of wanted) {
                const existing = found.records.find((r) => r.type === type);
                if (cname || (existing && existing.comment !== COMMENT)) {
                    out.push({ type, action: 'foreign', status: 200 }); // hand-made: leave it
                } else if (existing && existing.content === content) {
                    out.push({ type, action: 'kept', status: 200 });
                } else if (existing) {
                    if (!RECORD_ID.test(String(existing.id))) {
                        out.push({ type, action: 'failed', status: 0 });
                        continue;
                    }
                    const r = await call('PATCH', `${zonePath(c)}/${existing.id}`, { content });
                    out.push({ type, action: ok(r) ? 'updated' : 'failed', status: r.status });
                } else {
                    const r = await call('POST', zonePath(c), { type, name: domain, content, proxied: true, comment: COMMENT });
                    out.push({ type, action: ok(r) ? 'created' : 'failed', status: r.status });
                }
            }
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
            return [{ type: '*', action: 'failed', status: 0 }];
        }
        for (const o of out) (o.action === 'failed' ? log.error : log.info)('[CLOUDFLARE]', o.action, o.type, domain, o.status);
        return out;
    }

    async function deleteRecords(domain) {
        const c = getConfig();
        if (!(c.enableCloudflare && c.cfApiToken && c.cfZoneId)) return [];
        const out = [];
        try {
            const found = await list(c, domain);
            if (found.error) {
                log.error('[CLOUDFLARE ERROR] list failed:', found.error);
                return [{ type: '*', action: 'failed', status: found.error }];
            }
            for (const rec of found.records) {
                if (rec.comment !== COMMENT) {
                    out.push({ type: rec.type, action: 'foreign', status: 200 });
                    continue;
                }
                if (!RECORD_ID.test(String(rec.id))) continue;
                const r = await call('DELETE', `${zonePath(c)}/${rec.id}`);
                out.push({ type: rec.type, action: ok(r) ? 'deleted' : 'failed', status: r.status });
            }
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
            return [{ type: '*', action: 'failed', status: 0 }];
        }
        for (const o of out) (o.action === 'failed' ? log.error : log.info)('[CLOUDFLARE]', o.action, o.type, domain, o.status);
        return out;
    }

    // Zone security level ("Under Attack" mode). Values Cloudflare accepts:
    // off, essentially_off, low, medium, high, under_attack.
    const LEVELS = ['off', 'essentially_off', 'low', 'medium', 'high', 'under_attack'];
    const levelPath = (c) => `/zones/${encodeURIComponent(c.cfZoneId)}/settings/security_level`;
    const configured = (c) => Boolean(c.cfApiToken && c.cfZoneId);
    // Resolves the current level, or null when unknown.
    async function getSecurityLevel() {
        const c = getConfig();
        if (!configured(c)) return null;
        try {
            const r = await call('GET', levelPath(c));
            const v = ok(r) && r.json && r.json.result && r.json.result.value;
            return LEVELS.includes(v) ? v : null;
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] security level read failed:', err.message);
            return null;
        }
    }
    // Resolves true when Cloudflare confirmed the new level.
    async function setSecurityLevel(value) {
        const c = getConfig();
        if (!configured(c) || !LEVELS.includes(value)) return false;
        try {
            const r = await call('PATCH', levelPath(c), { value });
            const done = ok(r) && r.json && r.json.result && r.json.result.value === value;
            (done ? log.info : log.error)('[CLOUDFLARE] security level', value, done ? 'set' : `failed (${r.status})`);
            return Boolean(done);
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] security level write failed:', err.message);
            return false;
        }
    }

    // Read-only DNS check of one route: what ensureRecords would do.
    // state: ok | missing | differs | foreign | proxiedOff | failed | off
    async function dnsStatus(domain) {
        const c = getConfig();
        if (!(c.enableCloudflare && c.cfApiToken && c.cfZoneId && c.serverPublicIp)) return { domain, state: 'off', records: [] };
        try {
            const found = await list(c, domain);
            if (found.error) return { domain, state: 'failed', status: found.error, records: [] };
            const wanted = [['A', c.serverPublicIp]];
            if (c.serverPublicIpv6) wanted.push(['AAAA', c.serverPublicIpv6]);
            const records = [];
            const cname = found.records.find((r) => r.type === 'CNAME');
            for (const [type, content] of wanted) {
                const e = found.records.find((r) => r.type === type);
                let state = 'ok';
                if (cname || (e && e.comment !== COMMENT)) state = 'foreign';
                else if (!e) state = 'missing';
                else if (e.content !== content) state = 'differs';
                else if (e.proxied === false) state = 'proxiedOff';
                records.push({ type, state, content: e ? e.content : null, wanted: content });
            }
            const order = ['failed', 'missing', 'differs', 'proxiedOff', 'foreign', 'ok'];
            const worst = records.map((r) => r.state).sort((a, b) => order.indexOf(a) - order.indexOf(b))[0] || 'ok';
            return { domain, state: worst, records };
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
            return { domain, state: 'failed', status: 0, records: [] };
        }
    }

    // Generic call for other adapters (ban sync); never logs the token.
    const request = (method, apiPath, payload) => call(method, apiPath, payload);

    return { ensureRecords, deleteRecords, dnsStatus, getSecurityLevel, setSecurityLevel, request };
}

module.exports = { createCloudflareClient, COMMENT };
