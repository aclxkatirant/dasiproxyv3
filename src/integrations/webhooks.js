'use strict';

// Outbound webhooks for integrations: every change made through the
// dashboard or API (the audit events, e.g. ban.created, vhost.added,
// rule.updated, config.updated) and automatic bans (ban.created with source
// honeypot, rateLimit, waf...) are POSTed as JSON to the URLs in the setting
// `webhooks` whose `events` match:
//   { id, event, time, data }
// Signed like notification webhooks: X-Dasii-Timestamp and
// X-Dasii-Signature: sha256=HMAC(notifyWebhookSecret, `${ts}.${body}`).
// Deliveries are queued (at most 1000) and retried up to 3 times (after 1 s,
// 10 s, 60 s); the last 50 results are kept for the status view.

const crypto = require('crypto');
const https = require('https');
const { matches } = require('./notifier');
const { safeLookup, urlAllowed, guardSocket } = require('../util/safe-lookup');

const MAX_QUEUE = 1000;
const RETRY_MS = [1000, 10000, 60000];

function createWebhooks({ getConfig, log, now = () => Date.now(), send = defaultSend, setTimer = setTimeout }) {
    const recent = [];
    let queued = 0;
    const counters = { delivered: 0, failed: 0, dropped: 0 };

    function hooks() {
        const list = getConfig().webhooks;
        return Array.isArray(list) ? list.filter((h) => h && h.enabled !== false && typeof h.url === 'string' && h.url.startsWith('https://')) : [];
    }

    function record(entry) {
        recent.unshift(entry);
        if (recent.length > 50) recent.pop();
    }

    function attempt(hook, payload, tries) {
        const body = JSON.stringify(payload);
        const ts = String(Math.floor(now() / 1000));
        const headers = { 'Content-Type': 'application/json', 'X-Dasii-Event': payload.event, 'X-Dasii-Delivery': payload.id, 'X-Dasii-Timestamp': ts };
        const secret = getConfig().notifyWebhookSecret;
        if (secret) headers['X-Dasii-Signature'] = `sha256=${crypto.createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex')}`;
        send(hook.url, body, headers, (err, status) => {
            if (!err && status >= 200 && status < 300) {
                queued--;
                counters.delivered++;
                record({ hook: hook.id, event: payload.event, id: payload.id, time: now(), status, tries: tries + 1 });
                return;
            }
            if (tries < RETRY_MS.length) {
                const timer = setTimer(() => attempt(hook, payload, tries + 1), RETRY_MS[tries]);
                if (timer && typeof timer.unref === 'function') timer.unref();
                return;
            }
            queued--;
            counters.failed++;
            record({ hook: hook.id, event: payload.event, id: payload.id, time: now(), status: status || 0, error: err ? String(err.message || err).slice(0, 120) : null, tries: tries + 1 });
            log.error('[WEBHOOK] delivery failed:', hook.id, payload.event, err ? err.message : status);
        });
    }

    function emit(event, data) {
        const list = hooks().filter((h) => matches(h.events || ['*'], event));
        if (!list.length) return 0;
        const payload = { id: crypto.randomUUID(), event, time: now(), data: data || {} };
        let n = 0;
        for (const hook of list) {
            if (queued >= MAX_QUEUE) {
                counters.dropped++;
                continue;
            }
            queued++;
            n++;
            attempt(hook, payload, 0);
        }
        return n;
    }

    function status() {
        // URLs may carry secrets in their path: only the origin is shown.
        return { hooks: hooks().map((h) => ({ id: h.id, url: redactUrl(h.url), events: h.events || ['*'] })), queued, ...counters, recent: recent.slice() };
    }

    return { emit, status };
}

function defaultSend(url, body, headers, done) {
    let finished = false;
    const end = (err, status) => {
        if (finished) return;
        finished = true;
        done(err, status);
    };
    // Internal targets are refused: IP literals here, names in safeLookup,
    // and the connected address in guardSocket (SSRF).
    if (!urlAllowed(url)) return end(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }), 0);
    const req = https.request(url, { method: 'POST', headers: { ...headers, 'Content-Length': Buffer.byteLength(body) }, timeout: 10000, lookup: safeLookup }, (res) => {
        res.resume();
        res.on('end', () => end(null, res.statusCode));
    });
    guardSocket(req);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => end(e, 0));
    req.end(body);
}

function redactUrl(url) {
    try {
        const u = new URL(url);
        return u.pathname === '/' && !u.search ? u.origin : `${u.origin}/…`;
    } catch {
        return '';
    }
}

module.exports = { createWebhooks, redactUrl };
