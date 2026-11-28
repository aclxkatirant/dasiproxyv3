'use strict';

// Outbound alerts (Discord webhook). Events have stable English codes; the
// message text is Turkish from locales/tr.json (notify.events.*).
//   upstream.down  critical: red, mentions @here
//   upstream.up    resolved: green, no mention, only after a "down" alert
// One alert per (event, domain) per cooldown; the map is bounded.

const https = require('https');
const { t } = require('../i18n');

const COOLDOWN_MS = 5 * 60 * 1000;
// Event that resolves an incident -> the event that opened it.
const RESOLVES = { 'upstream.up': 'upstream.down', 'attack.ended': 'attack.started' };
const SEVERITY = {
    'upstream.down': { color: 0xe5645f, mention: true },
    'upstream.up': { color: 0x4cb782, mention: false },
    'attack.elevated': { color: 0xe2a33b, mention: false },
    'attack.started': { color: 0xe5645f, mention: true },
    'attack.escalated': { color: 0xe5645f, mention: true },
    'attack.ended': { color: 0x4cb782, mention: false },
};

function createNotifier({ getConfig, log, now = () => Date.now(), post = defaultPost, timeZone = () => 'Europe/Istanbul' }) {
    const last = new Map(); // `${event}|${domain}` -> time
    const openIncidents = new Set(); // "event|domain" of sent incident openers

    function defaultPostLog(err) {
        log.error('[DISCORD WEBHOOK ERROR]', err.message);
    }

    function notify(event, domain, detail) {
        const webhook = getConfig().discordWebhook;
        if (!webhook || !webhook.startsWith('https://')) return false;
        // A "resolved" message only follows a sent opener.
        if (RESOLVES[event] && !openIncidents.has(`${RESOLVES[event]}|${domain}`)) return false;
        const key = `${event}|${domain}`;
        const t0 = now();
        if (t0 - (last.get(key) || 0) < COOLDOWN_MS) return false;
        last.set(key, t0);
        if (last.size > 2000) for (const [k, at] of last) if (t0 - at >= COOLDOWN_MS) last.delete(k);
        if (Object.values(RESOLVES).includes(event)) openIncidents.add(`${event}|${domain}`);
        if (RESOLVES[event]) openIncidents.delete(`${RESOLVES[event]}|${domain}`);

        const sev = SEVERITY[event] || { color: 0x8a8f98, mention: false };
        const ek = event.replace(/\./g, '_');
        let when;
        try {
            when = new Intl.DateTimeFormat('tr-TR', { timeZone: timeZone(), dateStyle: 'short', timeStyle: 'medium' }).format(new Date(t0));
        } catch {
            when = new Date(t0).toISOString();
        }
        const fields = [
            { name: t('notify.domain'), value: `\`${domain}\``, inline: true },
            { name: t('notify.time'), value: `\`${when}\``, inline: true },
        ];
        if (detail && typeof detail === 'object') {
            for (const [k, v] of Object.entries(detail).slice(0, 6)) fields.push({ name: t(`notify.fields.${k}`), value: `\`${String(v).slice(0, 200)}\``, inline: true });
        } else if (detail) fields.push({ name: t('notify.error'), value: `\`${String(detail).slice(0, 200)}\``, inline: false });
        const body = {
            content: sev.mention ? '@here' : undefined,
            allowed_mentions: { parse: sev.mention ? ['everyone'] : [] },
            embeds: [{ title: t(`notify.events.${ek}.title`), description: t(`notify.events.${ek}.body`, { domain }), color: sev.color, fields, footer: { text: t('notify.footer') } }],
        };
        post(webhook, body, defaultPostLog);
        return true;
    }

    return { notify };
}

function defaultPost(url, body, onError) {
    const req = https.request(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, timeout: 10000 });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', onError);
    req.end(JSON.stringify(body));
}

module.exports = { createNotifier };
