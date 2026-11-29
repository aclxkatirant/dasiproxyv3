# Automation: API tokens, webhooks, SDK, config as code, plugins

## Scoped API tokens

Create tokens on **Ayarlar → API anahtarları** or with
`POST /api/v1/tokens { name, scopes, expiresDays? }` (dashboard session
only). Use them as `Authorization: Bearer dsp_<id>_<secret>` against the
dashboard port. The full token is shown once; `api-tokens.json` (0600)
keeps only a SHA-256 hash.

| Scope | Allows |
| --- | --- |
| `read` | every GET under `/api/` |
| `bans:write` | `/api/bans/*`, `/api/sessions/*` |
| `routes:write` | `/api/vhosts/*`, `/api/v1/routes*`, `/api/v1/cloudflare/dns/sync` |
| `rules:write` | `/api/v1/rules*` |
| `cache:write` | `/api/v1/cache/purge` |
| `attack:write` | `/api/v1/attack` |
| `config:write` | `/api/config`, `/api/reload`, `/api/v1/config/*`. Secrets and sensitive settings need `admin`: outbound targets (webhooks, notifications), plugins, TLS, IP trust and whitelist, and where Cloudflare points the sites (`serverPublicIp`, `serverPublicIpv6`, `enableCloudflare`, `cfZoneId`, `cfZones`) |
| `admin` | everything above and every other write endpoint |

Never with a token: login, logout, session, password, 2FA, dpsession key
rotation, token management. Token requests need no CSRF header (they carry
no cookies). The audit log records the token id. Revoke with
`POST /api/v1/tokens/revoke { id }`.

## Outbound webhooks

```json
{ "webhooks": [{ "id": "siem", "url": "https://siem.example.com/hooks/dasii", "events": ["ban.*", "vhost.*", "rule.*", "config.*"] }] }
```

Every audited change (dashboard or API) and every automatic ban is sent as
`POST { id, event, time, data }` to the hooks whose `events` match (codes or
prefixes, `*` for all). Headers: `X-Dasii-Event`, `X-Dasii-Delivery` (the
id), `X-Dasii-Timestamp` and, when the secret `notifyWebhookSecret` is set,
`X-Dasii-Signature: sha256=HMAC(secret, "<timestamp>.<body>")`. Failed
deliveries are retried after 1 s, 10 s and 60 s; at most 1000 are queued.
`GET /api/v1/webhooks` shows the last 50 results.

## SDK

`sdk/dasiiproxy.js` is a dependency-free client; see `sdk/README.md`.

## Config as code

One JSON document holds the settings (no secrets and no machine-local keys
such as `serverPublicIp`), the routes and the rule set:

```sh
dasiiproxy config export --out site.json   # current state
dasiiproxy config validate site.json       # every problem with its path
dasiiproxy config diff site.json           # what apply would change
dasiiproxy config apply site.json --dry-run
dasiiproxy config apply site.json          # backs up first, then writes
```

Over the API: `GET /api/v1/config/export`, `POST /api/v1/config/validate
{ doc }`, `POST /api/v1/config/apply { doc, dryRun }` (body limit 64 KB).
Sections are optional: `settings` changes only the keys it lists; `vhosts`
and `rules` replace the whole set. Before applying, `config.json`,
`vhosts.json` and `rules.json` are copied to
`backups/before-apply-<time>/`. A running server picks up CLI changes with
`systemctl reload dasiiproxy` (or hot reload); API applies take effect at
once.

## Plugins (trusted code)

Plugins are JavaScript modules in `<data dir>/plugins/` that run inside
the dasiiproxy process with its full permissions. Install only code you
trust as much as dasiiproxy itself. Off by default; read at startup:

```json
{ "plugins": { "enabled": true, "list": ["geo-block"] } }
```

```js
// <data dir>/plugins/geo-block.js
module.exports = {
    version: '1.0.0',
    setup(api) {
        api.onRequest((r) => (r.headers['cf-ipcountry'] === 'XX' ? { action: 'block', status: 451, reason: 'geo' } : null));
        api.onEvent((event, data) => api.log.info(event, JSON.stringify(data)));
    },
};
```

- `onRequest(fn)` runs synchronously for requests the pipeline lets
  through, with `{ ip, host, method, path, headers }`; return
  `{ action: 'block', status }` (403, 429, 451 or 503) to refuse. Keep it
  fast: it is on the hot path.
- `onEvent(fn)` receives the same events as outbound webhooks (leader only
  in cluster mode).
- `api.getConfig()` returns the settings without secrets; `api.log` writes
  with the plugin name.
- Thrown errors are caught; a request hook that fails 100 times is switched
  off. Files must resolve inside the plugins directory (symlinks out are
  refused). `GET /api/v1/plugins` and the Ayarlar page show the state.
