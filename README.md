# dasiiproxy

A small reverse proxy for sites behind Cloudflare. It maps domains to local
ports, filters abusive traffic and has a local admin dashboard. One Node.js
process, no npm dependencies.

## Features

- **Virtual hosts:** `example.com -> 127.0.0.1:3000`, per-route options
  (methods, timeouts, body limit, error pages, X-Frame-Options), maintenance
  mode per route or global. HTTP and WebSocket.
- **Trusted client IP:** `CF-Connecting-IP` is only trusted from Cloudflare
  edge addresses (ranges refreshed daily) or a local `cloudflared`. Direct
  hits are refused by default (`requireCloudflare`).
- **Abuse protection:** sliding-window rate limit per IP (IPv6 per /64),
  escalating temporary bans (10 min, 1 h, 24 h), blacklist with CIDR ranges
  and expiry, CIDR whitelist, URL WAF with a monitor mode, optional AI
  crawler blocking (search engines are not blocked).
- **Dashboard:** bound to `127.0.0.1:8081`. scrypt password, optional TOTP
  2FA, CSRF protection, strict CSP.
- **Operations:** atomic state writes, hot reload of config files, `SIGHUP`
  reload, daily access logs with retention, Discord alerts, optional
  Cloudflare DNS record creation for new domains.

## Install

Linux (systemd, runs as an unprivileged `dasiiproxy` user):

```sh
curl -fsSLO https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/install.sh
less install.sh            # read it first
sudo bash install.sh
```

Code goes to `/opt/dasiiproxy` (root-owned), state to `/var/lib/dasiiproxy`.
Re-running the script updates the install; a failed start rolls back. Pin a
release with `DASIIPROXY_REF=<tag>`.

Windows (PM2): run `install.ps1` from an elevated PowerShell.

Manual:

```sh
node setup.js              # interactive wizard: password, options
node server.js
```

Requires Node.js 22 or newer.

## Dashboard access

The dashboard listens on `127.0.0.1` only. From your machine:

```sh
ssh -L 8081:127.0.0.1:8081 user@server
# then open http://127.0.0.1:8081
```

Change the password with `node bin/dasiiproxy.js set-password`.

## Files

All state lives in the data directory (`DASIIPROXY_DATA_DIR`, default: the
code directory).

| File | Content |
| --- | --- |
| `config.json` | Settings (no secrets). See `config.example.json`. |
| `secrets.json` | Password hash, TOTP secret, API tokens (mode 0600). |
| `vhosts.json` | `{"example.com": "3000"}` or `{"example.com": {"port": 3000, "timeoutMs": 30000}}`. `"maintenance"` serves a 503. |
| `blacklist.json` | Bans: `[{"target": "1.2.3.0/24", "reason": "...", "expiresAt": null}]`. A plain IP list also works. |
| `logs/access-YYYY-MM-DD.log` | Access log, if enabled. |

Secrets can also come from the environment: `DASIIPROXY_DPSESSION_API_KEY`,
`DASIIPROXY_CF_API_TOKEN`, `DASIIPROXY_DISCORD_WEBHOOK`. Ports:
`DASIIPROXY_PROXY_PORT`, `DASIIPROXY_PROXY_HOST`, `DASIIPROXY_DASHBOARD_PORT`,
`DASIIPROXY_DASHBOARD_HOST`.

## Main settings

| Key | Default | Meaning |
| --- | --- | --- |
| `requireCloudflare` | `true` | Refuse requests that did not come through Cloudflare. |
| `cloudflareTunnelProxies` | `[]` | Addresses of a local `cloudflared` (e.g. `127.0.0.1`). |
| `trustedProxies` | `[]` | Other proxies in front (nginx, load balancer). |
| `rateLimit` | `{limit: 120, window: 60000}` | Requests per window (ms) per client. |
| `rateLimitBanMultiplier` | `5` | Ban a client above `limit x multiplier`. `0` disables auto-bans. |
| `ipWhitelist` | `[]` | IPs or CIDR ranges that skip blacklist and rate limit. |
| `wafMode` | `block` | `block`, `monitor` (log only) or `off`. |
| `blockAIBots` | `false` | Block AI crawlers (GPTBot, ClaudeBot, CCBot, ...). |
| `hotDomainDetect` | `true` | Reload files when they change on disk. |
| `enableAccessLogs` | `true` | Write access logs. |
| `accessLogRetentionDays` | `14` | Delete older access logs. `0` keeps all. |
| `maxBodyBytes` | `104857600` | Request body limit (per route too). |
| `maintenanceMode` | `false` | Global 503 except for whitelisted IPs. |

Reload after editing files by hand: `sudo systemctl reload dasiiproxy`.

## Security

See [docs/security.md](docs/security.md) for the trust model and a
hardening checklist.

## Development

```sh
npm test        # node:test, no dependencies
npm run bench   # local load test, see bench/RESULTS.md
```

## License

Apache-2.0
