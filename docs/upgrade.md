# Upgrading from v2 to v3

v3 keeps your routes, bans, sessions and settings. The installer and the
`migrate` command convert everything; a backup is taken first.

## What changes for you

- **Login.** The dashboard password is stored as a scrypt hash in
  `secrets.json`. Your v2 password keeps working and is hashed on first
  start. `?auth=` URLs and the `x-dashboard-password` header are gone; log in
  through the dashboard, optionally with TOTP.
- **Dashboard address.** It listens on `127.0.0.1:8081` only. Use an SSH
  tunnel: `ssh -L 8081:127.0.0.1:8081 user@server`. The `/classic` page was
  removed.
- **Client IPs.** `CF-Connecting-IP` is trusted only from Cloudflare edge
  addresses or a configured `cloudflared`; direct hits are refused
  (`requireCloudflare`). Behind nginx or a load balancer, list it in
  `trustedProxies`; with Cloudflare Tunnel, add `127.0.0.1` to
  `cloudflareTunnelProxies`.
- **dpsession API.** The key must come in `Authorization: Bearer <key>`,
  not in the query string, and must be at least 43 characters
  (`dasiiproxy gen-key`). An empty key or domain keeps the API off.
- **Rate limit.** `rateLimit.limit` and `rateLimit.window` from your config
  are now honoured. Auto-bans are temporary (10 min, 1 h, 24 h) instead of
  permanent. IPv6 clients are counted per /64.
- **Bots.** `blockAIBots` no longer blocks Googlebot, Bingbot or Applebot.
  Use `botPolicy` for finer control.
- **Error pages.** Upstream JSON errors pass through unchanged; HTML and
  plain-text error bodies are replaced (per route: `errorPages`).
- **Methods.** PUT, PATCH and DELETE are allowed by default.
- **Removed:** the unfinished priority router (ATR) and its four settings,
  `visit_stats.json` and `priority_sites.json`.

## Linux (systemd)

```sh
curl -fsSLO https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/linux/install.sh
sudo bash install.sh
```

The script stops the v2 PM2 process, moves state into `/var/lib/dasiiproxy`,
installs the code root-owned in `/opt/dasiiproxy`, runs the service as the
unprivileged `dasiiproxy` user and rolls back if the new version does not
start.

## Manual or Windows

```sh
node bin/dasiiproxy.js migrate --from /path/to/v2 --dry-run   # see what will happen
node bin/dasiiproxy.js migrate --from /path/to/v2             # do it
```

`migrate` writes a backup to `<data>/backups/before-migrate-*.json`, drops
invalid routes and bans (they are listed), moves secrets to `secrets.json`,
hashes a plaintext password and writes `migration-report-*.json`. The v2
files are not modified. Without `--from` it migrates the data directory in
place.

## Rolling back

```sh
node bin/dasiiproxy.js restore <data>/backups/before-migrate-*.json
```

then reinstall v2 if needed. v2 cannot read a hashed password; set a new one
in `config.json` (`dashboardPassword`) for v2.
