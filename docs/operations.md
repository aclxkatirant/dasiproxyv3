# Operations

## Day to day

```sh
dasiiproxy status                       # summary, and whether the server runs
dasiiproxy add shop.example.com 3000    # new route (Cloudflare record if enabled)
dasiiproxy ban 203.0.113.0/24 --minutes 60 --reason scanner
sudo systemctl reload dasiiproxy        # re-read files (SIGHUP), no restart
journalctl -u dasiiproxy -f             # logs
```

Hot reload (`hotDomainDetect`) watches the data directory, so manual edits
of `config.json`, `vhosts.json` and `blacklist.json` apply within a second.

## Backups

```sh
echo 'long passphrase' | dasiiproxy backup --passphrase-stdin
echo 'long passphrase' | dasiiproxy restore backups/dasiiproxy-*.json --passphrase-stdin
```

Schedule the first command with a systemd timer or cron. Restores always
back up the current state first.

## Health and monitoring

- `GET /healthz` and `GET /readyz` on the dashboard listener for probes.
- `GET /metrics` (Prometheus): requests, blocks by reason, responses by
  class, latency histogram, per-route requests, open connections,
  event-loop delay, RSS. Labels are bounded (no IPs or URLs). Scrape from
  the same machine, or create a token under Entegrasyonlar and send
  `Authorization: Bearer <token>`.
- Upstream health: every route's target is checked every 30 s (10 s while
  down). A target that is down answers 502 at once; Discord gets one alert
  when it goes down and one when it is back.

## Updating

Re-run `install.sh` (optionally `DASIIPROXY_REF=<tag>`). It backs up the
data directory, checks out the release, runs `npm ci`, restarts and rolls
back if the service does not come up.

## Performance tuning

dasiiproxy runs one Node.js process. Measured on a laptop (see
`bench/RESULTS.md`) it forwards about 2 000 small requests per second per
core with keep-alive, and rejects attacks at close to the speed of the
machine. For more:

- Keep Cloudflare in front; let it absorb volumetric attacks.
- Raise open-file limits for many connections: `LimitNOFILE=65535` in the
  unit (or `ulimit -n`), and `net.core.somaxconn=4096`.
- Behind Cloudflare, keep the proxy's keep-alive timeout (75 s) above
  Cloudflare's idle timeout so the edge can reuse connections.
- `UV_THREADPOOL_SIZE=8` helps when many DNS lookups (search-bot
  verification) or file writes run at once.
- `--max-old-space-size=512` (or PM2 `max_memory_restart`) caps memory;
  all in-memory tables are bounded already.
- Run upstream applications on the same machine to keep the 127.0.0.1 hop
  short.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Every request gets "Erişim engellendi" with 403 | Requests do not come from Cloudflare. Check `requireCloudflare`, `cloudflareTunnelProxies` (cloudflared) or `trustedProxies` (nginx). |
| Real visitors are rate limited | Shared IPs or an app making many calls. Raise `rateLimit.limit` or whitelist the range. |
| 502 for one route | Its target is down (see the route's health in the dashboard) or the port is wrong. |
| 504 on long downloads or SSE | Raise the route's `timeoutMs`. |
| Dashboard unreachable from outside | By design. Use `ssh -L 8081:127.0.0.1:8081 user@server`. |
| Locked out of the dashboard | `dasiiproxy set-password` on the server; the lock clears after 15 minutes. |
| "Why was this blocked?" | Copy the request ID from the error page into Kayıtlar → "Neden engellendi?". |
