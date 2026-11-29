# Security model and hardening checklist

dasiiproxy is designed to sit **behind Cloudflare**. Its protections assume
that the only way to reach the origin is through Cloudflare (or a Cloudflare
Tunnel). This page explains what dasiiproxy trusts and what you must do on
the server.

## What dasiiproxy trusts

| Peer (TCP source address) | Client IP taken from | Counts as "via Cloudflare" |
|---|---|---|
| A Cloudflare edge address (bundled list, refreshed daily from cloudflare.com/ips-v4 and /ips-v6) | `CF-Connecting-IP` | yes |
| An address in `cloudflareTunnelProxies` (e.g. `127.0.0.1` for a local `cloudflared`) | `CF-Connecting-IP` | yes |
| An address in `trustedProxies` (e.g. nginx in front of dasiiproxy) | last `X-Forwarded-For` hop; `CF-Connecting-IP` only if that hop is a Cloudflare edge | only if the hop is Cloudflare |
| Anything else | the socket address; all forwarding headers ignored | no |

With `requireCloudflare: true` (the default), every request that is not "via
Cloudflare" gets 403, for HTTP and WebSocket alike. Set it to `false` only for
setups without Cloudflare; then forwarding headers from unknown peers are still
ignored, so bans and rate limits apply to the real peer.

Upstreams get the verified client IP only: `X-Forwarded-For` is rewritten,
`CF-Connecting-IP` is set to it for requests that came through Cloudflare,
and client-sent `CF-Connecting-IP`, `CF-Connecting-IPv6`, `True-Client-IP`,
`X-Real-IP`, `X-Client-IP`, `X-Cluster-Client-IP` and `Forwarded` are
dropped, so an app that reads any of them cannot be handed a made-up
address.

A bare `cf-ray` header proves nothing and is not used for trust decisions.

## Checklist

1. **Firewall the origin to Cloudflare.** Allow inbound 80/443 only from the
   ranges at <https://www.cloudflare.com/ips/>, or use a Cloudflare Tunnel and
   close 80/443 entirely. Example with `ufw`:

   ```bash
   for net in $(curl -fsS https://www.cloudflare.com/ips-v4) $(curl -fsS https://www.cloudflare.com/ips-v6); do
       ufw allow proto tcp from "$net" to any port 80,443
   done
   ufw deny 80/tcp && ufw deny 443/tcp
   ```

   Re-run it when Cloudflare publishes new ranges. dasiiproxy itself also
   rejects non-Cloudflare peers, but the firewall stops the traffic before it
   costs CPU.

   **Cloudflare's ranges are shared by every Cloudflare account.** Anyone
   can add your origin IP to a zone of their own (and set your hostname as
   the Host header) and reach dasiiproxy from a Cloudflare edge address.
   dasiiproxy still sees the real client IP and applies its own bans,
   limits and rules, but what you set in Cloudflare for your zone (WAF
   rules, Cloudflare Access, IP access rules from the ban sync, rate
   limiting) does not apply to that path. To make your zone the only way
   in, use one of:
   - **Cloudflare Tunnel** (step 2) and close 80/443 entirely;
   - **Authenticated Origin Pulls with your own certificate** (zone-level
     or per-hostname, not Cloudflare's shared origin-pull certificate,
     which every account presents) on the HTTPS listener with
     `https.originPull: true` ([https.md](https.md)), and close port 80,
     which has no client certificate check.

2. **Cloudflare Tunnel.** If `cloudflared` runs on the same host and connects
   to `http://127.0.0.1:80`, add `"cloudflareTunnelProxies": ["127.0.0.1"]`.
   Do **not** put a generic proxy there; use `trustedProxies` for nginx or a
   load balancer.

3. **Keep the dashboard private.** It listens on `127.0.0.1:8081` by default.
   Reach it with an SSH tunnel (`ssh -L 8081:127.0.0.1:8081 server`) or route
   a dedicated hostname to it through dasiiproxy and Cloudflare (HTTPS). Only
   change `dashboardHost` if you understand the exposure.

4. **Set a strong dashboard password and enable 2FA.** Run
   `node bin/dasiiproxy.js set-password` (12+ characters). Enable TOTP under
   Ayarlar. Login is throttled per IP (5 failures / 15 min) and for the whole
   account (20 failures / 15 min). During an account lock, logins from
   loopback or whitelisted IPs still work: that is the admin's way back in.

5. **Secrets.** Secrets live in `secrets.json` (mode 0600) in the data
   directory, never in `config.json`. You can supply them through
   `DASIIPROXY_CF_API_TOKEN`, `DASIIPROXY_DISCORD_WEBHOOK` and
   `DASIIPROXY_DPSESSION_API_KEY` instead. The admin API never returns them.

6. **Run unprivileged.** `installers/linux/install.sh` creates a `dasiiproxy` system user and a
   systemd unit that only has `CAP_NET_BIND_SERVICE`, a read-only code
   directory and a writable data directory (`/var/lib/dasiiproxy`).
   Updates from the dashboard do not change that: the service only writes
   a request file, and a separate root agent runs the installer with the
   requested release tag ([updates.md](updates.md)).

7. **Cloudflare SSL mode.** Use "Full (strict)" with a Cloudflare Origin
   Certificate once the HTTPS listener ships; until then traffic between
   Cloudflare and the origin is plain HTTP, so keep the origin firewalled.

8. **dpsession API.** Off by default. It needs `dpSessionApiDomain` and a key
   of at least 32 random bytes (`node bin/dasiiproxy.js gen-key`). The key is
   sent as `Authorization: Bearer <key>`, never in the URL.

## Multi-user mode

Off by default. When several people share one installation
([workspaces.md](workspaces.md)):

- It separates workspaces in the dashboard and the API. It does not
  separate them on the operating system; the upstream sites are not
  isolated from each other by dasiiproxy.
- Who may call what is declared in one table (`src/admin/routes.js`);
  handlers are built per workspace and can only reach that workspace's
  stores. `test/leak.test.js` tries every endpoint across workspaces.
- Workspace secrets are sealed with AES-256-GCM under a key derived from
  `platformSecret` in `secrets.json`; keep that file (and backups without
  a passphrase) as safe as before.
- Plugins see all traffic of all workspaces. Do not enable plugins you did
  not read.
- Give each person their own account and ask them to switch on two-step
  verification; a workspace's security score shows who has not.

## Reporting vulnerabilities

See `SECURITY.md` (added with the documentation phase). Until then, open a
private security advisory on the GitHub repository.
