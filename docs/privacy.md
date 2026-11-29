# Privacy notes

dasiiproxy processes personal data on behalf of the sites it protects
(IP addresses and request details are personal data under KVKK and GDPR).
This page lists what is stored, where, and for how long, so operators can
describe it in their privacy notice and keep the retention short.

## What is stored

| Data | Where | Retention | Can be turned off |
| --- | --- | --- | --- |
| Access log: time, client IP, method, host, path, session ID | `logs/access-*.log` | `accessLogRetentionDays` (default 14) | `enableAccessLogs: false` |
| Session fingerprint: IP, User-Agent, Accept-Language, session ID | `dpsessions.json` | until 50 000 entries (oldest dropped) | not used for anything but the dpsession API and the dashboard |
| Bans: IP or range, reason, source, times | `blacklist.json` | until the ban expires or is lifted | — |
| Recent decisions: IP, host, path, User-Agent, trace | memory only | last 5 000 requests; lost on restart | — |
| Traffic counters (no IPs) | `stats.json` | 30 days of hourly buckets | — |
| Top blocked IPs | memory only | 50 entries, lost on restart | — |
| Audit log: admin IP, action, non-secret details | `audit.log` | rotates at 10 MB (one old file kept) | — |
| System log | stdout / journald, memory ring of 200 lines | your journald settings | `DASIIPROXY_LOG_LEVEL=error` |

No cookies are set on visitors; the only cookie is the dashboard session
cookie for administrators. No data is sent to third parties, except:

- Cloudflare API (DNS records), only when enabled, and only domain names
  and your server IP;
- Discord webhook alerts, only when configured: domain name and error code,
  never visitor IPs;
- `api.ipify.org` once at start to detect the server's public IP when
  `serverPublicIp` is empty;
- `www.cloudflare.com` daily to fetch the Cloudflare IP ranges;
- `api.github.com` every 6 hours for the dasiiproxy release list (no
  token, nothing about your server or visitors; off with "Yeni sürümleri
  kontrol et" on the Güncellemeler page), and, when you install a release,
  GitHub for its code ([updates.md](updates.md));
- reverse DNS lookups of IPs that claim to be search engine crawlers
  (`verifySearchBots`), through the server's resolver.

## Multi-user mode (workspaces)

With several workspaces on one installation (off by default, see
[workspaces.md](workspaces.md)):

- Each workspace has its own access log, sessions, bans, decisions,
  statistics and audit log (`workspaces/<id>/`), with its own retention
  (`logRetentionDays` quota, default 14 days). A workspace's members see
  only their own.
- The platform owner (the machine owner) can open every workspace. Each
  such access is recorded (time, user name, request, filter, IP) and shown
  to the workspace's owner on "Yönetici Erişimleri"; by default the owner
  is also notified when logs are viewed. If the workspaces belong to
  different people or companies, the platform owner is a processor for
  them: say so in your agreements and privacy notices.
- Accounts hold a user name and a scrypt hash of the password, nothing
  else (no e-mail address). Admin access entries and audit logs hold the
  acting user's name and IP.
- This is separation in the dashboard and API, not on the operating
  system: anyone with shell access to the machine can read all files.
- Deleting a workspace deletes its directory (logs, sessions, bans, rules,
  secrets) at once.

## Recommendations

- Keep `accessLogRetentionDays` as short as your needs allow (7–30 days).
- Turn access logs off if you do not use them; Cloudflare keeps its own.
- Mention dasiiproxy's security processing (legitimate interest: protecting
  the service) in your privacy notice.
- On a deletion request, remove the IP from `blacklist.json` (dashboard:
  Yasaklar) and from old access logs; sessions expire as new ones arrive.
- Backups (`dasiiproxy backup`) contain bans, sessions and secrets: encrypt
  them with `--passphrase-stdin` and store them like the server itself.
