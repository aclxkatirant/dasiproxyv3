# Workspaces (multi-user mode)

One dasiiproxy installation can serve several independent people. Each of
them works in a **workspace** ("Çalışma Alanı") with its own routes, rules,
bans, logs, statistics, sessions, notification channels, secrets, API tokens
and Cloudflare credentials, and cannot see or change another workspace.

The mode is **off by default** (`multiUser.enabled: false`). While it is off
dasiiproxy behaves exactly like 3.1.

## What this is, and what it is not

This is **control-plane isolation**: the dashboard, the API, the CLI output
and the notifications of one workspace never carry another workspace's data.

It is **not operating-system isolation**. All workspaces run in the same
process and their files belong to the same OS user. The machine owner, and
any process running as that user or as root, can read every file. The sites
behind the proxy are not separated from each other by dasiiproxy either. If
you need that, run the upstreams as separate OS users or in containers, or
run one dasiiproxy per tenant.

Plugins are trusted code and see all traffic of all workspaces (see
[automation.md](automation.md)). They are platform-only.

## Concepts

| Term | Turkish UI | Meaning |
| --- | --- | --- |
| Platform owner | Platform Yöneticisi | The existing dashboard account. The only platform admin. Cannot be deleted, disabled or demoted. User name `admin`. |
| Workspace | Çalışma Alanı | A set of routes with everything that belongs to them. Has a random id (`ws_` + 20 hex characters); the slug is for display only. |
| `default` workspace | Varsayılan | The platform owner's own workspace: the 3.1 installation. The platform owner is its only owner; since 3.2.1 it can also have editors and viewers (see below). |
| Member | Üye | A user account with a role in a workspace. |
| Role | Sahip / Düzenleyici / İzleyici | `owner`, `editor`, `viewer`. |
| Quota | Kota | Per-workspace limits set by the platform owner. |
| Admin access | Yönetici Erişimleri | The log of every time the platform owner opened a workspace's data, visible to that workspace's owner. |

A host name belongs to exactly one workspace. Overlapping wildcards across
workspaces are refused.

### Switching the mode

On: Ayarlar, "Çoklu Kullanıcı Modu", or `dasiiproxy multiuser enable`.
Off: the same switch, or `dasiiproxy multiuser disable`.

Switching it off deletes nothing and stops no traffic. Every route of every
workspace keeps being served, every file stays. Only this is suspended:
logins of users other than the platform owner, their open sessions, and the
multi-user API (it answers 404). Switching it on again brings back the same
accounts, passwords, memberships and data.

### Accounts

User name and password only: no e-mail, no invitation links, no
self-registration. The platform owner creates an account ("Kullanıcı Ekle").
The password is generated in the browser at that moment (20 characters,
`crypto.getRandomValues`, rejection sampling), shown once, sent to the
server over the authenticated request, hashed with scrypt and never stored,
logged or returned. On first login the user must set a password of their
own (`multiUser.forcePasswordChange`, default `true`). A reset works the
same way. `dasiiproxy user create <name>` generates the password on the
server with `crypto.randomBytes` and prints it once.

User names: lowercase letters, digits, `.`, `_`, `-`; 3 to 32 characters;
unique without regard to case; reserved names (`admin`, `root`, `system`,
...) are refused.

A failed login always gets the same answer and costs the same work, whether
the user exists or not. Failures are counted per user name and per IP.
Optional TOTP per user.

## Permission matrix

P = platform owner, O = workspace owner, E = editor, V = viewer.

| Action | P | O | E | V |
| --- | :-: | :-: | :-: | :-: |
| See the workspace's routes, statistics, decisions, bans, rules, sessions, logs | yes (logged) | yes | yes | yes |
| Create or delete a route; change its domain | yes | no | no | no |
| Change a route's upstream target (host, port, socket, upstream list, canary, balancing, dasiiATR class) | yes | no (1) | no (1) | no |
| Route options: maintenance, methods, body limit, timeouts, error pages, frame options, microcache, compression | yes | yes | yes | no |
| Rules of the workspace (create, edit, reorder, roll back, test, dry run) | yes | yes | yes | read |
| Bans and whitelist of the workspace | yes | yes | yes | read |
| Purge the workspace's cache | yes | yes | yes | no |
| Notification channels and rules of the workspace | yes | yes | yes | read (URLs hidden) |
| Workspace settings (rate limit within quota, status page, Cloudflare zone and options) | yes | yes | no | read |
| Workspace secrets (Cloudflare token, webhook URLs, bot token): set, rotate | yes | yes | no | no |
| Read a secret value | no | no | no | no |
| API tokens of the workspace | yes | yes | no | no |
| Members and roles of the workspace | yes | yes | no | no |
| See "Yönetici Erişimleri" (admin access log) | yes | yes | no | no |
| Certificates for the workspace's domains: list / import, delete, request | yes | list / yes | list | list |
| Create, suspend, delete workspaces; quotas; port allowlist | yes | no | no | no |
| Create, disable, reset users | yes | no (2) | no | no |
| Global bans, global rules, platform settings, plugins, workers, HTTPS listener, ACME account, origin-pull CA, `/metrics` | yes | no | no | no |
| Switch multi-user mode | yes | no | no | no |

(1) `workspaces.usersMayEditUpstreams: true` in `config.json` lets owners
and editors change upstream targets. It is off by default and has no switch
in the dashboard.

(2) A workspace owner manages who is a member of the workspace and with
which role, choosing among existing user names; only the platform owner
creates accounts.

Secret values are never shown to anyone, the platform owner included. The
dashboard and the API show "set / not set" and the last four characters'
fingerprint.

### The default workspace

Since 3.2.1 the platform owner can add extra users to the `default`
workspace as well: in "Kullanıcı Ekle" pick the default workspace (or
`dasiiproxy user create <name> --workspace default --role editor|viewer`).
Accounts are made exactly as for other workspaces: one-time password,
forced change at first login, no invitations. The Kullanıcılar page of
that workspace lists the platform owner (locked) and the extra users, with
role change, disable and password reset.

- Roles there are **Düzenleyici** (editor) and **İzleyici** (viewer) only.
  The platform owner is the only **Sahip** of `default`; the server refuses
  the owner role for anyone else (`workspace.default.role`), and nobody can
  remove, demote or disable the platform owner. An owner role would let
  another person manage the members and secrets of the platform owner's own
  workspace.
- They see the default workspace's data only: its routes, rules, bans,
  whitelist, logs, sessions and statistics (requests to its own routes, not
  the platform totals). They do not see other workspaces, the platform
  pages (Çalışma Alanları, Platform Denetimi, Kullanıcılar, Entegrasyonlar,
  Sertifikalar), platform settings, notification channels, certificates,
  Cloudflare state, facts about the machine (memory, uptime, workers), the
  platform posture checks, or any secret.
- In `default` the whitelist, bans, rules and settings are the platform's
  global stores: they act on the traffic of every workspace (a rule without
  a host scope applies everywhere). So the extra users cannot change them,
  whatever their role; the server refuses those routes
  (`DEFAULT_MEMBER_DENIED` in `src/admin/routes.js`). An editor of
  `default` changes the options of its routes (maintenance, methods, body
  limit, timeouts, microcache, compression), purges its cache and runs
  what-if tests and dry runs.
- Admin access auditing is unchanged: `default` is the platform owner's own
  workspace, so the owner opening it is not "cross-workspace access" and is
  not written to a Yönetici Erişimleri log.

Use `default` for your own sites and for people you trust to work on them.
Other people's sites belong in their own workspaces, where they are owners,
their data is theirs, and your access to it is logged for them.

| Action in `default` | Platform owner | Editor | Viewer |
| --- | :-: | :-: | :-: |
| See its routes, statistics, decisions, bans, rules, sessions, logs | yes | yes | yes |
| Route options of its routes, cache purge | yes | yes | no |
| Rules, bans, whitelist (global stores) | yes | read | read |
| Create or delete a route; change its target | yes | no | no |
| Platform settings, notification channels, certificates, Cloudflare, error pages, secrets, API tokens, audit log | yes | no | no |
| Members of `default` | yes | no | no |

## What is shared and what is not

| Thing | Scope |
| --- | --- |
| Routes, route options | per workspace |
| Bans, whitelist | per workspace, plus the platform's global lists that apply to every workspace. A workspace sees global bans as read-only "Global" entries: target and expiry, no reason, no source. |
| Rules | Global rules (platform owner only) and the built-in packs run first on every host; then the workspace's rules, which can only match that workspace's hosts. Versions, hit counters and the dry-run sample buffer are per workspace. |
| Rate limit | Counted per workspace and client, so traffic to one workspace never uses up a client's allowance in another. One high global per-client safety limit (`multiUser.globalRateLimit`) sits above them. |
| dpsession ids | Per workspace: the same visitor gets unrelated ids in two workspaces. |
| Threat scores (dasiiShield) | Computed once for the platform. A workspace only sees scores of clients that sent requests to it. |
| Attack mode | One state machine for the platform. Its Cloudflare "Under Attack" action runs per workspace, only where that workspace switched it on, with that workspace's credentials. Notifications to a workspace carry that workspace's numbers. |
| Upstreams, balancing, canary, dasiiATR classes | Set by the platform owner; visible to the workspace for its own routes. |
| Microcache | One cache; keys include the host. Per-workspace byte budget, purge limited to own hosts, statistics per workspace. |
| Certificates | A certificate belongs to the workspace that owns its domain. Keys are never shown. Listener settings, origin-pull CA and the ACME account are platform-only. |
| Cloudflare (DNS, ban sync, security level) | Per-workspace token and zone; DNS only for the workspace's own domains. Dry run stays the default. |
| Notifications, outbound webhooks | Per-workspace channels; platform channels are separate and get only platform events. |
| API tokens | Per workspace and role-scoped; a token works only on its own workspace's API. Platform tokens are separate. |
| Config as code | One document per workspace; it cannot change domains or upstream targets unless the platform owner applies it. The platform document is separate. |
| Status page | Per workspace, on a sub-domain of one of its own hosts (for example `status.shop.example.com`) that is nobody's route. |
| Error pages | The English platform page by default; a workspace can supply its own. |
| Metrics | `/metrics` is platform-only and has a bounded `workspace` label. A scoped endpoint exists for workspace tokens. The platform owner's `GET /api/metrics`, `/api/metrics/history`, `/api/summary` and `/api/events` count every workspace; with `?scope=workspace` they return the default workspace's own numbers (no per-host data or blocked IPs of other workspaces). |
| Audit log, "Neden engellendi?" | Entries carry the workspace; a request id resolves only inside the workspace that served the request. |
| Security score | Workspaces see their own subset (certificates, 2FA, secrets); the full score is platform-only. |
| Plugins, workers, HTTPS listener | Platform-only. |

## Data layout

```
<dataDir>/                         platform files and the default workspace (3.1 layout, unchanged)
  config.json  secrets.json        platform settings and secrets
  vhosts.json                      routes of the default workspace
  blacklist.json                   global bans (they are the default workspace's bans too)
  rules.json  rules-history.json   global rules
  workspaces.json                  workspaces and memberships
  users.json                       user accounts, mode 0600
  audit.log                        platform audit log
  logs/                            access logs of the default workspace
  workspaces/<id>/                 one directory per other workspace, mode 0700, files 0600
    vhosts.json  blacklist.json  rules.json  rules-history.json
    workspace.json                 workspace settings
    workspace-secrets.json         encrypted secrets (AES-256-GCM, key derived from the platform secret and the workspace id)
    api-tokens.json  audit.log  admin-access.log
    dpsessions.json  stats.json    (with storage "json"; rows in dasiiproxy.db with "sqlite")
    logs/  error-pages/
```

The default workspace is the platform owner's. Its bans and rules are the
global ones: the owner who wants a rule only for their own sites gives the
rule a host scope.

Sessions and statistics go through the storage adapter (JSON files or
`node:sqlite`) with a workspace key. Routes, bans, rules, settings and
secrets stay JSON files.

All workspace file access goes through `src/workspaces/repository.js`. It
needs a workspace context, a context can only be made from a valid id, and
file names come from a fixed table. `npm run lint` fails if another file
builds a path into `workspaces/`.

## Getting started

1. Switch the mode on: Ayarlar, "Çoklu Kullanıcı Modu" (or
   `dasiiproxy multiuser enable`). Your own login is now user name `admin`
   with the password you already have.
2. Create a workspace: Çalışma Alanları, "Oluştur" (or
   `dasiiproxy workspace create "Ayşe"`). Set quotas and, if you want, the
   ports it may use.
3. Open the workspace (button "Aç") and add its routes on the Rotalar page
   (or `dasiiproxy add shop.example.com 3000 --workspace <id|slug>`). Only
   you can create, delete or re-target routes.
4. Create the account: Kullanıcılar, "Kullanıcı Ekle". (Since 3.4.2 this
   one page holds the members of the open workspace and, below them, every
   account; a workspace owner sees the members part only. The old Üyeler
   address `#/members` opens it.) Pick the workspace
   and the role, copy the Geçici Şifre, tick the box, hand the password over
   on a safe channel. The user must set a password of their own at first
   login. (CLI: `dasiiproxy user create ayse --workspace <id|slug> --role owner`.)
5. The workspace owner enters their own Cloudflare token and zone,
   notification channels and API tokens in their workspace.

## API

Every request that works on a workspace has the same name it has in a
single-user installation, below the workspace:

```
/api/bans/add                         default workspace (platform owner only)
/api/v1/workspaces/{id}/bans/add      workspace {id}, by role
```

`docs/openapi.yaml` lists every route with the role it needs (`x-role`) and
has the whole table under `x-routes`; it is generated from
`src/admin/routes.js` (`node scripts/openapi-sync.js`).

- A workspace that does not exist and one you are not a member of both
  answer 404 `workspace.notFound`.
- API tokens are made per workspace (Ayarlar, "API anahtarları") with
  scopes and a role, and work only on that workspace's paths. Management
  routes (`/api/v1/workspaces`, `/api/v1/users`, `/api/v1/me`,
  `/api/v1/platform`) accept dashboard sessions only.
- While the mode is off, every path under those four prefixes answers 404.
- Profile picture (3.4.1): `POST /api/v1/me/avatar` `{ url }` sets one's
  own picture to an `https://` link (at most 512 characters, no
  credentials in it); `""` removes it. Only the link is kept (in
  `users.json`); the browser loads it without a referrer, and it is shown
  to its owner only, in the profile button (other users' lists would let a
  link's host see who looks at them). The dashboard's CSP allows https
  images for this; scripts, styles and connections stay same-origin.

Workspace-only requests:

| Request | Role | What |
| --- | --- | --- |
| `POST .../secrets` `{ name, value }` | owner | set, rotate (send the new value) or remove (empty value) a secret: `cfApiToken`, `discordWebhook`, `telegramBotToken`, `notifyWebhookSecret` |
| `POST .../routes/options` `{ domain, options }` | editor | options inside a route, including `maintenance: true` |
| `GET`/`POST .../error-pages` `{ code, html }` | viewer / editor | custom error pages: static HTML from a short list of tags, at most 48 KB; used after `customErrorPages: true` |
| `POST .../config` `{ cfZones: { "example.com": "<zone id>" } }` | owner | zone per domain when the workspace's domains live in several zones |
| `GET .../metrics/prometheus` | viewer | Prometheus text for this workspace |
| `POST /api/v1/workspaces/{id}/export` `{ passphrase }` | owner | encrypted export |
| `POST /api/v1/workspaces/{id}/import` `{ export, passphrase }` | platform owner | restore settings, secrets, bans and rules; routes are returned, not assigned |
| `GET /api/v1/workspaces/{id}/admin-access` | owner | the admin access trail |

## Admin access transparency

The platform owner can open any workspace. Every such request (reads and
writes, also refused ones) is appended to the workspace's
`admin-access.log`: time, the owner's user name, method, path, query
(filters and ranges) and client IP. The workspace owner sees the list on
the "Yönetici Erişimleri" page. There is no request that edits or deletes
entries; the file rotates at 10 MB like the audit log. The same entries
appear on the platform owner's "Platform Denetimi" page.

When the platform owner opens log-like views (access log, sessions,
decisions) the workspace's notification channels get a notice. Either side
can switch that notice off (`multiUser.notifyAdminAccess`, workspace
setting `notifyAdminAccess`); the trail is written regardless.

The dashboard shows "Yönetici modu" in the bar whenever the platform owner
is inside another workspace.

What this cannot see: anyone with shell access to the machine can read the
files directly without leaving an entry here.

## Backup, export and restore

- `dasiiproxy backup` / `restore` cover the platform files, the workspace
  model (`workspaces.json`, `users.json`) and every workspace's routes,
  bans, rules, settings, sealed secrets and API tokens. Workspace secrets
  stay sealed inside the backup; `secrets.json` (which holds the key they
  are sealed with) is in the backup too, so use `--passphrase-stdin`.
  Access logs, statistics and sessions are not part of a backup.
- One workspace: `POST /api/v1/workspaces/{id}/export` gives an encrypted
  document (scrypt + AES-256-GCM, passphrase of at least 12 characters)
  with its settings, routes, bans and rules. Secrets (Cloudflare token,
  notification keys) are only in the platform owner's export; a workspace
  owner's export leaves them out, so they are entered again after an import.
  Deleting a workspace with a passphrase returns such an export as its last
  answer.
  `.../import` restores into an existing workspace and hands the routes
  back for the platform owner to assign.
- Losing `secrets.json` makes workspace secrets unreadable; they then show
  as "set, not usable" and must be entered again.
- `dasiiproxy migrate-storage --to sqlite|json` moves the sessions and
  statistics of every workspace.

## Migration and going back

`dasiiproxy migrate` (and switching the mode on) writes `workspaces.json`
and `users.json`: one workspace, `default`, and the platform owner. No
existing file is moved or rewritten; `--dry-run` reports only; a second run
changes nothing. To go back to 3.1, switch the mode off and delete the two
files (and `workspaces/` if you created workspaces). With
`storage: "sqlite"`, run `dasiiproxy migrate-storage --to json` before
installing 3.1: the 3.2 table has a workspace column 3.1 does not know.

## Limits

- With `workers` > 1, rate limits, quotas, threat scores and dasiiATR
  counters are per worker process: a workspace's per-second budget and
  connection quota are divided by the number of workers, and a client that
  spreads over workers can reach up to N times a per-client limit.
- Aggregate platform numbers (total requests, connections, memory) include
  every workspace and are visible to the platform owner without an admin
  access entry. Per-host and per-request data of another workspace is not
  part of them.
- No ownership transfer and no second platform admin.
- A domain is assigned by the platform owner; dasiiproxy does not verify
  domain ownership (no DNS TXT check).

## Cross-user leak threat model

Every place where data could cross from one workspace to another, and what
stops it. `test/leak.test.js` walks every endpoint and stream of
`docs/openapi.yaml` as the members and the token of one workspace against
another workspace and fails the build when an endpoint is not covered;
the other items are tested in `test/workspaces*.test.js`.

| # | Surface | Risk | Control |
| --- | --- | --- | --- |
| 1 | Admin API routes | A handler reads another workspace's store because it was given an id | No handler takes a workspace id. The server resolves the workspace from the URL, checks membership and role from the route table, then calls handlers that were built with that workspace's stores only. The legacy paths (`/api/...`) are the platform owner's. |
| 2 | Object ids inside a workspace URL (rule id, ban target, token id, request id, domain) | A's URL with B's object id | Lookups happen in A's stores; B's objects do not exist there. Domains are checked against A's routes. |
| 3 | SSE stream (`/events`) | The live summary carries another workspace's blocks or counts | The stream is produced by the workspace's handler bundle from its own metrics and decision log; nothing is filtered in the browser. Role and membership are re-checked on every push. |
| 4 | Search and command palette | Search hits from other workspaces | The palette searches only data the scoped API returned. |
| 5 | Access log files and tail endpoints | Reading another workspace's log file through a crafted name or date | Log directories come from the repository; file names are built from a validated date, never from input. |
| 6 | "Neden engellendi?" request id lookup | Guessing or pasting another workspace's request id | Decisions are recorded in the serving workspace's log only; an unknown id answers 404 like any other. |
| 7 | Metrics | Host names or counts of other workspaces in a scoped view | Each workspace has its own counters. `/metrics` is platform-only; the label is the workspace id only (bounded), never an IP or URL. |
| 8 | Microcache | A cached answer served for another workspace's host; purge or statistics across workspaces | Keys include the host and a host belongs to one workspace. Purge accepts only hosts of the caller's workspace; statistics are per workspace. |
| 9 | Error pages | A custom page of one workspace shown on another's host; a page that runs script or loads something | Pages are looked up through the workspace that owns the host. A page is accepted only if it is built from a short allowlist of tags and attributes, and it is served with `default-src 'none'`. |
| 10 | Notifications and outbound webhooks | An alert about workspace A sent to B's channel; a URL shown to a viewer | Each workspace has its own notifier with its own channels; events are raised on the workspace that owns the host. Channel URLs are redacted for viewers and tokens. |
| 11 | Backups and exports | A workspace export containing platform secrets or other workspaces | A workspace export is built from that workspace's runtime only and is always encrypted with a passphrase. The full backup is the machine owner's (CLI) and keeps workspace secrets sealed. |
| 12 | CLI | Output mixing workspaces | `--workspace` selects one; the CLI is run by the machine owner, who can read everything anyway. |
| 13 | Plugins | Hooks see all traffic | Documented: trusted code, platform-only. Hooks get the workspace id. |
| 14 | Config as code | Applying a document changes another workspace or assigns a domain | One document per workspace, applied to that workspace's stores; routes' domains and upstream targets are refused for non-platform actors. |
| 15 | Status pages | A status page listing another workspace's routes, or sitting on another workspace's host | The host must be a sub-domain of an own host and nobody's route or status page; only own routes can be listed. Checked on every write of the setting and again when a request is served; requests to it are recorded in that workspace. |
| 16 | Rate-limit, session and score stores | One workspace's traffic limiting, identifying or scoring clients of another | Rate-limit tables and dpsession maps are per workspace. Scores are global by decision; the scoped view only answers for clients seen in the workspace. |
| 17 | Bans and whitelist | A workspace ban blocking another workspace; details of global bans | Workspace lists are consulted only for that workspace's hosts. Global entries are shown without reason or source. |
| 18 | Rules | A workspace rule matching another workspace's host; `route` action sending traffic to another workspace's upstream | Workspace rules run only for the workspace's hosts; a host scope outside the workspace is rejected at validation; `route` resolves its target in the workspace's own routes. |
| 19 | Secrets | A token value returned by the API, written to a log or readable by the platform owner in the dashboard | Stored encrypted; the API returns set/not set and a fingerprint; values never reach logs or audit entries. |
| 20 | Cloudflare | DNS calls with another workspace's token, or for another workspace's domain | Each workspace has its own client bound to its own credentials; the domain must be one of the workspace's routes. |
| 21 | Certificates | Listing or deleting another workspace's certificate; requesting one for a foreign domain | The scoped view lists certificates whose every name belongs to the workspace; import, delete and issue check the names first. |
| 22 | Audit log | Entries of other workspaces | One audit log per workspace; the platform log is platform-only. |
| 23 | File paths | Path traversal through a workspace id, a file name, a log date, a backup name | Ids match a fixed pattern; all other path parts come from fixed tables or validated patterns. |
| 24 | Prototype pollution | A crafted key (`__proto__`) in a body changing shared state | Validators copy known keys only; lookups by user-supplied name use `Map`s or own-property checks. |
| 25 | Login | Learning which user names exist; locking another user out | One answer and equal work for every failure; lockout per user name and per IP, not for the installation. |
| 26 | Platform owner access | Silent reading of a workspace's data | Every request of the platform owner on another workspace's API writes an entry to that workspace's admin access log (append-only, no delete endpoint), visible to the workspace owner. |
| 27 | Host assignment | A second workspace claiming a host or a covering wildcard | Host index is unique across workspaces; assignment is a platform-owner action. |
| 28 | Worker processes | A follower serving with an outdated workspace list | The leader owns the files; followers watch the data directory and the workspace directories and reload on every change. A follower's automatic ban inside a workspace is sent to the leader with the workspace id. |
