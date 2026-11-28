# dasiiproxy v3: final report

Status of the v3 master plan: what was done, what was skipped and why,
remaining risks, and next steps.

## Done

**Phase 0 (security), all items S1-S8.** Trusted client IP from Cloudflare
ranges or a tunnel only (tested: spoofed `CF-Connecting-IP`/`cf-ray` from a
non-Cloudflare peer is rejected); XSS-free dashboard with strict CSP;
dpsession API hardening; scrypt, sessions, CSRF, throttling, TOTP; secrets
separated and masked, allow-listed writes; route validation; one pipeline
for HTTP and WebSocket; unprivileged service.

**Phase 1 (bugs), B1-B16.** WebSocket errors cannot crash the process
(tested); JSON errors pass through; Host and forwarding headers fixed;
502/504 with request IDs; async atomic writes; bounded tables everywhere;
sliding-window rate limiter with escalating temporary bans; tail reads and
body limits; live settings and directory-based hot reload plus SIGHUP; WAF
rewrite with monitor mode; per-route methods and UA rule; bot categories
with reverse DNS; JSON 404 for unknown API routes; port types normalised;
hygiene headers; timeouts and limits.

**Phase 2 (dead features).** F1 ATR removed (it never ran); F3 real live
connections and rolling percentiles; F4 Cloudflare dedupe, AAAA, cleanup;
F5/F6/F7 placeholders, the fake framework column and dead code are gone
with the new UI.

**Phase 3 (installers), D1-D7.** systemd installer with backups and
rollback, non-interactive setup, Windows installer, PM2 file, Dockerfile and
compose, `package.json` scripts, `http-proxy` removed (zero runtime
dependencies, `npm audit` clean).

**Phase 4 (architecture), partly.** Modules (`proxy/`, `security/`,
`config/`, `admin/`, `sessions/`, `stats/`, `integrations/`, `logging/`,
`cli/`); one middleware pipeline; schema-validated config; structured
JSON logs with redaction; tests (130, `node:test`, HTTP and WebSocket
integration with fake upstreams); CI, CodeQL, Dependabot; CHANGELOG,
CONTRIBUTING, SECURITY.

**Phase 6 (UI).** The provided Nightgauge design (supplied as a zip after
the original link could not be opened) implemented as the new dashboard and
error pages; checked in headless Edge at 360, 768, 1280 and 1920 px: no
horizontal scroll, no console errors, no CSP violations, XSS payloads render
as text.

**Phase 5 (v3 features).** Implemented: 2 explainable decisions and
what-if; 6 zero-downtime basics (SIGHUP/API reload, validation before apply,
atomic writes); 7 health checks and circuit breaker (single upstream per
route); 10 observability (metrics store with 1 h-30 d history, per-route
percentiles, Prometheus, probes); 12 partially (Discord with severity and
recovery alerts); 15 partially (encrypted backup/restore); 18 security
posture score; 19 command palette; 20 migration tool. Quick wins: honeypots,
temporary bans with reasons, WAF monitor mode, request IDs on error pages,
Retry-After, Discord "back online", CLI, audit log.

**Phase 7 (docs).** README, configuration reference, OpenAPI, upgrade
guide, privacy notes, operations and troubleshooting, security model.

**Phase 8 (performance).** Baseline and after-runs in `bench/RESULTS.md`,
reproducible with `npm run bench`. Pass-through share of direct speed went
from 11 % to 23-25 %, session churn from 146 to over 2 000 rps, and the
attack mix is now as fast as the direct upstream.

## Deferred, and why

| Item | Reason |
| --- | --- |
| SQLite store (Phase 4.3, P21, P22) | `node:sqlite` is still experimental on Node 22, and adding `better-sqlite3` brings a native build step to every install. State is small and written atomically; bans, sessions and stats are bounded. Revisit when `node:sqlite` is stable. |
| ESLint and Prettier as dependencies | Installing them was declined; a zero-dependency lint (`scripts/lint.js`) covers syntax and the project rules instead. |
| v3 feature 1, rule engine | Large design work (visual editor, versioning, simulation). The decision trace and what-if tester are the foundation it would build on. |
| 3 adaptive threat scoring, 4 automatic attack mode | Need traffic data to tune thresholds; the metrics and decision log now provide it. |
| 5 ATR 2 (capacity-aware routing) | Depends on per-route concurrency measurement and multiple upstreams. |
| 7 multiple upstreams, load balancing, canary | Single upstream per route today; health checks are in place for it. |
| 8 ACME / HTTPS listener / mTLS | Cloudflare terminates TLS in the supported setup; Cloudflare ranges already refresh automatically. |
| 9 Cloudflare sync 2.0 (push bans to the edge) | Needs a broader token scope; DNS lifecycle is done. |
| 11 status page, 12 Telegram/e-mail/digests, 13 versioned API with tokens and SDK, 14 plugins, 16 multi-node, 17 web setup wizard | Out of scope for this release; the CLI wizard and admin API cover setup and automation. |
| P15 cluster mode, P17 microcache, P18 compression/HTTP2 | One process handles the measured load; Cloudflare caches and compresses in front. |
| Lighthouse score | Not run (no Chrome); keyboard use, focus, labels, contrast tokens and reduced motion were checked by hand and with the headless Edge script. |
| Inter web font | Not bundled: the CSP forbids third-party fonts and no font file was supplied. Inter is used when installed, otherwise the system UI font. |

## Remaining risks

- The installers were syntax-checked and reviewed but not run on a clean
  Ubuntu or Windows machine in this work; CI runs shellcheck only.
- Docker image build is in CI but was not run locally.
- Cloudflare DNS calls are written against the documented API but were not
  run against a real account.
- Reverse-DNS verification lets the first request of an unknown crawler IP
  through while the lookup runs.
- Honeypot bans skip any request with `Sec-Fetch-Site`; a scanner that
  fakes it avoids the extra ban (it still gets 403, WAF and rate limits).

- CodeQL (security-extended) reports one open item,
  `js/remote-property-injection` in `src/proxy/forward.js`: the forwarder
  passes upstream response header names to the client. That is the job of a
  reverse proxy; names are validated against the RFC 9110 token grammar,
  kept in a Map and checked again by node:http. It needs a maintainer
  decision (dismiss in GitHub code scanning, or an exclusion in
  `.github/codeql/codeql-config.yml`); until then the `codeql` workflow
  fails on it while `ci` is green.

## Next steps

1. Run `install.sh` on a fresh Ubuntu LTS VM and `install.ps1` on Windows;
   add both to CI as end-to-end jobs.
2. Profile pass-through with `--cpu-prof` and decide on cluster mode (P15).
3. Rule engine on top of the decision pipeline, then threat scoring and
   attack mode using the metrics history.
4. Push bans to Cloudflare IP Access rules.
5. Move state to `node:sqlite` once it is stable.
