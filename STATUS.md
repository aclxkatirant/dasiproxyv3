# STATUS (v3.1 work, branch `v3.1`)

Plan: the "dasiiproxy v3.1" session prompt (S0-S13). One session per run.

## Done

- S0.1 forbidden header names dropped in `src/proxy/forward.js` + test
- S0.2 `scripts/test-install.sh` (ubuntu:24.04 container) + CI job
  `installer-e2e`; fixed `install.sh` aborting without a terminal
- S0.3 `src/integrations/cloudflare.js` adapter (create/keep/update/delete),
  mock-server tests in `test/cloudflare.test.js`
- S0.4 `docs/v3.1-report.md`

- S0 closed: CI (incl. `installer-e2e`) and CodeQL green on `v3.1` (PR #7)

- S1 rule engine core: `src/rules/` (schema, glob, engine, builtin, store),
  pipeline delegates to it, `/api/v1/rules*`, docs/rules.md, 155 tests,
  micro-bench 4.6 us p50 for 50 rules (`node bench/rules-micro.js`)

- S2 Kural Motoru page: `renderRules` in `public/dashboard.js`, pure helpers
  in `public/rules-form.js` (tested in `test/rules-ui.test.js`)

- S3 threat scoring: `src/security/score.js`, pipeline step `score`,
  `/api/v1/score*`, drawer + settings in the dashboard, docs/scoring.md

- S4 attack mode: `src/security/attack.js`, effects via `effectiveConfig()`
  in `src/app.js`, Cloudflare security level, CLI `attack`, banner

- S5 upstreams: `src/proxy/upstreams.js`, `src/proxy/balancer.js`,
  forwarder per-upstream agents and retry, API, CLI, Rotalar editor

- S6 microcache + compression: `src/proxy/cache.js`, forwarder capture
  and zlib, `/api/v1/cache*`, route cache card, global switch

- S6 cache fixes (2a36780); S7 dasiiATR 2: `src/proxy/atr.js`, admission
  in app (coalesced waiters included), `/api/v1/atr`, route priority and
  quota, dashboard controls, docs/atr.md, migrate priority_sites.json

- S8 workers: `src/cluster/supervisor.js`, `server.js` supervisor/worker
  split, leader/follower roles in `src/app.js`, `/api/v1/workers*`,
  docs/workers.md

- S9 TLS: `src/tls/{der,certs,acme,manager}.js`, HTTPS listener in app,
  `/api/v1/certs*`, Sertifikalar page, docs/https.md

- S10: notifier rewrite (channels, quiet hours, digest), `src/integrations/
  cfbans.js`, DNS status, Entegrasyonlar panels, docs/notifications.md

- S11: `src/admin/tokens.js`, `src/integrations/webhooks.js`, `sdk/`,
  `src/config/ascode.js` + CLI `config`, `src/plugins/loader.js`, Ayarlar
  panels, docs/automation.md

- S12: `src/status/page.js`, setup wizard (`/api/setup`, dashboard view),
  status page settings, docs in operations.md

## Next

- S13: storage adapter (JSON default, node:sqlite when available),
  `migrate-storage`, docs sweep (docs/upgrading.md 3.0 to 3.1), version
  3.1.0, final report, release.

## Notes

- Config reference lives in `docs/configuration.md` (the plan calls it
  `docs/config.md`); upgrade guide in `docs/upgrade.md`.
- No Docker on the dev machine: the installer test runs in CI only.
