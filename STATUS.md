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

## Next

- S6 cache-poisoning fixes done (2a36780): GET-only fill, scheme in key,
  query order kept, rewritten requests bypass, rule headers on hits.
- S7 in progress: `src/proxy/atr.js` and its wiring (app, admin
  `/api/v1/atr`, settings `atr`, route `priority`/`maxConcurrent`, migrate
  priority_sites.json) are committed, off by default. Still to do:
  `test/atr.test.js` (reservation, queue limits, shedding order, timeout,
  release, e2e 503 + Retry-After, settings validation, migrate), dashboard
  controls (Rotalar priority/quota, Genel Bakis load line, global panel;
  strings in `ui.atr`), docs/atr.md, config.example, configuration.md,
  openapi `/api/v1/atr`, CHANGELOG. Then check CI and continue S8.
- Open security finding (app.js): coalesced waiters whose entry does not
  match forward without `atr.admit`; send that fallback through the same
  admission path (503 + Retry-After, release on close).

## Notes

- Config reference lives in `docs/configuration.md` (the plan calls it
  `docs/config.md`); upgrade guide in `docs/upgrade.md`.
- No Docker on the dev machine: the installer test runs in CI only.
