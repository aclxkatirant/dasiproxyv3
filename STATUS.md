# STATUS (v3.2 work, branch `v3.2`, PR #9)

Plan: docs/v3.2-prompt.md. Report and decisions: docs/v3.2-report.md.
Design: docs/workspaces.md. Tests: test/workspaces*.test.js, test/leak.test.js.

## Done

- V0: housekeeping, browser smoke test, benchmark.
- W0: `src/workspaces/` model (ids, repository, registry, accounts, migrate).
- W1: runtime per workspace, host index, pipeline scoping, quotas.
- W2: route table (`src/admin/routes.js`), handlers per workspace, roles,
  management API, tokens, CLI, OpenAPI sync.
- W3: secrets, Cloudflare, notifications, webhooks, error and status pages
  per workspace; admin access trail; backups.
- W4: dashboard for multi-user mode; ui-smoke multi-user walk.
- W5: leak suite over every route, overhead check, docs, version 3.2.0.

## Next

- Release: CI and CodeQL green on the last commit, then PR #9 ready, merge
  to main, tag `v3.2.0`, GitHub release from CHANGELOG.
