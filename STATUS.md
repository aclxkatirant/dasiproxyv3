# STATUS (v3.2 work, branch `v3.2`, draft PR #9)

Plan: docs/v3.2-prompt.md. Report and decisions: docs/v3.2-report.md.
Design: docs/workspaces.md. Tests: test/workspaces*.test.js.

## Done

- V0 (housekeeping, browser smoke test, benchmark).
- W0 model: `src/workspaces/` (ids, repository, registry, accounts, migrate).
- W1 hot path: runtime.js, settings.js, host index, pipeline scoping, quotas.
- W2 API: `src/admin/routes.js` (table), handlers.js + bundles.js (per
  workspace), management.js, tokens with roles, CLI, OpenAPI sync.
- W3: sealed workspace secrets, Cloudflare per workspace, notifications and
  webhooks per workspace, admin access trail + notice, custom error pages,
  status pages, backup/restore with workspaces, export/import.
- W4 dashboard: public/dashboard.js (multi-user block), password-gen.js,
  ui-smoke multi-user walk, test/workspaces-ui.test.js.

## Next

- W5: test/leak.test.js from OpenAPI x-routes, lint sweep, overhead check
  (1 and 10 workspaces), docs (workspaces, upgrading 3.1 to 3.2, privacy),
  version 3.2.0, PR ready, merge, tag, release.
