# STATUS (v3.2 work, branch `v3.2`, draft PR #9)

Plan: docs/v3.2-prompt.md (sessions V0, W0-W5). Report: docs/v3.2-report.md.
Design: docs/workspaces.md (model, permission matrix, threat model).

## Done

- V0: housekeeping, browser smoke test (3 UI fixes), benchmark, report.
- W0: `src/workspaces/` (ids, repository layer, registry, accounts,
  migrate), `multiUser.enabled` switch (settings, CLI `multiuser`),
  username login + forced password change, multi-user API gate (404 when
  off), docs/workspaces.md, test/workspaces.test.js.

## Next

- W1: per-workspace runtime (routes, bans, rules, limiter, sessions,
  decisions, metrics, access logs), host index, pipeline scoping, quotas.
- W2: route table + handler bundles under `/api/v1/workspaces/{id}/...`,
  roles, users/workspaces API, CLI. W3: secrets, Cloudflare, notifications,
  admin access trail. W4: dashboard. W5: leak suite, docs, release 3.2.0.

## Notes

- Key design: a workspace is a mini data dir (`<dataDir>/workspaces/<id>/`)
  with the same stores as 3.1; `default` stays at the data dir root and is
  the platform owner's alone. Legacy `/api/*` = platform owner only.
