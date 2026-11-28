# STATUS

v3.2.0 is released: PR #9 merged as 8b4dea5, tag `v3.2.0`, GitHub release
published. No work in progress.

## Done

- 3.2: multi-user mode (workspaces), off by default. Report, decisions,
  unverified items and known issues: docs/v3.2-report.md.
  Design: docs/workspaces.md. Plan that was followed: docs/v3.2-prompt.md.

## Open

- CodeQL on pushes to `main` is red since v3.0.0 for one old finding in
  `src/proxy/forward.js` (forwarded header names); pull request checks are
  green. Needs a decision, see docs/v3.2-report.md, Known issues.

## Next

- Nothing scheduled. Candidates (docs/v3.2-report.md, Known issues):
  dashboard forms for custom error pages, workspace export / import and
  `cfZones`; a maintenance switch per route for members; a cluster test
  with several workspaces; real-service checks of the Unverified list.
