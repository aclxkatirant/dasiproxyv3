# STATUS

v3.2.1 release step: branch `v3.2.1-ui`, PR #12. Plan: docs/v3.2.1-prompt.md.
Report (done, decisions, unverified, known issues): docs/v3.2.1-report.md.

## Done

- A: shared layout layer (public/dashboard.css), pages on it, layout
  assertions in scripts/ui-smoke.mjs (`npm run ui-smoke`, optional CI job).
- B: docs/ui-layout.md, screenshots in docs/img, CHANGELOG.
- C: editors and viewers in `default`; leak suite and
  test/default-members.test.js; docs/workspaces.md.
- Version 3.2.1.

## Next

- CI + CodeQL green on PR #12 -> ready, merge, tag v3.2.1, GitHub release;
  then check CodeQL on main for the merge commit (only the known
  forward.js finding is allowed).
