# STATUS

v3.2.1 in progress on branch `v3.2.1-ui`, draft PR #12. Plan: docs/v3.2.1-prompt.md.

## Done

- A1-A3: shared layout layer in public/dashboard.css (tokens, gutter, section
  stack, page header, grid-2, stats, form grid); pages moved onto it.
- A4: layout assertions in scripts/ui-smoke.mjs (`npm run ui-smoke`).
- B: docs/ui-layout.md, CHANGELOG (Unreleased), docs/img screenshots.

## Next

- C: extra users in `default` (editor/viewer). Code + tests written, not yet
  committed: registry, management, CLI, handlers (member view, default-only
  metrics), server SSE recheck, UI (Üyeler, Kullanıcı Ekle), leak suite,
  test/default-members.test.js, docs/workspaces.md.
- Release: version 3.2.1, docs/v3.2.1-report.md, CI + CodeQL, merge, tag.

## Notes

- CodeQL on `main`: old js/remote-property-injection in src/proxy/forward.js
  is a known issue; do not touch in this release.
