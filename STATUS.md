# STATUS

v3.3.0 release step: branch `v3.3.0`. Report: docs/v3.3-report.md.

## Done

- CodeQL gate with reviewed findings (.github/codeql/accepted.json).
- `?scope=workspace` for the owner's metrics, summary and events.
- CI actions v7 / codeql-action v4 (dependabot #2, #4, #5, #6).
- ui-smoke: Firefox (BiDi), subdomain seed, `--volume`.
- Catch-all domains (`catchAll` route option), Domainler page.
- Dashboard design "Ice Terminal", setup wizard, phone nav, layout fixes.
- Windows installer source in installer/windows, CI artifact.
- Version 3.3.0.

## Next

- PR v3.3.0 -> main: CI (incl. installer-windows, ui-smoke firefox) and
  CodeQL green; the owner approves the CodeQL accepted list.
- Run dasiiproxy-setup.exe on a real Windows Server (install, update,
  uninstall). PR #13 (install.ps1 fix) is separate.

## Notes

- Known: ui-smoke status page 403 in the browser (also on main).
