# STATUS

v3.2.2 released from `main` (Windows installer fixes, PR #13 by @efecrtgl).
Previous release report: docs/v3.2.1-report.md.

## Done

- 3.2.1: dashboard layout layer, editors and viewers in `default`
  (docs/v3.2.1-report.md).
- 3.2.2: `install.ps1` on Windows Server: code under Program Files,
  SID-based ACLs, git safe.directory, elevation check, migration from
  `C:\dasiiproxy` (PR #13). Plus reading the PM2 entry on a fresh install
  (daemon banner on the first `pm2 jlist`, PowerShell 5.1 array handling),
  and migration only from a `C:\dasiiproxy` whose folder and files only
  administrators can write (Test-AdminOnly: owner, DACL, no reparse
  points), copying state so it takes the data dir ACL (security review).
  Guarded by test/install-ps1.test.js, which runs Get-Pm2App in Windows
  PowerShell against a stub pm2.

- Tagged v3.2.2 at 4f80ab5, GitHub release published; CI green there.
  Also fixed: Windows PowerShell started from pwsh (PSModulePath), and a
  flaky token leak assert (secret split on "_").

- Cloudflare security review (after v3.2.2, unreleased on main): fixed
  client IP headers passed to upstreams (forward.js) and the Cloudflare
  target settings missing from ADMIN_SETTINGS (tokens.js).

## Next

- Open from that review: other Cloudflare accounts can reach the origin
  through the edge (docs should recommend Tunnel or zone-level AOP with an
  own certificate; port 80 has no mTLS); workspace export holds the
  plaintext cfApiToken; viewer GET /api/v1/cloudflare/dns is unthrottled;
  DNS delete uses the raw domain (handlers.js:598).

- CodeQL on main is red for one known finding only:
  js/remote-property-injection at src/proxy/forward.js:250 (upstream
  response header names, by design). PR #14 brings an accept-list gate.

- Run `install.ps1` once on a real Windows Server: fresh install, a second
  run (update, safe.directory), migration from a `C:\dasiiproxy` install,
  and a domain account (SID grant). CI cannot run it (needs elevation, PM2
  and a service); it only parses and statically checks the script.
- PR #14 (v3.3.0) is open; review its workflow changes before approving
  its CI runs.

## Notes

- `install.ps1` assumes 64-bit PowerShell: in a 32-bit session
  `$env:ProgramFiles` is `Program Files (x86)`.
