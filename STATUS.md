# STATUS

3.3.0 on `main`: PR #14 (efecrtgl, v3.3.0) merged with review fixes, plus
the Cloudflare security fixes made after v3.2.2. Not tagged yet.
Reports: docs/v3.3-report.md (PR author), docs/v3.2.1-report.md.

## Done

- 3.2.2 (tagged): Windows installer fixes from PR #13.
- Cloudflare review: client IP headers to upstreams (forward.js), Cloudflare
  target settings admin-only for API tokens (tokens.js).
- PR #14: catch-all domains, ?scope=workspace metrics, Ice Terminal UI,
  Windows installer exe, CodeQL gate, ui-smoke in Firefox.
- Review fixes on top of PR #14:
  - microcache keyed by the visitor's host (catch-all subdomains shared
    cached pages); purge of a domain clears its subdomains;
  - install.ps1: 3.2.2 emptied the ACL of existing data files on update
    (icacls /inheritance:r with /T); now the dir is granted and its content
    reset to inherit (repairs them); an existing data or backup dir must
    already be admin-only with no junction inside, else the install stops
    (Protect-Dir);
  - installer exe: full tool paths, admin-only node.exe and no winget,
    SecureDir/RequireSafeExisting for data and backups (checked before
    anything is stopped), AdminOnly-checked migration by copy, refuses an
    install.ps1 checkout, exit 2 on cancel, /yes, git-tracked payload;
  - CI: exe artifact (+ SHA256) only from main; CodeQL gate fails closed,
    matches by message, fails on stale entries.

## Next

- Tag v3.3.0 and publish the release once CI and CodeQL are green on main
  (README still pins `DASIIPROXY_REF=v3.2.2`; bump it with the tag).
- Run on a real Windows Server: install.ps1 (fresh, update from 3.2.2 with
  broken file ACLs, migration from C:\dasiiproxy, domain account) and the
  exe (fresh, update, /uninstall, next to a PM2 install). CI only builds and
  unpacks the exe; it cannot run it elevated.
- Exe, needs validation: StopService matches node by command line; a
  PM2-forked node may not show server.js there, so WaitHealthy could see
  the old instance. Extract does not delete files removed from the payload.
- Open from the Cloudflare review: other Cloudflare accounts can reach the
  origin through the edge (docs should recommend Tunnel or zone-level AOP
  with an own certificate; port 80 has no mTLS); workspace export holds the
  plaintext cfApiToken; viewer GET /api/v1/cloudflare/dns is unthrottled;
  DNS delete uses the raw domain (handlers.js).
- ui-smoke (firefox), optional CI job, fails on main 3532079: in form grids
  (Entegrasyonlar, Ayarlar at 768/1440/1920) a button sits 5px lower than
  the input beside it; Chromium is fine. Likely Firefox's subgrid row gaps
  (.form-grid > * subgrid with row-gap 6px vs .field flex gap). Needs a
  local Firefox to fix and verify.
- Consider CODEOWNERS for .github/** and scripts/codeql-gate.js (a pull
  request can edit the gate and its accepted list).

## Notes

- `install.ps1` assumes 64-bit PowerShell: in a 32-bit session
  `$env:ProgramFiles` is `Program Files (x86)`.
- The exe's service runs as SYSTEM; install.ps1's runs as the installing
  user under PM2. Do not mix both on one machine (the exe refuses to unpack
  over an install.ps1 checkout).
