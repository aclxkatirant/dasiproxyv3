# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 3.x | yes |
| 2.x | no: upgrade, v2 has known critical issues (spoofable client IP, stored XSS, plaintext password) |

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability
reporting ("Security" tab, "Report a vulnerability") on this repository.
Include the version, a description, and steps to reproduce. You should get an
answer within 7 days. Fixes are released as patch versions and noted in
CHANGELOG.md.

## Scope

In scope: the proxy, the admin dashboard and API, the dpsession API, the
installers and the Docker image. See [docs/security.md](docs/security.md) for
the trust model and the hardening checklist.
