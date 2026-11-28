# HTTPS listener and certificates

Off by default. With `"https": { "enabled": true }` dasiiproxy also listens
on port 443 (`https.port`, `DASIIPROXY_HTTPS_PORT`) and proxies exactly like
the HTTP listener. Use it for Cloudflare SSL mode **Full** or **Full
(strict)**. Listener settings are read at startup; certificates reload live.

```json
{ "https": { "enabled": true, "port": 443, "minVersion": "TLSv1.2", "defaultCert": "main", "originPull": false } }
```

## Certificates

Certificates live in `<data dir>/certs/<name>.crt` and `<name>.key` (PEM;
keys are written 0600 and never shown in the dashboard or API). Add them on
the **Sertifikalar** page or with `POST /api/v1/certs { name, cert, key }`;
dropping files into the directory works too (reloaded within a second).

- Each pair is checked: parseable, key matches, not expired, has names.
- SNI picks the most specific certificate: exact name, then `*.parent`
  (one label), then `https.defaultCert`, then any valid one.
- With no certificate at all the listener uses an in-memory self-signed
  certificate (Cloudflare "Full" accepts it; "Full (strict)" does not).

**Cloudflare Origin Certificate:** create it in the Cloudflare dashboard
(SSL/TLS, Origin Server), then paste certificate and key into the import
form. The list marks it "Cloudflare Origin". Creating one through the API
is not implemented (it needs an Origin CA key).

## Authenticated Origin Pulls (mTLS)

With `https.originPull: true` only TLS clients presenting a certificate
signed by the stored CA (`certs/origin-pull-ca.pem`, saved on the
Sertifikalar page or `POST /api/v1/certs/origin-pull-ca { pem }`) get
through; every SNI certificate checks it. Store Cloudflare's origin-pull CA
certificate there and enable "Authenticated Origin Pulls" in Cloudflare.
If origin pulls are on but no CA is stored, the HTTPS listener does not
start (fail closed).

## ACME (HTTP-01)

```json
{ "acme": { "enabled": true, "email": "ops@example.com", "domains": ["example.com", "www.example.com"], "renewDays": 30 } }
```

dasiiproxy requests one certificate for `domains` from
`acme.directoryUrl` (Let's Encrypt production by default), answering the
CA's `/.well-known/acme-challenge/` requests on the HTTP listener (all
cluster workers answer). The certificate is stored as `acme-<first
domain>` and renewed when fewer than `renewDays` days are left (checked
every 12 hours, by the leader in cluster mode). "Şimdi al" on the
Sertifikalar page or `POST /api/v1/certs/acme` requests one at once.

Requirements: the domains resolve to this server (or to Cloudflare, which
must pass `/.well-known/acme-challenge/` through over HTTP). Wildcards need
DNS-01 and are refused. The account key is `certs/acme-account.key`.

This client is tested against a mock CA only; see the v3.1 report.
