# Several upstreams per route

A route can send traffic to more than one upstream (Hedef Sunucu):

```json
{
  "shop.example.com": {
    "upstreams": [
      { "host": "127.0.0.1", "port": 3000, "weight": 3 },
      { "host": "10.0.0.12", "port": 3000 },
      { "socket": "/run/shop/app.sock", "backup": true },
      { "host": "10.0.0.20", "port": 8443, "protocol": "https", "servername": "shop.internal" }
    ],
    "balance": "weighted",
    "canary": { "upstream": { "host": "10.0.0.30", "port": 3000 }, "percent": 10, "stickyBy": "ip" }
  }
}
```

A route with only `"port"` keeps working and has one upstream,
`127.0.0.1:<port>`.

## Upstream fields

| Field | Default | Meaning |
| --- | --- | --- |
| `host` + `port` | `127.0.0.1` | hostname or IP literal and port |
| `socket` | | Unix socket path (absolute) or Windows named pipe (`\\.\pipe\name`) instead of host/port |
| `protocol` | `http` | `https` connects with TLS 1.2+; the certificate is verified |
| `servername` | the host | TLS server name (SNI and certificate check) |
| `rejectUnauthorized` | `true` | `false` accepts self-signed certificates; use only on a trusted network |
| `weight` | 1 | 1-100, used by `weighted` |
| `backup` | false | used only when no primary upstream is available |
| `drain` | false | receives no new requests; requests in flight finish |

At most 16 upstreams; at least one must not be a backup.

## Balancing

| `balance` | Behaviour |
| --- | --- |
| `round-robin` | in turn, weights ignored |
| `weighted` | smooth weighted round robin: weight 3 gets three times the requests, spread evenly |
| `least-conn` | the upstream with the fewest requests in flight (divided by weight) |
| `ip-hash` | the same client (IPv4 address or IPv6 /64) always reaches the same upstream |

## Health and retries

- Every upstream is checked with a TCP connect every 30 seconds (10 while
  something is down). On routes with more than one upstream, three failures
  in a row that a visitor cannot cause (the connection never came up:
  refused, unreachable, name not found; or the certificate was rejected)
  take an upstream out for 10 seconds; then one request may try it again.
  Resets, timeouts and errors after a connection was made never count.
  Single-upstream routes are taken out only by the active check.
- A route answers 502 at once when none of its upstreams can serve.
- GET, HEAD and OPTIONS requests without a body are retried once on another
  upstream after a connection error, within the route timeout. Other
  methods are never retried, so nothing is sent twice.

## Canary

`canary.upstream` gets `percent` of the requests, sticky by client IP (or
by session with `"stickyBy": "session"`), so one visitor keeps seeing the
same version. It is never used outside its share. In the dashboard
(Rotalar → Hedef Sunucular) or `POST /api/v1/routes/canary`:

- **promote**: the canary becomes the only primary upstream (backups stay);
- **abort**: the canary is removed.

## CLI

```sh
dasiiproxy upstream add shop.example.com 10.0.0.12:3000 --weight 2
dasiiproxy upstream add shop.example.com unix:/run/shop/app.sock --backup
dasiiproxy upstream add shop.example.com 10.0.0.20:8443 --https
dasiiproxy upstream drain shop.example.com 127.0.0.1:3000      # before a deploy
dasiiproxy upstream drain shop.example.com 127.0.0.1:3000 --undrain
dasiiproxy upstream remove shop.example.com 10.0.0.12:3000
```
