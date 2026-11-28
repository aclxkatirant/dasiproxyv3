# Microcache and compression

## Microcache

Per route, off by default. It keeps answers to anonymous GET and HEAD
requests for 1 to 10 seconds, which absorbs bursts (a link on a busy page,
a crawler wave, a small flood) without touching the upstream.

```json
{ "news.example.com": { "port": 3000, "microcache": { "enabled": true, "ttl": 5, "staleWhileRevalidate": 2, "ignoreCookies": ["_ga", "_gid"] } } }
```

| Field | Default | Meaning |
| --- | --- | --- |
| `ttl` | 5 | seconds an answer is fresh (an upstream `max-age`/`s-maxage` that is shorter wins) |
| `statuses` | 200, 301, 404 | statuses that may be cached |
| `maxBodyBytes` | 1 MB | larger answers are not cached |
| `staleWhileRevalidate` | 0 | seconds an expired answer may still be served once while one background request refreshes it (at most 5) |
| `ignoreCookies` | [] | cookie names that do not make a request personal (analytics) |
| `header` | true | add `X-Dasii-Cache: HIT, MISS, BYPASS or COALESCED` |

Never cached:

- requests with `Authorization`, with any cookie not in `ignoreCookies`, with
  `Range`, or other methods than GET/HEAD (header `BYPASS`);
- answers with `Set-Cookie`, `Cache-Control: no-store`, `private`,
  `no-cache` or `max-age=0`, `Vary: *`, a status outside `statuses`, or a
  body over `maxBodyBytes`; error pages that dasiiproxy replaced.

The key is scheme, host, path, query string (as sent), and the request
headers the answer lists in `Vary`. Only GET fills the cache; HEAD is
answered from a GET entry or bypasses it. Requests whose headers a rule
changed bypass the cache; rule response headers are applied to cached
answers too.

**Coalescing:** while one request is fetching a missing entry, identical
requests wait (up to 5 seconds) and get the same answer (`COALESCED`); if
the answer turns out not cacheable, they go to the upstream themselves.

Memory is bounded (10 000 entries and 64 MB by default; settings
`microcacheMaxEntries`, `microcacheMaxMB`), least recently used first.
Purge from the route card in the dashboard (Rotalar) or
`POST /api/v1/cache/purge { "domain": "...", "prefix": "/blog" }`.
Metrics: `dasii_cache_hits_total`, `_misses_total`, `_coalesced_total`,
`_bypass_total`, `_evictions_total`, `_bytes`, `_entries`.

## Compression

Off by default (`compression.enabled`). When on, answers are compressed
with brotli or gzip (whichever the client prefers) only when:

- the request did **not** come through Cloudflare (Cloudflare compresses
  itself; doing it twice costs CPU for nothing);
- the answer is 200, has a compressible type (text, JSON, JavaScript, XML,
  SVG), is not already encoded, is not a range, has no `no-transform`, and
  is at least `minBytes` long (when the length is known);
- attack mode is not active and the event-loop delay is below
  `maxEventLoopDelayMs` (100).

`Vary: Accept-Encoding` is added. A route can opt out with
`"compress": false`. Cached answers are sent uncompressed.
