# Threat scoring (dasiiShield)

Off by default (`threatScore.enabled`). When on, every client (IPv4 address,
IPv6 /64) and every session gets a score from 0 to `maxScore` (100). The
score is a sum of weighted signals; each signal is capped (`signalCap`) and
the whole score decays exponentially with `halfLifeMinutes` (30). Nothing
touches the disk; at most 50 000 clients are tracked (least recently used
dropped first).

## Signals

| Signal | Default weight | When |
| --- | --- | --- |
| `honeypot` | 40 | a honeypot path was requested |
| `fakeCrawler` | 50 | a claimed search crawler failed reverse-DNS verification |
| `banMatch` | 25 | a request came from a banned address |
| `wafBlock` | 20 | the WAF blocked a request |
| `wafMonitor` | 15 | the WAF matched in monitor mode |
| `rateLimited` | 10 | the global rate limit answered 429 |
| `rateSpike` | 10 | more than `spikePer10s` (50) requests in 10 seconds |
| `ruleBlock` | 8 | a rule blocked, dropped or rate limited the request |
| `uaAnomaly` | 5 | missing or too short User-Agent |
| `missingHeaders` | 3 | a browser User-Agent without Accept, Accept-Language or Accept-Encoding |
| `error4xx` | 1 | the upstream answered 4xx |
| `error5xx` | 0.5 | the upstream answered 5xx |

## Using the score

- **Rules:** the `score` field (`gt`, `lt`, ...) in the rule engine, for
  example "block `/checkout` when score > 50". The higher of the client and
  session score is used.
- **Default policy** (`threatScore.policy.enabled`, off): at `warn` (30) the
  trace notes it; at `rateLimit` (50) the client may send at most
  `rateLimitPerMinute` (20) requests per minute; at `ban` (80) it is banned
  for 10 minutes, then 1 hour, then 24 hours (strikes kept 24 hours). The
  policy runs after the rules, so an `allow` rule exempts traffic, and
  whitelisted clients never meet it.

## Seeing why

The dashboard shows the score, the top signals with their current
(decayed) contribution and how often each fired, on the Oturumlar and
Yasaklar pages (Puan). The admin can reset a score or whitelist the client.
API: `GET /api/v1/score?ip=`, `GET /api/v1/score/top`,
`POST /api/v1/score/reset`. Metrics: `dasii_threat_score_clients{bucket}`
(five buckets, never per-IP labels) and `dasii_threat_score_tracked`.
