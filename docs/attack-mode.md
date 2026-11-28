# Attack mode (Saldırı Modu)

Automatic detection is off by default (`attackMode.enabled`); manual start
and stop always work (dashboard Güvenlik page, `POST /api/v1/attack`,
`dasiiproxy attack on|off|auto|status`).

## States

`normal` → `elevated` → `attack` → `recovering` → `normal`

Every `sampleSeconds` (5) the proxy measures requests/s, unique client
IPs/s, new sessions/s, the share of blocked requests, the share of upstream
5xx answers and the event-loop delay. A sample is **hot** when:

- requests/s, unique IPs/s or new sessions/s exceed their learnt baseline
  times a factor (default 4, 4, 5) and an absolute floor (50, 30, 20); the
  baseline is an EWMA learnt only from calm samples in the normal state;
- or, with at least a fifth of the request floor, the block ratio is at
  least 0.5 or the upstream 5xx ratio at least 0.3;
- or the event-loop delay p99 is at least 200 ms.

`hotSamplesToElevate` (2) hot samples in a row move normal to elevated,
`hotSamplesToAttack` (3) more move it to attack. Every state is held for at
least `minStateSeconds` (60). Attack becomes recovering after half of
`calmSeconds` (300) without a hot sample; recovering becomes normal after
the full calm period, or attack again on renewed hot samples. Alternating
hot and calm samples never escalate.

## Effects while attack or recovering

Each can be turned off in `attackMode.effects`:

| Effect | Default | What it does |
| --- | --- | --- |
| `rateLimitFactor` | 0.5 | per-client rate limit multiplied by this |
| `strictBots` | true | AI training, AI search and SEO crawlers blocked |
| `scoreThresholdFactor` | 0.6 | threat score policy thresholds multiplied by this |
| `shortKeepAlive` | true | rejected clients that came directly (not via Cloudflare) lose keep-alive |
| `dropBanned` | true | banned clients get no answer; the socket is closed |
| `cloudflareUnderAttack` | false | Cloudflare security level set to `under_attack` |

With `cloudflareUnderAttack`, the previous level is read first and stored
in `attack-state.json`; when the attack ends it is written back. A failed
restore is retried every minute, also after a restart, until Cloudflare
confirms it. The token needs `Zone Settings:Edit` for this.

## Control and visibility

- Manual `on` forces attack until `off` or `auto`; `off` forces normal even
  during a flood; `auto` hands control back to detection.
- The CLI writes `attack-control.json`; the running server applies it on
  hot reload or `systemctl reload dasiiproxy`. `attack status` reads
  `attack-state.json`, which the server writes on every transition.
- Every transition is audited and sent to Discord (elevated, started,
  escalated, ended with peak requests/s and block ratio).
- The dashboard shows a banner on every page while active, and the state,
  effects and recent transitions on the Güvenlik page.
