# Capacity management (dasiiATR 2)

Off by default (`atr.enabled`). When on, dasiiproxy limits how many requests
run against upstreams at the same time and decides who waits or is refused
when that limit is reached.

```json
{ "atr": { "enabled": true, "capacity": 512, "reservedCritical": 64, "queueSize": 256, "maxWaitMs": 2000 } }
```

Routes carry a priority class and an optional concurrency quota:

```json
{ "shop.example.com": { "port": 3000, "priority": "critical" }, "files.example.com": { "port": 3001, "priority": "low", "maxConcurrent": 20 } }
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `capacity` | 512 | requests in flight to upstreams, all routes together |
| `reservedCritical` | capacity / 8, at most 64 | slots only `critical` routes may use |
| `queueSize` | 256 | requests that may wait, all classes together |
| `maxWaitMs` | 2000 | longest wait in the queue before 503 |
| `shedLowAt` | 0.85 | capacity use (0-1) from which `low` requests are refused at once |
| `shedNormalAt` | 0.97 | capacity use from which `normal` requests are refused at once |
| `eventLoopShedMs` | 150 | event-loop delay (p99) from which `low` requests are refused |
| `retryAfterSeconds` | 5 | `Retry-After` on refusals |

Rules:

- `critical` traffic is never shed and may use the reserved slots.
- A request that cannot start waits in a FIFO queue of its class; freed
  slots go to `critical` first, then `normal`, then `low`.
- A route's `maxConcurrent` caps that route alone, so one busy site cannot
  take the whole capacity.
- Refusals answer 503 with `Retry-After` and appear in the security events
  as `atr.shed`, `atr.queueFull` or `atr.timeout`.
- Cache hits never take a slot. Requests that waited on another request's
  cache fetch and got no usable answer go through admission like any other.

Status: `GET /api/v1/atr`, the load line on Genel Bakış, and metrics
`dasii_atr_in_flight`, `dasii_atr_queued{class}`,
`dasii_atr_rejected_total{reason}`.

`dasiiproxy migrate` turns a v2 `priority_sites.json` into routes with
`"priority": "critical"`.
