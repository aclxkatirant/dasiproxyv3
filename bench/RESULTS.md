# Benchmark results

Run with `npm run bench` (or `node bench/run.js <scenario>`). Settings: `BENCH_DURATION_MS`
(default 5000), `BENCH_CONNECTIONS` (default 50). The proxy runs in a child process; the load
generator, the fake upstream and the proxy share one machine, so compare numbers only within
the same machine.

Columns: requests/s, client latency p50/p95/p99 (ms), proxy event-loop delay p99 (ms),
proxy RSS (MB), connection errors.

## Baseline: v2 code (commit 6c45191)

Machine: Windows 11, Node v24.11.1, 4 s per scenario, 50 connections.

| Scenario | rps | p50 | p95 | p99 | ELD p99 | RSS | errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| a pass-through small | 1 200 | 40.4 | 50.5 | 79.0 | 21.4 | 90 | 0 |
| a-direct (no proxy) | 10 845 | 4.4 | 5.7 | 6.9 | 10.2 | 64 | 0 |
| b 100 KB response | 962 | 51.0 | 64.6 | 76.0 | 27.5 | 156 | 0 |
| b-direct (no proxy) | 4 963 | 10.1 | 13.9 | 16.5 | 11.3 | 61 | 0 |
| c POST 10 KB | 1 171 | 41.2 | 54.2 | 77.1 | 21.5 | 92 | 0 |
| e attack mix (all blocked) | 10 271 | 4.7 | 5.8 | 7.6 | 15.5 | 71 | 0 |
| f session churn | 146 | 329.8 | 451.5 | 510.7 | 163.3 | 83 | 222 |

Findings from the baseline:

- **Pass-through costs ~9x throughput** (1 200 vs 10 845 rps, +36 ms p50). The proxy opens a new
  upstream TCP connection per request (no keep-alive agent). Target of P5/P6.
- **Session churn collapses the proxy** to 146 rps with a 163 ms event-loop stall: every new
  fingerprint rewrites `dpsessions.json` synchronously before any filtering. Target of B5/P1/P2.
- The attack mix is fast only because rejections happen before the proxy call; it still creates a
  session per request (cheap here only because the fingerprint repeats).
- In the first run without a whitelist, the load generator got auto-banned after 600 requests,
  which shows the permanent auto-ban on a shared IP (B7).

## After Phase 0 + forwarder rewrite (commit "feat(proxy): replace http-proxy ...")

Same machine and settings as the baseline.

| Scenario | rps | p50 | p95 | p99 | ELD p99 | RSS | errors | vs baseline rps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| a pass-through small | 3 064 | 15.5 | 19.8 | 29.6 | 17.6 | 91 | 0 | x2.6 |
| a-direct (no proxy) | 12 235 | 4.0 | 4.7 | 5.9 | 11.6 | 65 | 0 | |
| b 100 KB response | 1 801 | 26.4 | 35.6 | 45.3 | 24.1 | 155 | 0 | x1.9 |
| b-direct (no proxy) | 5 336 | 9.5 | 13.4 | 16.0 | 13.6 | 62 | 0 | |
| c POST 10 KB | 2 300 | 20.8 | 26.6 | 38.7 | 19.3 | 126 | 0 | x2.0 |
| e attack mix (all blocked) | 8 345 | 5.8 | 7.3 | 9.8 | 17.2 | 67 | 0 | x0.8 |
| f session churn | 3 040 | 15.7 | 19.1 | 28.8 | 17.3 | 127 | 0 | x20.8 |

- Keep-alive agents per upstream removed most of the pass-through cost (P5, P6).
- Session churn no longer stalls the event loop: sessions are created only for allowed
  requests and written with a debounced async atomic write (B5, P1, P2).
- The attack mix is ~19 % slower: every request now gets a random request id and the
  Cloudflare check runs first. To profile in Phase 8 (cheap rejection, P11).
- Pass-through is still ~4x slower than direct; candidates for Phase 8 profiling:
  per-request settings/list key building in the IP resolver, header copying, logging.
