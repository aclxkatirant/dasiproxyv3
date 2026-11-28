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

## v3.0.0 final

Same machine, but it was noticeably busier during this run: the direct
(no proxy) numbers are about 35 % lower than in the runs above. Compare
the proxy against direct within one run (the "% of direct" column).

| Scenario | rps | p50 | p95 | p99 | ELD p99 | RSS | errors | % of direct |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| a pass-through small | 1 813 | 25.5 | 40.1 | 62.2 | 25.8 | 92 | 0 | 23 % |
| a-direct (no proxy) | 7 755 | 5.9 | 10.1 | 16.1 | 14.5 | 57 | 0 | |
| b 100 KB response | 1 161 | 41.0 | 61.0 | 100.0 | 36.0 | 115 | 0 | 32 % |
| b-direct (no proxy) | 3 673 | 13.6 | 18.8 | 23.5 | 13.5 | 54 | 0 | |
| c POST 10 KB | 1 575 | 30.6 | 39.8 | 50.7 | 24.4 | 124 | 0 | |
| e attack mix (all blocked) | 7 879 | 6.1 | 8.8 | 12.5 | 18.3 | 120 | 0 | 102 % of a-direct |
| f session churn | 2 116 | 22.5 | 29.7 | 42.9 | 23.7 | 127 | 0 | |

Per P-item (measured with `node bench/run.js <scenario>`):

| Item | Result |
| --- | --- |
| P1 check order, P2 sessions | Done. Session churn: 146 rps (v2) -> 2 000-3 000 rps; event loop stays under 30 ms p99. |
| P3 access log stream | Done (one write stream per day). |
| P4 log amplification | Done: leveled logger, block logs aggregated per 10 s, details in the decision log. |
| P5 keep-alive agents, P6 pre-resolved targets | Done. Pass-through share of direct: 11 % (v2) -> 23-25 %. |
| P7, P12 prebuilt error pages | Done: templates pre-split into Buffers. |
| P8 constants, UA cache | Done: UA classification cached (5 000 entries), regexes at module scope. |
| P9 rate limiter | Done: sliding window, bounded table, IPv6 /64. |
| P10 IP lists | Done with `net.BlockList` (CIDR) and Maps; a radix trie was not needed at the tested sizes. |
| P11 cheap rejection | Done: banned clients, scanners and direct hits get a short body. Attack mix: 3 123 -> 7 879 rps, as fast as the direct upstream. |
| P13 event-loop metrics | Done: `dasiiproxy_event_loop_delay_p99_seconds`, shown in the dashboard. |
| P14 server tuning | Done: keep-alive 75 s, header/request timeouts, `maxHeadersCount`. OS limits documented in docs/operations.md. |
| P16 bounded memory | Done for every table (sessions, bans, rate limiter, decisions, UA cache, alerts, audit). A 1-hour soak was not run. |
| P19 backpressure | Done: `stream.pipeline` both ways, upstream aborted when the client leaves. |
| P20 circuit breaker | Done: a down target answers 502 at once. |
| P23 dashboard API | Done: one `/api/summary` plus SSE instead of polling five endpoints. |
| P25, P26 rendering | Done: DOM updates without HTML strings, no blur effects, reduced motion respected, polling stops in hidden tabs. |
| P15 multi-core, P17 microcache, P18 compression/HTTP2, P21-P22 SQLite | Not done; see docs/v3-report.md. |

No CPU profile (`--cpu-prof`) was recorded for this run. The remaining
pass-through cost is expected to sit in the `node:http` client and server
themselves and in the per-request decision trace and metrics objects; a
profile should confirm this before more tuning. Beyond that, the next step
is P15 (several worker processes).

## v3.2 V0 check: v3.1.0 + fixes against v3.0.0 (same hour, same machine)

Windows 11, Node v24.11.1, 16 logical cores, 5 s per scenario, 50
connections. v3.0.0 was run from a worktree of the tag right before the
current branch (commit after `v3.1.0`), so the two columns are comparable.

| Scenario | v3.0.0 rps | current rps | change | current p50 / p99 | ELD p99 | RSS |
|---|---:|---:|---:|---:|---:|---:|
| a pass-through small | 2 500 | 2 527 | +1 % | 18.9 / 33.6 | 20.3 | 126 |
| a-direct (no proxy) | 10 538 | 10 873 | | 4.4 / 6.8 | | |
| b 100 KB response | 1 461 | 1 552 | +6 % | 30.8 / 50.5 | 27.9 | 163 |
| c POST 10 KB | 1 970 | 1 990 | +1 % | 23.8 / 40.3 | 19.8 | 126 |
| e attack mix (all blocked) | 9 249 | 8 974 | -3 % | 5.6 / 9.0 | 16.2 | 121 |
| f session churn | 2 520 | 2 460 | -2 % | 19.0 / 39.0 | 23.9 | 139 |
| g dashboard polling (`/api/summary`) | n/a | 1 665 | | 29.4 / 42.2 | 42.0 | 62 |

No scenario is more than 10 % slower than v3.0.0 (the largest drop, 3 %, is
inside run-to-run noise), so no profile was taken and nothing was changed.
Scenario g is new (`node bench/run.js g`): 50 connections polling the
authenticated summary endpoint; v3.0.0 has no such scenario to compare with.

With worker processes (`BENCH_WORKERS=auto`, here 8 workers through
`server.js`):

| Scenario | 1 process rps | 8 workers rps | p50 / p99 |
|---|---:|---:|---:|
| a pass-through small | 2 527 | 2 771 | 17.4 / 28.8 |
| e attack mix | 8 974 | 10 193 | 5.1 / 7.8 |
| f session churn | 2 460 | 7 355 | 6.1 / 18.4 |

Read these with care: the load generator and the fake upstream are one
process each, and scenarios a and e already run at the speed of that
single upstream or generator (a-direct is 10 873 rps), so they cannot show
the workers' gain. Session churn, which is proxy-bound, scales about 3x.
Proxy-side metrics (event-loop delay, CPU, RSS) are not collected in worker
mode.

## v3.2.0: overhead of workspaces (pass-through and attack mix)

Same machine and settings as the V0 check above (5 s, 50 connections), two
rounds each. `BENCH_WORKSPACES=N` loads N workspaces in total (the default
one plus N-1 others with five routes each); `BENCH_WORKSPACE_HOST=1` moves
the benchmarked host into one of them, so the request takes the workspace
path (workspace whitelist, bans, limiter, rules, metrics, decision log).

| Scenario | 1 workspace | 10 workspaces, default host | 10 workspaces, workspace host |
|---|---:|---:|---:|
| a pass-through small (rps) | 2 331 / 2 377 | 2 331 / 2 380 | 2 320 / 2 340 |
| e attack mix (rps) | 8 675 / 8 746 | 8 499 / 8 671 | 8 698 / 8 910 |

Loading ten workspaces changes nothing measurable for the default
workspace (0 % on pass-through, 1-2 % on the attack mix, the same size as
the difference between two rounds). A host that belongs to a workspace
costs about 1 % on pass-through. Both are under the 3 % limit, so nothing
was optimised. In-process, without sockets, one pipeline evaluation costs
11.9 µs with no extra workspace and 12.4 µs with ten (best of seven runs of
100 000).
