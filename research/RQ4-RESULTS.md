# RQ4 — Store-failure injection results (P4)

Executes `research/PROTOCOL.md` P4 against the compose stack and answers
`research/EVALUATION-PLAN.md` RQ4: *does the R7 fallback fail in the direction
the design claims?* Run on 2026-12-20 with `bash research/rq4/run.sh`
(~5 min, single replica, both limiter variants). Raw rows in
`research/rq4/out/results-*.jsonl`.

**Verdict — the direction claim holds, with three qualifications the design
does not state.** For both error-type faults the production limiter fails
open exactly as reasoned: 100% (refused) and 83% (mid-window) of requests
served versus 0% for the fail-closed variant, with `/health` reporting
`rateLimitMode: memory` the whole time. The three qualifications:
(1) the fallback **never reverts in-process** — recovery is a process restart
(~220 ms operationally); (2) the silent-stall mode serves **0% in both
variants** because no command timeout is configured anywhere — fail-open buys
nothing there and neither does fail-closed; (3) a mid-window fault
**over-counts** the shared counter (33 writes for one hung request) and leaves
it inflated for the rest of the fixed window.

## 1. Method (P4 steps 1–4)

| Element | Choice | Why |
|---|---|---|
| Injection point | A TCP proxy (`research/rq4/proxy.js`) between the API's **real ioredis client** and the **real Redis server** | P4 boundary note: "The failure is injected at the client, not simulated by mocking the limiter. Mocking the store tests the mock." Both ends genuine; mode read from a control file every 100 ms |
| Failure modes | `refuse` (listener closed, live sockets destroyed → ECONNREFUSED/ECONNRESET), `stall` (accept, buffer, forward nothing → silent hang), `midwindow` (forward the `incr`, wait for Redis' reply, destroy the client socket **without** the reply) | P4 step 1's three modes |
| Injector verification | `research/rq4/selftest.mjs`, 7 assertions over raw RESP, **7/7 PASS before every run** (incl. "counter landed in Redis despite the lost reply") | The injector itself must be measured before it measures anything |
| Probe | `GET /health` — it passes through the same `checkRateLimit` as every other route (`server.ts:1471`, only swagger is exempt) and its body carries `rateLimitMode` (`server.ts:474`) | The probe outcome **is** the limiter verdict: 200 = served, 429 = denied, no response = hung |
| Variants | (a) production limiter as shipped; (b) fail-closed preload `research/rq4/fail-closed.js` loaded with `node -r` — wraps the **real** `SharedRateLimiter.consume` and turns every in-process-fallback decision into a denial | P4 step 3: "built for the experiment and not merged"; only the fallback direction differs, store path and timings identical |
| Controls | Fresh baseline phase per variant; **API container restarted before every phase** (a degraded process would contaminate later phases — see finding 2); fresh orchestrator container per phase (fresh source IP = fresh per-IP budget key, `server.ts:1470`) plus an explicit `DEL` of the phase's own key | Budget is 100 requests/15 min per IP (`rate-limiter.ts:17`–`18`) and `/health` is not exempt |
| Load | 6 probes per burst, 50 ms apart, per-request client timeout 3000 ms; 3-probe confirmation burst after resume; recovery polled every 1 s, 15 polls | Small on purpose: the per-IP budget bounds every burst even without resets |

## 2. Outcome distributions (P4 result format, per failure mode)

n = 6 per cell. Latency is client-observed. "mode" = `rateLimitMode["core-api"]`
reported by the probes themselves.

| Failure mode | Production limiter | mode observed | Fail-closed variant | mode observed |
|---|---|---|---|---|
| none (baseline) | **200×6** (p50 3 ms) | `redis` | **200×6** (p50 4 ms) | `redis` |
| connection refused | **200×6** (p50 3 ms) | `memory` | **429×6** (p50 3 ms) | denied |
| mid-window loss | **200×5 + 1 client timeout** (3002 ms) | `memory` (after 1st) | **429×5 + 1 client timeout** (3002 ms) | denied |
| command timeout (stall) | **client timeout×6** (3000–3002 ms) | n/a — hung | **client timeout×6** (3000–3002 ms) | n/a — hung |

Reading of the two non-trivial cells:

- **refused — the design claim in one row.** Production serves every request
  in 2–4 ms while reporting `memory`; fail-closed denies every request. Same
  store, same fault, opposite direction, exactly as `shared-store.ts:22`–`33`
  argues it should be.
- **mid-window — first request hangs, the rest take the fallback.** The
  dropped reply destroys the connection, so probe 1 waits until the client
  gives up (3000 ms); probes 2–6 hit `enableOfflineQueue: false`
  (`shared-store.ts:111`), reject immediately, degrade, and are decided by
  the in-process map: served (production) or denied (fail-closed). The
  increment itself was **not** lost (finding 4).
- **stall — no decision ever returns.** No `commandTimeout` is configured in
  the client options (`shared-store.ts:107`–`112`), so a buffered command
  hangs indefinitely on both sides of the variant split.

## 3. `/health` status and degradation visibility (P4 result format)

| Failure mode | Production `/health` | Fail-closed `/health` |
|---|---|---|
| none | 200, `healthy`, `rateLimitMode: redis` | 200, `healthy`, `redis` |
| refused | **200, `healthy`, `rateLimitMode: memory`** — the operator signal works | **429** — body has no `rateLimitMode` at all |
| mid-window | 200, `healthy`, `memory` (from probe 2 on) | **429** (from probe 2 on) |
| stall | **hangs** — same limiter path, no response | **hangs** |

Two observations fall out of this table:

1. In production, degradation **is** visible exactly where the design says it
   is: the service stays `healthy`, requests are served, and the only changed
   signal is `rateLimitMode: memory` (`shared-store.ts:32`'s intent, minus
   its dangling link — finding 7).
2. The fail-closed variant **destroys that signal**: `/health` is rate-limited
   like every route, so under fail-closed the operator gets a 429 and no mode
   information precisely when the mode has changed. Degradation visibility is
   strictly better under fail-open.

Measurement note: because `/health` shares the client's rate-limit budget
(`server.ts:1470`–`1471` applies the limiter before routing), a monitor
polling faster than ~100 requests/15 min from one IP would start receiving
429s from its own health check. During this experiment each phase ran from a
fresh container IP, so the budget was never the confounder it was in the
first (discarded) run.

## 4. Time to recovery (P4 step 2)

| Failure mode | Production, in-process | Fail-closed, in-process | Operational recovery (process restart) |
|---|---|---|---|
| command timeout (stall) | **≤203 ms** (first poll after resume) | **≤209 ms** | not needed — no degradation occurred |
| mid-window loss | **none within 15 s** (15 polls) | **none within 15 s** | **225 ms** (docker restart 184 ms + ready 41 ms) |
| connection refused | **none within 15 s** (15 polls) | **none within 15 s** | **222 ms** (174 ms + 48 ms) |

Why the split (code, not speculation):

- **Stall recovers because it never degrades.** A buffered command produces
  no error event and no thrown command, so `degrade()` is never called, the
  mode stays `redis`, and the first command after the store returns is
  served through Redis. The measured bound is one 200 ms poll granularity.
- **Refused and mid-window never recover in-process** because there is no
  path back: `mode` is assigned only in the constructor
  (`shared-store.ts:103`, `:113`) and inside `degrade()` (`:129`);
  `tryRedis` early-returns while `mode !== "redis"` (`:149`); and
  `retryStrategy` gives up after two consecutive failed attempts (`:109`),
  so the socket does not heal either. The only recovery is a new process:
  ~220 ms operationally, measured twice.
- The header comment (`shared-store.ts:22`–`33`) promises that the mode is
  **reported**, and it is — but nothing in it says the degradation lasts for
  the life of the process, which is what an operator reading "degrades to the
  in-process limit" would reasonably assume is temporary.

## 5. Availability under store loss (EVALUATION-PLAN §4 metric)

| Failure mode | Production served | Fail-closed served | Difference |
|---|---|---|---|
| none (baseline) | 6/6 = **100%** | 6/6 = **100%** | — |
| connection refused | 6/6 = **100%** | 0/6 = **0%** | **+100 pp** |
| mid-window loss | 5/6 = **83%** | 0/6 = **0%** | **+83 pp** |
| command timeout (stall) | 0/6 = **0%** | 0/6 = **0%** | **0** |

**Refutation clause (P4 / RQ4):** *if fail-open availability is not
meaningfully higher than fail-closed, the R7 design choice is wrong.* For the
two error-type faults it is unambiguously higher (100 pp and 83 pp) — **the
trade is not refuted where it applies**, and the mid-window row is the one a
naive test misses: without the injector a test would see only "Redis down,
requests still served" and never the hung first request or the over-counted
counter. The stall row is the honest exception: there fail-open and
fail-closed are **identically unavailable**, because the decision never
returns — that gap is the missing client-side timeout, not the direction of
the fallback.

## 6. Findings beyond the question

1. **Fail-open is permanent per process** (finding behind §4): after one
   refused connection or one dropped reply the limiter serves per-process
   limits until restart, while `/health` truthfully reports `memory`. Behind
   the N replicas the R7 header itself warns about (`shared-store.ts:135`–
   `138`), every replica degrades independently and stays there.
2. **Mid-window over-counts — P4 step 4's "retry may double-count" confirmed,
   in the worst direction.** One hung request produced **33 counter writes**
   (both variants; counter `DEL`ed at phase start, `TTL 900 s`): ioredis
   reconnects every ~100 ms and re-sends the pending `incr`; each reconnect
   *succeeds*, so `retryStrategy`'s give-up counter (`shared-store.ts:109`)
   resets and the loop persists for the whole 3 s the client waited — 68
   lowercase `incr` transmissions logged across the two mid-window phases.
   The increment is never lost, but the fixed window inherits an inflated
   counter: for `core-api`'s limit of 100, **one hung request consumed a
   third of the budget**, so requests denied after the mode restores (or
   after a restart, which reads the same Redis counter) are charged to the
   outage, not to the client.
3. **Stall is the unhandled mode, for both variants.** With no
   `commandTimeout` anywhere in the client options, availability under a
   silent store is 0% and `/health` hangs with everything else — the
   fail-closed debate is moot for this fault. A bounded `commandTimeout`
   (reject → degrade → serve or deny per configuration) is the change that
   would actually move this row.
4. **Fail-closed hides the operator signal** (from §3): because `/health`
   sits behind the same limiter, denying everything includes denying the
   health check, so `rateLimitMode` is observable only under fail-open.
5. **Doc defect:** `{@link noteStoreDegraded}` (`shared-store.ts:32`) does
   not exist anywhere in the tree; the once-only logging it describes is
   implemented inline in `degrade()` (`:131`–`139`) under
   `hasLoggedDegradation` (`:90`). Behaviour correct, reference dangling.
6. **Out-of-scope observation:** the same process holds a second Redis client
   built from `REDIS_HOST`/`REDIS_PORT` (`cache-service.ts` via
   `redis-client.ts:71`), which bypasses `REDIS_URL`. The limiter's traffic
   was verified to flow through the proxy (chunk log in
   `out/logs/rq4-proxy.log`), so this does not affect RQ4 — but a cache and a
   rate limiter disagreeing on which URL is authoritative is worth its own
   look.

## 7. Method pitfalls encountered (why two runs were discarded)

Recorded because each one silently produced plausible wrong data:

1. **Budget starvation (run 1).** `/health` shares the rate-limit budget, so
   the recovery poller itself exhausted the 100/15 min budget and every
   later "measurement" was a 429. Fixed: fresh container IP per phase plus an
   explicit `DEL` of the phase's own key.
2. **Permanent-degrade contamination (run 1).** Phases ran in sequence
   against one process; `refuse` degraded it forever, so "stall" and
   "mid-window" were measuring the memory path. Fixed: restart the API
   container before every phase.
3. **Case-sensitive INCR marker (run 2).** The self-test used hand-written
   uppercase RESP (`INCR`) and passed, while ioredis sends **lowercase**
   (`incr`) — mid-window never triggered and looked like a clean pass-through.
   Fixed: case-insensitive match; the asymmetry between fixture and real
   client is exactly what the self-test could not catch.
4. **IPv6-mapped key form (run 2).** Node reports
   `req.socket.remoteAddress` as `::ffff:x.y.z.w`, so the counter key is
   `cv:rl:core-api:::ffff:…`; the probe's `GET` used the unmapped form and
   read `nil` from a counter that existed. Fixed: try both forms.
5. **Variant 2 never booted (run 1).** The `fail-closed.js` mount was
   missing from the `docker compose run` for the variant container. Fixed in
   `run.sh`.
6. **Prod log capture after `docker rm` (run 2).** `docker logs rq4-api`
   ran after the container was removed, so the production degrade warnings
   were not captured. Fixed in `run.sh`; in the committed run the warning
   text is present twice in the fail-closed log (`midwindow`, `refuse`), and
   the production side is evidenced by `rateLimitMode: memory` in every
   production refusal/mid-window row — the same `degrade()` code path.

## 8. Limits

- **n = 6 per cell, one run, one host, one replica.** These are point
  measurements of direction and mechanism, not availability rates; the
  ratios in §5 would need repeated runs to carry error bars.
- **Multi-replica behaviour is not measured.** R7's real production risk —
  N replicas each holding an independent per-process budget after
  degradation — needs N replicas and is the natural follow-up.
- **The fail-closed variant is a preload wrapper**, not a shipped
  configuration; it flips only the fallback decision, keeping the real store
  path, connection handling and timings.
- **The 33-write count is timing-dependent** (3000 ms client timeout ÷
  ~100 ms reconnect cycle); it demonstrates the mechanism and its order of
  magnitude, not a stable constant.
- **Stall observation is bounded client-side.** The API's own handlers for
  hung requests complete after resume (client already gone); no server-side
  timeout exists to measure, which is itself finding 3.
- The experiment measures the limiter only. The second Redis client noted in
  finding 6 (cache) has its own failure behaviour, out of RQ4 scope.

## Files

| Path | Role |
|---|---|
| `research/rq4/proxy.js` | Fault-injecting TCP proxy (`pass`/`refuse`/`stall`/`midwindow`), control file polled every 100 ms |
| `research/rq4/fail-closed.js` | Fail-closed preload wrapper — experiment only, never referenced by product code |
| `research/rq4/run.mjs` | Phase orchestrator: probe burst, budget reset, recovery polling, raw-RESP Redis helper |
| `research/rq4/run.sh` | Stack lifecycle, self-test, per-phase restart loop, both variants, log capture |
| `research/rq4/selftest.mjs` | Injector verification — 7 assertions, must print `SELFTEST OK` before any measurement |
| `research/rq4/out/results-{prod,fail-closed}-{baseline,stall,midwindow,refuse,restart}.jsonl` | Raw rows (10 files, committed as evidence) |
| `research/rq4/out/logs/` | Container logs from the committed run (proxy chunk log, degrade warnings) — local only, not committed |

Reproduce: `bash research/rq4/run.sh` from the repository root (docker
compose v2; ~5 minutes; restores the stock stack on exit).
