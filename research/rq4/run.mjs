#!/usr/bin/env node
/**
 * RQ4 measurement orchestrator — one invocation per phase, run inside the
 * compose network. Each invocation is a FRESH container (fresh source IP =
 * fresh rate-limit key), and run.sh restarts the API container before each
 * phase so every phase starts from a clean limiter instance: `degrade()` has
 * no path back to "redis" (shared-store.ts:127-149), so a degraded process
 * would otherwise contaminate every later phase.
 *
 * Probe: GET /health — it sits behind the same `checkRateLimit` as every
 * other route (server.ts:1470-1471), so its outcome IS the limiter verdict
 * (200 = served, 429 = denied) and its body carries rateLimitMode.
 *
 * Phases (env RQ4_PHASE):
 *   baseline  mode=pass, control outcome distribution
 *   stall     mode=stall: client hangs (no commandTimeout configured)
 *   midwindow mode=midwindow: INCR lands, reply dropped
 *   refuse    mode=refuse: connection refused (destructive — degrades the
 *             limiter permanently for that process; run last per process)
 *   restart   poll until a freshly restarted process reports redis mode;
 *             RQ4_RESTART_MS (docker restart duration) passed by run.sh
 *
 * Env: API_HOST, RQ4_VARIANT (prod|fail-closed), RQ4_PHASE, RQ4_CONTROL,
 *      RQ4_OUT, RQ4_RESTART_MS, REDIS_PASSWORD.
 */
import fs from "node:fs";
import net from "node:net";
import os from "node:os";

const API = `http://${process.env.API_HOST || "rq4-api"}:3000`;
const VARIANT = process.env.RQ4_VARIANT || "prod";
const PHASE = process.env.RQ4_PHASE || "baseline";
const CONTROL = process.env.RQ4_CONTROL || "/control/mode";
const OUT = process.env.RQ4_OUT || "/out";
const RESTART_MS = Number(process.env.RQ4_RESTART_MS || 0);

const BURST = 6; // well under the 100/15min per-IP budget even without resets
const REQ_TIMEOUT = 3000; // stall mode has no client-side timeout: we bound it
const RECOVERY_POLLS = 15; // 1 s apart; in-process recovery is not expected
const MODES = ["stall", "midwindow", "refuse"]; // destructive last

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const setMode = (m) => fs.writeFileSync(CONTROL, m);

const rows = [];
function record(row) {
  const full = { variant: VARIANT, phase: PHASE, ts: new Date().toISOString(), ...row };
  rows.push(full);
  console.log(JSON.stringify(full));
}

/** Probe the rate-limited health endpoint; rateLimitMode is per-scope object. */
async function probe(timeoutMs = REQ_TIMEOUT) {
  const t0 = Date.now();
  try {
    const res = await fetch(`${API}/health`, { signal: AbortSignal.timeout(timeoutMs) });
    let body = null;
    try {
      body = await res.json();
    } catch {
      /* non-JSON */
    }
    return {
      status: res.status,
      latencyMs: Date.now() - t0,
      rateLimitMode: body?.rateLimitMode?.["core-api"] ?? null,
      healthStatus: body?.status ?? null,
      error: body?.error ?? null,
    };
  } catch (err) {
    const name = err?.name || "";
    const isTimeout = name === "TimeoutError" || /abort/i.test(String(err?.message));
    return {
      status: null,
      latencyMs: Date.now() - t0,
      rateLimitMode: null,
      healthStatus: null,
      error: isTimeout ? "client_timeout" : String(err?.message || err),
    };
  }
}

function distribution(results) {
  const d = {};
  for (const r of results) {
    const k = r.status === null ? r.error : String(r.status);
    d[k] = (d[k] || 0) + 1;
  }
  return d;
}

function latencies(results) {
  const l = results.map((r) => r.latencyMs).sort((a, b) => a - b);
  return { min: l[0], p50: l[Math.floor(l.length / 2)], max: l[l.length - 1] };
}

async function waitForApi(maxMs = 90000) {
  const t0 = Date.now();
  while (Date.now() - t0 < maxMs) {
    const h = await probe(3000);
    if (h.status !== null) return h;
    await sleep(1000);
  }
  throw new Error("API never became reachable");
}

async function burst(n) {
  const results = [];
  for (let i = 0; i < n; i += 1) {
    results.push(await probe());
    await sleep(50);
  }
  return results;
}

// --- raw RESP helper: inspect this container's own limiter key in Redis -----
function ownIp() {
  const ifs = os.networkInterfaces();
  for (const name of Object.keys(ifs)) {
    for (const entry of ifs[name] || []) {
      if (entry.family === "IPv4" && !entry.internal) return entry.address;
    }
  }
  return "127.0.0.1";
}

function redisCmd(command, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const sock = net.connect(6379, process.env.REDIS_HOST || "redis");
    let buf = Buffer.alloc(0);
    let stage = 0; // 0 = auth, 1 = command
    const password = process.env.REDIS_PASSWORD || "";
    const timer = setTimeout(() => {
      sock.destroy();
      resolve({ error: "timeout" });
    }, timeoutMs);
    const finish = (v) => {
      clearTimeout(timer);
      sock.destroy();
      resolve(v);
    };
    sock.on("connect", () => {
      sock.write(`*2\r\n$4\r\nAUTH\r\n$${password.length}\r\n${password}\r\n`);
    });
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (stage === 0 && buf.includes("+OK")) {
        stage = 1;
        buf = Buffer.alloc(0);
        sock.write(command);
        return;
      }
      if (stage === 1) {
        const s = buf.toString();
        if (s.startsWith("$-1")) return finish({ value: null });
        const m = s.match(/^\$\d+\r\n([\s\S]*)\r\n$/);
        if (m) return finish({ value: m[1] });
        if (/^:\-?\d+\r\n/.test(s)) return finish({ value: Number(s.slice(1).trim()) });
        if (s.startsWith("-")) return finish({ error: s.slice(1).trim() });
      }
    });
    sock.on("error", (e) => finish({ error: e.code || e.message }));
    sock.on("close", () => finish({ error: "closed" }));
  });
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  setMode("pass");

  // ---- restart phase: operational recovery time after a process restart ----
  if (PHASE === "restart") {
    const t0 = Date.now();
    let ready = null;
    while (Date.now() - t0 < 60000) {
      const h = await probe(2000);
      if (h.status === 200 && h.rateLimitMode === "redis") {
        ready = { ...h, readyAfterMs: Date.now() - t0 };
        break;
      }
      await sleep(100);
    }
    record({
      kind: "restart_recovery",
      dockerRestartMs: RESTART_MS,
      operationalRecoveryMs: ready ? RESTART_MS + ready.readyAfterMs : null,
      healthWhenReady: ready,
    });
    const after = await burst(3);
    record({ kind: "post_restart_burst", results: after, distribution: distribution(after) });
    writeOut();
    return;
  }

  // ---- fault / baseline phases --------------------------------------------
  const ready = await waitForApi();
  record({ kind: "ready", health: ready });

  // Fresh budget for this container's IP (defensive: DEL our own key). Node
  // reports remoteAddress IPv6-mapped (::ffff:x.y.z.w), so try both forms.
  const myIp = ownIp();
  const myKeys = [`cv:rl:core-api:::ffff:${myIp}`, `cv:rl:core-api:${myIp}`];
  const dels = [];
  for (const k of myKeys) {
    dels.push(await redisCmd(`*2\r\n$3\r\nDEL\r\n$${k.length}\r\n${k}\r\n`));
  }
  record({ kind: "budget_reset", keys: myKeys, dels });

  const inject = PHASE === "baseline" ? "pass" : PHASE;
  setMode(inject);
  await sleep(400); // proxy polls the control file every 100 ms

  const during = await burst(BURST);
  record({
    kind: "burst_during_fault",
    injected: inject,
    results: during,
    distribution: distribution(during),
    latencies: latencies(during),
    observedModes: [...new Set(during.map((r) => r.rateLimitMode))],
  });

  if (PHASE === "midwindow") {
    // The counter must have landed even though every reply was dropped.
    let counter = null;
    let counterKey = null;
    for (const k of myKeys) {
      const got = await redisCmd(`*2\r\n$3\r\nGET\r\n$${k.length}\r\n${k}\r\n`);
      if (got.value !== null && got.value !== undefined) {
        counter = got.value;
        counterKey = k;
        break;
      }
    }
    record({ kind: "midwindow_counter", keys: myKeys, key: counterKey, value: counter });
  }

  if (PHASE !== "baseline") {
    const t0 = Date.now();
    setMode("pass");
    let recoveredAtMs = null;
    let polls = 0;
    while (polls < RECOVERY_POLLS) {
      await sleep(polls === 0 ? 200 : 1000);
      polls += 1;
      const h = await probe(2000);
      if (h.status === 200 && h.rateLimitMode === "redis") {
        recoveredAtMs = Date.now() - t0;
        break;
      }
    }
    record({
      kind: "recovery",
      inProcessRecoveryMs: recoveredAtMs,
      polls,
      note:
        recoveredAtMs === null
          ? "no in-process recovery within observation window; shared-store.ts has no path back to redis mode"
          : "mode returned to redis",
    });

    const after = await burst(3);
    record({ kind: "post_recovery_burst", results: after, distribution: distribution(after) });
  }

  setMode("pass");
  const final = await probe();
  record({ kind: "final_health", health: final });
  writeOut();
}

function writeOut() {
  const file = `${OUT}/results-${VARIANT}-${PHASE}.jsonl`;
  fs.writeFileSync(file, rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
  console.log(`rows written: ${file}`);
}

main().catch((err) => {
  console.error("run crashed:", err);
  try {
    setMode("pass");
  } catch {
    /* ignore */
  }
  process.exit(1);
});
