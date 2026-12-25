/**
 * RQ4 fail-closed variant — EXPERIMENT ONLY, loaded with `node -r` during the
 * experiment and never referenced by any product entry point (PROTOCOL.md P4
 * step 3: "a fail-closed variant of the same limiter, built for the
 * experiment and not merged").
 *
 * Wraps the REAL SharedRateLimiter.consume: every decision the production
 * limiter would serve from the in-process fallback is turned into a denial.
 * The store path, the connection handling and every timing stay exactly as
 * shipped — the only change is the direction of the fallback.
 *
 * Loaded via: node -r /rq4/fail-closed.js dist/src/infrastructure/api/server.js
 */
const STORE = "/app/dist/src/infrastructure/rate-limit/shared-store.js";

const store = require(STORE);
const original = store.SharedRateLimiter.prototype.consume;

store.SharedRateLimiter.prototype.consume = async function consumeFailClosed(key) {
  const decision = await original.call(this, key);
  // `client` non-null means the process was configured for Redis; `mode` is
  // "memory" only after degrade() or a failed command — the exact states in
  // which the production limiter serves the local map.
  if (this.client && this.mode !== "redis") {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: decision.retryAfterSeconds,
      mode: decision.mode,
    };
  }
  return decision;
};

console.warn("[rq4] fail-closed variant armed: configured-for-redis + not-on-redis => deny");
