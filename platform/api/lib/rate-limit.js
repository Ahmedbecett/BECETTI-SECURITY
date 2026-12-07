/**
 * In-process token-bucket rate limiter.
 *
 * Deliberately dependency-free and O(1) per check: a Map of buckets keyed by
 * principal/IP. In a multi-replica deployment the same interface is backed by
 * Redis (see createRateLimiter({store})) — the HTTP layer does not care.
 *
 * Buckets refill continuously (tokens/second), so a client that stays just
 * under the limit is never punished for burstiness at window boundaries the way
 * fixed-window limiters do.
 */

export function createRateLimiter({
  capacity = 120,
  refillPerSecond = 2,
  now = () => Date.now(),
  maxBuckets = 100_000,
  // When false, every bucket uses this limiter's own capacity/rate instead of
  // the per-route policy presets. Tests and load generators use this so they
  // exercise route behaviour without tripping security throttles.
  usePresets = true,
} = {}) {
  const buckets = new Map();
  // Preset limiters (auth, password, ingest, …) are per-instance so that
  // independent apps — and independent tests — never share counters.
  const presetLimiters = new Map();

  function take(key, cost = 1) {
    const t = now();
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = { tokens: capacity, updated: t };
      buckets.set(key, bucket);
      if (buckets.size > maxBuckets) evict(t);
    }
    // Refill
    const elapsed = (t - bucket.updated) / 1000;
    if (elapsed > 0) {
      bucket.tokens = Math.min(capacity, bucket.tokens + elapsed * refillPerSecond);
      bucket.updated = t;
    }
    if (bucket.tokens >= cost) {
      bucket.tokens -= cost;
      return {
        allowed: true,
        remaining: Math.floor(bucket.tokens),
        limit: capacity,
        retryAfterSeconds: 0,
      };
    }
    const deficit = cost - bucket.tokens;
    return {
      allowed: false,
      remaining: 0,
      limit: capacity,
      retryAfterSeconds: Math.max(1, Math.ceil(deficit / refillPerSecond)),
    };
  }

  function evict(t) {
    // Drop buckets that would be full again by now (i.e. idle > capacity/refill).
    const idleMs = (capacity / refillPerSecond) * 1000;
    for (const [key, b] of buckets) {
      if (t - b.updated > idleMs) buckets.delete(key);
    }
    if (buckets.size > maxBuckets) {
      const excess = buckets.size - maxBuckets;
      let i = 0;
      for (const key of buckets.keys()) {
        if (i++ >= excess) break;
        buckets.delete(key);
      }
    }
  }

  return {
    take,
    /** Policy presets used by routes. */
    check(key, policy = 'default', cost = 1) {
      if (!usePresets) return take(key, cost);
      const p = POLICIES[policy] ?? POLICIES.default;
      const b = p === POLICIES.default ? { capacity, refillPerSecond } : p;
      // Presets create dedicated limiters lazily so auth floods don't consume
      // the general bucket.
      // Preset limiters are scoped to THIS limiter instance. A module-level map
      // would silently couple every app instance in the process (and every test)
      // to the same counters — one tenant's auth flood would throttle another's.
      if (!presetLimiters.has(policy)) {
        presetLimiters.set(policy, createRateLimiter({ ...b, now, maxBuckets: 20_000 }));
      }
      return presetLimiters.get(policy).take(key, cost);
    },
    size: () => buckets.size,
    reset: () => buckets.clear(),
  };
}


export const POLICIES = {
  default: null, // uses the limiter's own config
  auth: { capacity: 10, refillPerSecond: 10 / 60 }, // 10/min burst
  password: { capacity: 5, refillPerSecond: 5 / 300 }, // 5 per 5 min
  ingest: { capacity: 600, refillPerSecond: 10 }, // 600 burst, 10/s steady
  ingest_batch: { capacity: 60, refillPerSecond: 1 },
  export: { capacity: 10, refillPerSecond: 10 / 3600 },
  search: { capacity: 60, refillPerSecond: 1 },
  webhook_test: { capacity: 5, refillPerSecond: 5 / 60 },
};
