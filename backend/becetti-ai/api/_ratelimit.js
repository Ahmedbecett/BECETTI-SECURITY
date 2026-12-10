"use strict";

// Shared, atomic rate limiting for Vercel/serverless instances. This deliberately
// fails closed when Upstash Redis is not configured or cannot be reached; an
// in-memory fallback would silently lose limits across cold starts and replicas.
const crypto = require("node:crypto");
const net = require("node:net");

const LIMIT_SCRIPT = [
  "local counts = {}",
  "for i, key in ipairs(KEYS) do",
  "  local count = redis.call('INCR', key)",
  "  local ttl = redis.call('TTL', key)",
  "  if count == 1 or ttl < 0 then redis.call('EXPIRE', key, tonumber(ARGV[i])) end",
  "  counts[i] = count",
  "end",
  "return counts"
].join("\n");

function positiveInt(env, name, fallback, maximum) {
  const value = Number.parseInt(env[name] || "", 10);
  return Number.isSafeInteger(value) && value > 0 ? Math.min(value, maximum) : fallback;
}

function headerValue(headers, name) {
  const value = headers && (headers[name] || headers[name.toLowerCase()]);
  return Array.isArray(value) ? String(value[0] || "") : String(value || "");
}

function getClientAddress(req) {
  // Prefer edge-provided single-address headers. On Vercel, x-forwarded-for is
  // the platform's client/proxy chain; the first syntactically valid IP is used.
  const candidates = [
    headerValue(req.headers, "x-real-ip"),
    headerValue(req.headers, "x-vercel-forwarded-for"),
    ...headerValue(req.headers, "x-forwarded-for").split(",")
  ];
  for (const raw of candidates) {
    const candidate = raw.trim().replace(/^\[|\]$/g, "");
    if (net.isIP(candidate)) return candidate.toLowerCase();
  }
  return "unknown";
}

function retryAfterSeconds(blockedByMinute, now) {
  if (blockedByMinute) return Math.max(1, Math.ceil((60_000 - (now % 60_000)) / 1000));
  const nextUtcDay = Math.floor(now / 86_400_000 + 1) * 86_400_000;
  return Math.max(1, Math.ceil((nextUtcDay - now) / 1000));
}

async function consumeAiRequest(req, options = {}) {
  const env = options.env || process.env;
  const redisUrl = String(env.UPSTASH_REDIS_REST_URL || "").trim();
  const redisToken = String(env.UPSTASH_REDIS_REST_TOKEN || "").trim();
  if (!redisUrl || !redisToken) {
    return { allowed: false, configured: false, available: false, retryAfter: 0 };
  }

  let endpoint;
  try {
    const parsed = new URL(redisUrl);
    if (parsed.protocol !== "https:") throw new Error("HTTPS is required for the shared rate-limit store.");
    endpoint = parsed.toString().replace(/\/+$/, "") + "/";
  } catch {
    return { allowed: false, configured: true, available: false, retryAfter: 0 };
  }

  const limits = {
    ipMinute: positiveInt(env, "BECETTI_AI_IP_PER_MINUTE_LIMIT", 20, 10_000),
    ipDay: positiveInt(env, "BECETTI_AI_IP_PER_DAY_LIMIT", 200, 1_000_000),
    globalMinute: positiveInt(env, "BECETTI_AI_GLOBAL_PER_MINUTE_LIMIT", 120, 1_000_000),
    globalDay: positiveInt(env, "BECETTI_AI_GLOBAL_PER_DAY_LIMIT", 3000, 10_000_000)
  };
  const now = typeof options.now === "function" ? options.now() : Date.now();
  const minuteBucket = Math.floor(now / 60_000);
  const dayBucket = new Date(now).toISOString().slice(0, 10);
  const clientHash = crypto.createHash("sha256").update(getClientAddress(req)).digest("hex");
  const keys = [
    `becetti:ai:rl:ip:${clientHash}:minute:${minuteBucket}`,
    `becetti:ai:rl:ip:${clientHash}:day:${dayBucket}`,
    `becetti:ai:rl:global:minute:${minuteBucket}`,
    `becetti:ai:rl:global:day:${dayBucket}`
  ];
  const ttls = [120, 172800, 120, 172800];
  const command = ["EVAL", LIMIT_SCRIPT, String(keys.length), ...keys, ...ttls.map(String)];
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function")
    return { allowed: false, configured: true, available: false, retryAfter: 0 };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3000);
  if (typeof timeout.unref === "function") timeout.unref();
  try {
    const response = await fetchImpl(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${redisToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(command),
      signal: controller.signal
    });
    if (!response || !response.ok)
      return { allowed: false, configured: true, available: false, retryAfter: 0 };

    const payload = await response.json();
    const counts = payload && payload.result;
    if (!Array.isArray(counts) || counts.length !== 4 || counts.some(value => !Number.isFinite(Number(value))))
      return { allowed: false, configured: true, available: false, retryAfter: 0 };

    const [ipMinute, ipDay, globalMinute, globalDay] = counts.map(Number);
    const blockedByMinute = ipMinute > limits.ipMinute || globalMinute > limits.globalMinute;
    const allowed = !blockedByMinute && ipDay <= limits.ipDay && globalDay <= limits.globalDay;
    return {
      allowed,
      configured: true,
      available: true,
      retryAfter: allowed ? 0 : retryAfterSeconds(blockedByMinute, now),
      remaining: Math.max(0, Math.min(limits.ipMinute - ipMinute, limits.globalMinute - globalMinute)),
      limit: limits.ipMinute
    };
  } catch {
    return { allowed: false, configured: true, available: false, retryAfter: 0 };
  } finally {
    clearTimeout(timeout);
  }
}

module.exports = { consumeAiRequest, getClientAddress };
