// Shared request guard for every BECETTI AI proxy route: CORS origin
// allowlist + per-IP fixed-window rate limiting.
//
// Filename starts with "_" so Vercel does NOT turn it into its own route.
//
// Why this exists (1.0.2.0 hardening):
// - CORS was previously "Access-Control-Allow-Origin: *" on every route,
//   which let ANY website in a browser spend this project's Gemini /
//   VirusTotal / AbuseIPDB quota. Now only explicitly allowed origins get
//   CORS headers, and a browser request from any other origin is rejected
//   server-side with 403 (CORS is browser-enforced anyway; rejecting
//   server-side also stops non-browser tooling that fakes an Origin).
//   Requests with NO Origin header (the desktop Windows app, curl, health
//   checks) are unaffected — they are not subject to CORS.
// - There was no rate limiting at all. Each route now declares a bucket
//   and a per-minute limit; limits can be tuned per environment with
//   RATE_LIMIT_<BUCKET> env vars without a code change.
//
// Rate-limit state is in-memory per serverless instance (best effort —
// Vercel may run several instances). It stops casual abuse and quota
// draining; for hard guarantees add Vercel's own WAF/rate limiting too.

const DEFAULT_ORIGINS = ["https://becetti-ai-backend.vercel.app"];

// bucket -> Map<ip, { count, resetAt }>
const stores = new Map();

function allowedOrigins() {
  const extra = String(process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return [...new Set([...DEFAULT_ORIGINS, ...extra])];
}

function clientIp(req) {
  const fwd =
    (req.headers && (req.headers["x-forwarded-for"] || req.headers["x-real-ip"])) || "";
  if (typeof fwd === "string" && fwd.length > 0) return fwd.split(",")[0].trim();
  return (req.socket && req.socket.remoteAddress) || "unknown";
}

function limitFor(bucket, fallback) {
  // "vt-analysis" -> RATE_LIMIT_VT_ANALYSIS so the override name is a valid,
  // shell-safe environment variable on every platform.
  const key = `RATE_LIMIT_${String(bucket).toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
  const raw = process.env[key];
  const n = raw !== undefined ? parseInt(raw, 10) : NaN;
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function consume(bucket, ip, limit, windowMs) {
  const now = Date.now();
  let store = stores.get(bucket);
  if (!store) {
    store = new Map();
    stores.set(bucket, store);
  }
  // Lazy sweep so a long-lived instance never grows without bound.
  if (store.size > 5000) {
    for (const [k, v] of store) if (v.resetAt <= now) store.delete(k);
  }
  let entry = store.get(ip);
  if (!entry || entry.resetAt <= now) {
    entry = { count: 0, resetAt: now + windowMs };
    store.set(ip, entry);
  }
  entry.count += 1;
  return { allowed: entry.count <= limit, retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
}

/**
 * Guard the head of a route handler.
 * Returns true when the request may continue; false when this function has
 * already written the response (403 origin / 404-405 method / 429 rate limit
 * / 204 preflight).
 *
 * opts: { methods: "GET"|"POST"|"*", bucket: string, limit: number (per minute),
 *         optional: true for health routes that accept any method }
 */
function guard(req, res, opts) {
  const methods = (opts && opts.methods) || "GET";
  const origin = req.headers && req.headers.origin;

  if (origin) {
    if (!allowedOrigins().includes(origin)) {
      res.status(403).json({
        error: "ORIGIN_NOT_ALLOWED",
        message: "This API only serves the official BECETTI SECURITY website and desktop app."
      });
      return false;
    }
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", `${methods === "*" ? "GET, POST" : methods}, OPTIONS`);
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Max-Age", "600");
  }

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return false;
  }

  if (methods !== "*" && req.method !== methods) {
    res.status(405).json({ error: "METHOD_NOT_ALLOWED", message: `Use ${methods}.` });
    return false;
  }

  if (opts && opts.bucket && opts.limit) {
    const limit = limitFor(opts.bucket, opts.limit);
    const windowMs = 60 * 1000;
    const verdict = consume(opts.bucket, clientIp(req), limit, windowMs);
    if (!verdict.allowed) {
      res.setHeader("Retry-After", String(verdict.retryAfterSeconds));
      res.status(429).json({
        error: "RATE_LIMITED",
        message: `Too many requests. Limit is ${limit} per minute for this endpoint — wait ${verdict.retryAfterSeconds}s and retry.`,
        retryAfterSeconds: verdict.retryAfterSeconds
      });
      return false;
    }
  }

  return true;
}

module.exports = { guard, clientIp, allowedOrigins };
