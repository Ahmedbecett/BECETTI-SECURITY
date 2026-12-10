# BECETTI backend

Minimal Vercel serverless API that lets the BECETTI SECURITY Windows app talk
to external cloud services (Google Gemini for BECETTI AI, VirusTotal for
threat intelligence, XposedOrNot + HIBP for data-breach monitoring) without
ever embedding provider API keys inside the Windows app itself. Server-managed
keys live only in deployment secrets; users may optionally enter a personal
VirusTotal key, which the Windows app protects locally with DPAPI and sends
to this backend only over HTTPS for request-scoped use. No key is committed
to source control.

## Why this exists

The BECETTI SECURITY WinUI app calls this backend over HTTPS instead of
calling these services directly. The shipped `.msix` never embeds provider
credentials: `GEMINI_API_KEY` and the optional server-managed
`VIRUSTOTAL_API_KEY` are configured as sensitive Vercel project environment
variables, never committed here. A user may separately opt in to a personal
VirusTotal key, stored locally with Windows DPAPI and sent only in an
HTTPS-only request header. The data-breach routes use two upstream services
that are free and require no
key at all (XposedOrNot and HIBP's Pwned Passwords range API) — they are
still proxied through this backend for the same auditable, single-path
architecture, not because they hold a secret.

## Endpoints

### BECETTI AI (Gemini)

- `POST /api/chat` — body `{ "messages": [{ "role": "user", "content": "..." }] }`.
  Proxies to Google's Gemini `generateContent` API using an ordered fallback
  chain (`gemini-flash-lite-latest`, `gemini-2.5-flash-lite`,
  `gemini-flash-latest`, then `gemini-2.0-flash-lite`) with BECETTI AI's
  system prompt (the honesty/safety rules from the product spec) sent as
  `system_instruction`. Requests pass a shared Redis-backed limiter before
  any Gemini call. Returns
  `{ "reply": "...", "model": "...", "usage": {...} }` on success, or
  `{ "error": "CODE", "message": "..." }` on any real failure — it never
  fabricates a reply.
- `GET /api/health` — makes one real call to Gemini (`GET /v1beta/models`) to
  report whether the configured key is actually valid and Gemini is
  reachable. It reports whether the shared rate-limit store is configured;
  all calls that reach Gemini, including `?deep=1`, are rate-limited.

### Threat Intelligence (VirusTotal)

VirusTotal routes use the optional per-user `x-vt-api-key` request header
when supplied by the desktop app; otherwise they use the operator's
`VIRUSTOTAL_API_KEY` Vercel environment variable. A personal key takes
precedence for that request and is not written to this backend's storage.
Core logic lives in `api/_vtlib.js` (filename starts with `_` so Vercel does
not expose it as its own route — it is a shared module only).

- `GET /api/vt-health` — one real, cheap VirusTotal lookup to confirm the
  configured key is accepted and VirusTotal is reachable.
- `POST /api/vt-file` — body `{ "sha256": "..." }` and/or
  `{ "fileBase64": "...", "fileName": "..." }`. Always tries a hash-only
  lookup first (the file is never uploaded just to check a known hash); only
  uploads the actual file content to VirusTotal for a fresh scan when the
  hash is unknown AND the caller explicitly also sent `fileBase64`. Capped
  at 3 MB of raw file content per request (reported honestly as
  `FILE_TOO_LARGE` beyond that, never silently truncated).
- `POST /api/vt-url` — body `{ "url": "..." }`. Submits a URL to VirusTotal
  for analysis by its ~70 partner engines; returns the real analysis id.
- `GET /api/vt-analysis?id=...` — polls a real VirusTotal analysis (file or
  URL) by id and returns either the current in-progress status or the full
  normalized completed report (detection ratio, per-engine verdicts,
  scan date, GUI permalink).

Every one of these returns VirusTotal's own real error (including real
429 rate-limit/quota errors, forwarded with `Retry-After` when present) on
failure — nothing here is simulated, cached as fake data, or backfilled.

### Smart Support tickets

- `POST /api/support-ticket` — body `{ "userEmail", "subject", "message", "diagnostics", "appVersion" }`. Validates the email, requires a non-empty message of at most 3,000 characters, escapes all user-controlled HTML, and sends a support email to `ahmedbecetti41@gmail.com` with the user's address as Reply-To. Success returns `{ "success": true, "ticketId": "TKT-9421" }`; configuration, rate-limit, and provider failures return a real error so the app can offer its manual `mailto:` fallback.
- Hard limit: 3 valid ticket dispatch attempts per IP per hour, plus the shared 10/minute route guard. On Vercel the endpoint requires a shared KV/Upstash REST store (`KV_REST_API_URL` and `KV_REST_API_TOKEN`) and fails closed if it is missing or unavailable; a per-instance memory limiter is used only for local/single-instance development. The stored key is a SHA-256 digest of the IP, not the raw IP.
- Email keys stay in Vercel environment variables only. Configure either `BREVO_API_KEY` or `RESEND_API_KEY`; optionally set `SUPPORT_MAIL_FROM` to a sender address verified by that provider. Do not put these values in the desktop app, repository, or MSIX.
- Diagnostics, when the user opts in, are generated on-device from app/Windows version numbers and recent app-owned error entries only; complete Windows user-profile and Unix home paths are redacted before transmission.

### Data Breach Monitoring (XposedOrNot + HIBP)

Neither upstream here needs an API key — both are free, public, keyless
services. Shared logic lives in `api/_breachlib.js`.

- `GET /api/breach-health` — one real, cheap read against each upstream
  (a domain-filtered breach-catalog lookup for XposedOrNot, and the
  well-known public `5BAA6` prefix for HIBP's range API) to confirm both are
  reachable.
- `GET /api/breach-email?email=...` — proxies XposedOrNot's real
  `breach-analytics` endpoint and returns a normalized report: whether the
  address appears in any known public breach, and if so the list of
  breaches (name, domain, industry, date, records exposed, exposed data
  categories, password-crackability rating) plus an overall risk
  label/score. A "not breached" result only ever comes from XposedOrNot's
  own documented empty shape — never guessed.
- `GET /api/breach-password?prefix=XXXXX` — proxies HIBP's "Pwned
  Passwords" k-anonymity range API. The client computes a SHA-1 hash of the
  password **locally** and sends only its first 5 hex characters as
  `prefix`; this endpoint forwards just that prefix to HIBP and returns the
  full list of matching suffix:count pairs for the client to match locally.
  Neither this proxy nor HIBP ever receives the full hash or the password
  itself — the architecture guarantees that, it is not just a policy.

## Deployment

Deployed as a standalone Vercel project. The API has no runtime npm
 dependencies; it uses Node's built-in `fetch`, `FormData`, `Blob`, crypto,
and networking modules. Run backend tests with `npm test --prefix
backend/becetti-ai` (Node's built-in test runner).

Configure these sensitive Vercel environment variables in Production and
Preview before enabling chat:

- `GEMINI_API_KEY` — server-side Google Gemini credential.
- `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` — shared Upstash
  Redis REST credentials used for atomic, cross-instance rate limiting. The
  URL must use HTTPS. Chat and Gemini health checks fail closed with HTTP 503
  if this shared service is absent or unavailable; there is intentionally no
  per-instance-memory fallback.
- `VIRUSTOTAL_API_KEY` — optional server-managed VirusTotal key used when a
  request does not include a personal key. Alternatively, users can configure
  their own key in the Windows app; it is DPAPI-protected locally and sent
  only as an HTTPS request header, taking precedence only for that request.

Default limits can be adjusted with positive integer environment variables:
`BECETTI_AI_IP_PER_MINUTE_LIMIT` (20),
`BECETTI_AI_IP_PER_DAY_LIMIT` (200),
`BECETTI_AI_GLOBAL_PER_MINUTE_LIMIT` (120), and
`BECETTI_AI_GLOBAL_PER_DAY_LIMIT` (3000). Limits are stored in shared Redis;
keys contain only a SHA-256 digest of the client IP, not the raw address.
Keep the defaults or set lower budgets according to the Gemini account's
quota and expected usage. The global limits are a backstop even if a caller
rotates addresses.

Redeploy through the linked GitHub repository or Vercel dashboard after
configuring the required environment variables.

## Security notes

- This backend never stores chat content or scanned file/URL content.
  Personal VirusTotal keys are accepted only in `x-vt-api-key` headers; they
  are not persisted or logged by application code, and are forwarded to
  VirusTotal only for that request. The desktop client sends them only to an
  HTTPS backend.

- `/api/chat` only accepts `POST` and only forwards `role`/`content` fields,
  after trimming message count and length. A shared atomic Upstash/Redis limiter
  enforces per-IP minute/day and global minute/day budgets before forwarding;
  Redis failure is closed (503), and over-budget requests return 429 with
  `Retry-After`. Configure the required Redis credentials before deployment.
- `/api/vt-file` enforces a hard 3 MB upload cap and only uploads a file when
  the caller has explicitly opted in by sending its content — a hash-only
  check never leaves the device content off the wire beyond the hash itself.
- Uploading an unknown file to VirusTotal shares that file with VirusTotal
  and its security-industry partners, per VirusTotal's own Terms of Service.
  The Windows app is responsible for showing the user a clear warning before
  taking that step; this proxy does not make that decision on the user's
  behalf.
- `/api/breach-password` never sees a full password hash, let alone a
  plaintext password — only a 5-character SHA-1 prefix, by design (the same
  k-anonymity model HIBP itself designed and recommends).
- `/api/breach-email` does not store the email addresses it is asked about;
  each request is a stateless pass-through to XposedOrNot.
- CORS is restricted by `api/_security.js` to the official BECETTI backend/web origins. Native desktop calls without an `Origin` header are intentionally allowed; they are still subject to method and rate-limit checks.
