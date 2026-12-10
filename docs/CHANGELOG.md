# BECETTI SECURITY — Changelog

## 1.3.0 — Privacy Score + Breach Watchlist (growth release)

Two user-facing features from the post-1.2.0 product roadmap: a shareable
privacy score and continuous email breach monitoring.

### Privacy score (Privacy page)
- New `PrivacyScoreCalculator` — a pure, unit-tested 0–100 privacy-posture
  score computed only from signals the page actually measured (device
  permission states, UAC, real-time protection, firewall per profile).
  Unknown signals are never penalised; penalties are documented constants
  (permissions 3/each capped at 18, UAC 20, RTP 15, firewall 10) with exact
  A–F grade boundaries.
- The Privacy page now runs its checks on arrival and shows the score with a
  grade and a short explanation of what was measured.
- **Share score card**: renders the score as a standalone PNG card
  (640 px, dark card with accent border), saves it to the user's Pictures
  folder and places the file on the clipboard for sharing anywhere. The card
  is rendered behind the live page content so there is no visible flicker.

### Data Breach watchlist (Data Breach Monitor page)
- New `BreachWatchService`: up to 20 watched email addresses persisted in
  local settings (`AppSettings.BreachWatchlist`) — never uploaded anywhere
  except as the checks the user asked for.
- Watched emails are re-checked **at every app start** (bounded well inside
  the backend's per-minute rate limit) and on demand via "Check all now".
- New breaches (clean on the previous check, breached now) are counted per
  sweep and raise a single critical Windows notification per sweep; every
  check is appended to the local breach-check audit history like a manual
  check.
- Email validation/normalisation, duplicate rejection and the cap are
  enforced in Core and covered by tests (no HTTP, no disk).

### Tests & localisation
- New `PrivacyScoreCalculatorTests` (penalties, caps, clamping, exact grade
  boundaries) and `BreachWatchServiceTests` (normalisation, dedupe, cap,
  sweep counting, error paths, audit history) — all with in-memory fakes.
- 7 new UI strings × 6 languages (424 → 431 keys per language, full parity
  preserved for en/ar/fr/es/de/tr).

## 1.2.0 — Comprehensive hardening release

Supersedes the published `BECETTI-SECURITY_1.0.1.0_x64` build. Every item
below corresponds to a finding from the full repository audit of
2026-12-08.

### Update integrity (new)
- CI now publishes a `.msix.sha256` sidecar next to every MSIX release asset.
- The in-app auto-updater downloads the sidecar first, verifies the MSIX's
  SHA-256 against it, and **deletes + refuses** the file on any mismatch
  (`HASH_MISMATCH`) — a truncated or tampered download never reaches the
  Windows installer. Releases without a sidecar fall back to the previous
  "open the official release page in the browser" behaviour.
- Downloads are restricted to official `https://github.com/.../releases/download/`
  URLs (fails closed otherwise).

### BECETTI AI backend (Vercel) — abuse protection
- **Per-IP rate limiting on every route** (previously none):
  chat 15/min, vt-file 10/min, vt-url 20/min, vt-analysis 30/min,
  abuseipdb 30/min, breach-email 30/min, breach-password 30/min,
  health probes 60/min — all tunable via `RATE_LIMIT_<BUCKET>` env vars.
- **CORS origin allowlist replaces `Access-Control-Allow-Origin: *`**
  (previously any website could spend the Gemini/VT/AbuseIPDB quota from a
  browser). Cross-origin browser calls from unlisted origins now get 403;
  the desktop app (no Origin header) and the official website are unaffected.
  Extra origins: `ALLOWED_ORIGINS` env var (comma-separated).

### API (ASP.NET Core)
- Forwarded-header trust is now explicit: only loopback proxies by default,
  with `ForwardedHeaders:KnownProxies` / `KnownNetworks` configuration for
  real reverse proxies — a directly exposed instance can no longer have its
  IP rate limiting bypassed via a spoofed `X-Forwarded-For`.

### Local execution hardening
- New `SafePowerShell` helper: SIEM, Process Tree Hunter, DNS/App Auditor and
  the Script Auditor now run PowerShell via `-EncodedCommand`
  (UTF-16LE → base64) instead of hand-built `-Command "..."` strings —
  no quoting/escaping surface, fixed timeouts, runaway processes killed.
- UI paths that used to swallow exceptions silently (`MainWindow`,
  system tray, onboarding, report openers) now record them through
  `App.LogSwallowed` (debug output + local security history).

### Supply chain
- Trusted YARA rule repository URLs pinned from the moving `master` branch to
  specific upstream commits (`Neo23x0/signature-base@06a9af77`,
  `Yara-Rules/rules@0f935701`).
- `build-yara-win64.ps1` no longer fetches the moving `nuget.exe` "latest"
  URL: it pins `v6.11.1` and refuses the binary unless its Authenticode
  signature is Valid and Microsoft-issued; failure falls back to the official
  VirusTotal release download (CI-safe).

### Versioning & CI
- `Directory.Build.props`, `Package.appxmanifest` and all client-facing
  version strings bumped to **1.2.0** (manifest base `1.2.0.0`). The base
  had to outrank the pre-existing `1.1.0.1591` sideload build still listed
  on GitHub Releases — the in-app updater and the official website both pick
  the numerically highest MSIX, so anything ≤ 1.1.0.x would never be offered.
- The CI version-stamping step now reads the X.Y.Z base from the manifest
  instead of hardcoding `1.0.0` — future bumps only touch the manifest.
- Release notes and `INSTALL.txt` now include the MSIX SHA-256 digest.

### Documentation
- `docs/ARCHITECTURE.md` rewritten to match the real product (47 pages,
  6 languages, native YARA engine, backend hardening) — the previous version
  described the early ten-page v1 and was misleading.

### Tests
- New `SafePowerShellTests` (real `powershell.exe` on the Windows CI runner):
  script execution, quote/brace/dollar preservation, invalid-script contract,
  timeout kill, null/whitespace input.
- New updater tests: `.msix.sha256` sidecar discovery, sha256sum-format
  digest parsing (incl. CRLF/comments), fail-closed on invalid digests,
  empty sidecar URL for releases published without one.
