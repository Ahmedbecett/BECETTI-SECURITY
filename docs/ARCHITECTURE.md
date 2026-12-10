# BECETTI SECURITY — Architecture

## Overview

BECETTI SECURITY is a Windows security suite built on **Microsoft Defender**
(the supported Windows security engine), an **official native YARA v4.6.0
engine** (VirusTotal `yara64.exe` / `yarac64.exe`), and an optional **BECETTI
cloud API**. The product rule is *zero simulation*: every detection, firewall
rule, registry state, threat-feed match, and update check comes from a real
Windows API, a real local process, or a real HTTPS response — never a
fabricated value.

```
┌──────────────────────────────────────┐      HTTPS (JWT)      ┌───────────────────────────────┐
│  BECETTI SECURITY (WinUI 3)          │ ────────────────────▶ │  BECETTI SECURITY API         │
│  src/Becetti.Security.App            │                       │  src/Becetti.Security.Api     │
│  47 pages · 6 languages · MVVM       │ ◀──────────────────── │  ASP.NET Core 8 + PostgreSQL  │
│  src/Becetti.Security.Core           │                       └───────────────────────────────┘
│  100+ platform services (net8.0)     │
└──────┬───────────────┬───────────────┘              ┌───────────────────────────────┐
       │               │                              │  BECETTI AI backend (Vercel)  │
       ▼               ▼                              │  backend/becetti-ai/api       │
┌─────────────────┐ ┌──────────────────────┐          │  Gemini / VirusTotal / HIBP / │
│ Microsoft       │ │ Native YARA x64      │          │  AbuseIPDB proxies — keys     │
│ Defender +      │ │ yara64.exe/yarac64   │          │  live only as env vars, with  │
│ Windows APIs    │ │ + 43 bundled rules   │          │  origin allowlist + rate      │
│ (MpCmdRun,      │ │ + pinned trusted     │          │  limits per IP                │
│ PowerShell,     │ │   rule repositories  │          └───────────────────────────────┘
│ Firewall, WMI)  │ │ + AES-256-GCM        │
└─────────────────┘ │   quarantine vault   │
                    └──────────────────────┘
```

## Components

### Becetti.Security.Core (`net8.0`, shared by App/Api/Tests)
- `YaraEngineService` — managed execution of the official YARA x64 binaries:
  every rule validated with `yarac64` before loading, compiled into namespaced
  `.yarc` bundles, invalid rules isolated, process execution via
  `ArgumentList` with per-stage timeouts. Trusted rule repositories are
  **pinned to specific upstream commits** (not moving branches).
- `SafePowerShell` — all dynamic PowerShell entry points run through
  `-EncodedCommand` (UTF-16LE → base64), eliminating hand-built
  `-Command "..."` quoting entirely; fixed timeouts kill runaway scripts.
- `DefenderService` — genuine Defender integration via PowerShell cmdlets and
  `MpCmdRun.exe`; JSON parsing factored into pure, unit-tested methods.
- `QuarantineService` / `SecureVaultService` / `VaultProService` — real
  AES-256-GCM encryption (random 96-bit nonce, 128-bit tag), master keys
  wrapped with Windows DPAPI (CurrentUser), SHA-256 verification on restore,
  zero-overwrite on permanent deletion.
- `AppUpdaterService` — GitHub Releases update channel that picks the
  numerically newest MSIX, downloads it **only from official
  `github.com/.../releases/download/` URLs**, and verifies the file against
  the published `.msix.sha256` sidecar before Windows ever sees it
  (mismatch ⇒ file deleted, `HASH_MISMATCH`).
- `CloudService` — HTTPS REST client with JWT session handling, honest
  `NOT_CONFIGURED` / `OFFLINE` / `RATE_LIMITED` failures.
- `SettingsService` / `TokenStore` — JSON settings under
  `%LocalAppData%\BecettiSecurity`; tokens protected with DPAPI (CurrentUser).
- `LocalizationService` — 6 languages (`en-US`, `ar-SA` RTL, `fr-FR`,
  `es-ES`, `de-DE`, `tr-TR`), 424 keys with exact parity across catalogs,
  live switching without restart.
- `EventLogService` — append-only local history of real events only.

### Becetti.Security.App (`net8.0-windows10.0.19041.0`, min 17763)
WinUI 3 desktop shell: **47 pages** (Dashboard, Smart Scan, YARA Engine,
EDR & Hardening, Global Intel & Radar, SOC/SIEM Operations, Infrastructure &
Vault, Proactive Defense, Emergency Center, Privacy, Network, Updates,
Settings, About, …) each backed by a ViewModel that calls Core services.
Wired through a single DI container in `App.xaml.cs`. Extras: system-tray
host, `Ctrl+K` command palette, 3-step onboarding, Windows Hello app lock,
speech/sound services. No dead buttons: every control invokes a real
operation and surfaces its real result or error. UI exceptions are recorded
via `App.LogSwallowed` instead of vanishing silently.

### Becetti.Security.Api (`ASP.NET Core 8`)
- JWT auth (register/login/refresh/logout/me), BCrypt (work factor 12),
  SHA-256-hashed rotating refresh tokens, audit log per auth event.
- File-reputation endpoint: BECETTI DB cache → VirusTotal (when configured) →
  honest `unknown / no-provider-configured`.
- Rate limiting keyed by client IP (auth 10/min, API 120/min). Forwarded
  headers are trusted **only from explicitly configured proxies**
  (`ForwardedHeaders:KnownProxies` / `KnownNetworks`), so a direct client
  cannot spoof `X-Forwarded-For` to escape the rate limiter.
- EF Core migrations for PostgreSQL (verified against a real postgres:16
  service in CI), admin seeding from environment variables only.

### backend/becetti-ai (Vercel serverless, Node)
Auditable server-side proxies so no provider key ever ships in the app:
Gemini chat, VirusTotal file/URL/analysis, AbuseIPDB, HIBP k-Anonymity
password range (5-hex prefix only) and XposedOrNot email breach lookups.
Shared `_security.js` guard on every route:
- **Origin allowlist** (default: the official website; configurable via
  `ALLOWED_ORIGINS`) — cross-origin browser calls from anywhere else get 403,
  and `Access-Control-Allow-Origin: *` is never emitted.
- **Per-IP fixed-window rate limiting** per bucket (chat 15/min,
  vt-file 10/min, … tunable via `RATE_LIMIT_<BUCKET>` env vars).

## Security design
- No secrets in the client: JWT signing key, DB credentials, VirusTotal,
  AbuseIPDB and Gemini keys live only in server-side environment variables.
- TLS verification is never disabled, in the app or the API.
- Update integrity: official HTTPS GitHub URLs only + SHA-256 sidecar
  verification + Store-policy 10.2.5 gate (packaged builds never receive a
  direct download link).
- Supply chain: YARA rule downloads pinned to upstream commits; `nuget.exe`
  fetched from a versioned URL and rejected unless Authenticode-valid
  (Microsoft-signed); official YARA binaries built from a pinned tag with
  hashes recorded in `yara-build-info.json`.
- Least privilege: elevation is requested only for operations that need it
  (signature updates, real-time toggle, threat removal) and failures shown.
- Telemetry is opt-in and off by default.
- Reversible hardening/privacy controls with verification and optional
  System Restore Point.

## What is NOT in v1.x
- No VPN, no firewall replacement, no web-protection engine.
- No BECETTI-branded antivirus engine: signature scanning is Defender's,
  plus the local open-source YARA engine for custom detection.
- No cloud account is required to use local features.
