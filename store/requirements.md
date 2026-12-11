# BECETTI SECURITY — Minimum Requirements (Store listing)

- OS: Windows 10 version 1809 (build 17763) or later, Windows 11
- Architecture: x64 (x86 and ARM64 builds produced by the same pipeline)
- Microsoft Defender: installed (default on Windows 10/11)
- Internet: required for cloud features and signature updates; local
  features work offline
- Disk: ~150 MB installed
- Display: any resolution; layout is responsive

## Permissions / capabilities
- `runFullTrust` (desktop bridge) — required for Defender integration
  (MpCmdRun + Defender cmdlets). Declared in the manifest.
- `internetClient` — cloud API communication over HTTPS.

## Data safety (Store declaration summary)

This summary matches `privacy-policy.html` (published at
<https://ahmedbecett.github.io/BECETTI-SECURITY/privacy-policy.html>).

- No telemetry. The Settings telemetry toggle is off by default and, in this
  version, enabling it transmits nothing - the app contains no telemetry upload.
- No personal data collected without an account; account data (email, password
  hashed server-side) only when the user signs in to a server address they
  configured. The app ships with no cloud server address configured.
- Reputation checks send a file hash by default. File content is uploaded only
  after the user explicitly confirms a VirusTotal upload, and only up to 3 MB.
- Two network features are fixed-endpoint and used only when the user acts:
  the BECETTI AI relay (AI assistant, VirusTotal lookups, breach email and IP
  reputation checks) and the Pwned Passwords range API (5-character SHA-1
  prefix only).
- Everything else - Defender integration, YARA scanning, local SIEM, clipboard
  guard, canary files, reports, quarantine and vault - is local.
- No advertising, no analytics SDK, no advertising identifier.
