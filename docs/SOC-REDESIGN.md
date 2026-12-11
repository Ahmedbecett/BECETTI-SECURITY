# BECETTI SECURITY — SOC Redesign & Data-Source Reference (2026-12)

This document maps the reference-design dashboard to its REAL data sources,
documents the threat-intel intermediary (API keys on the server, never in the
Windows app), and lists what still depends on external services. Companion to
`docs/GLOBAL-EVOLUTION.md` (engine inventory).

## Dashboard (reference cards A–F)

| Card | Shows | Real data source | Definitions / honesty |
|---|---|---|---|
| **A. Traffic Overview** | 5 series per period (Hour/Day/Week/Month/Year): scanned/verified, blocked, detections, suspicious, connections. Click a column → period detail. | Real-time YARA guard events, threat-intel lookup history, outbound-radar snapshots accumulated since the page opened | Bandwidth bytes (inbound/outbound): **N/A — no historical byte-counter source** (never invented) |
| **B. Threat Types** | Donut: Critical / High / Medium / Low / Informational with count + share | Same streams | Critical = malicious verdicts + abuse.ch C2 feed matches; High = suspicious verdicts; Medium = YARA guard blocks; Low = other verdicts; Informational = clean verified events |
| **C. Focused View** | Incidents, share, delta vs previous equal-length window, trend, open/resolved | Same streams | Open = detections not auto-quarantined; Resolved = auto-quarantined; delta compares two consecutive equal windows of the same real data |
| **D. World Threat Map** | Interactive world map (zoom/pan/reset/refresh, time/threat/severity filters, country detail strip) | Real Natural Earth 110m outlines (public domain) + live outbound TCP connections geolocated by ipwho.is + abuse.ch C2 feeds | **Geolocation is country-approximate** — an IP never proves a physical location; connections without coordinates are counted and listed, never plotted at invented positions |
| **E. Top Countries** | Flag, country, security events, connections, share, activity bar, severity, trend | ipwho.is GeoIP over real connections; trend compares with the previous real snapshot | Click a row → selects the country on the map |
| **F. Active Devices** | 11-column table (Asset Name → Action), search, severity filter, pagination, multi-select + CSV export, per-row details | This host (SystemInfoService + DNS) + LAN discovery (real ICMP ping sweep + ARP cache + MAC OUI + DNS) | "First detected" is tracked across refreshes (real first observation). Empty table = nothing discovered, not sample data |

The map control (`Views/WorldMapControl`) is shared by the Dashboard, Network
Monitor and Threat Intelligence pages.

## Threat-intel intermediary (VirusTotal-style hash reputation)

The API keys live **only on the server** (secure intermediary). The Windows app
never holds them.

```
Windows app ──(device key)──▶ BECETTI API ──(Auth-Key / x-apikey)─▶ MalwareBazaar / VirusTotal
```

- `POST /api/v1/agent/threat-intel/hash` — body `{ "hash": "<md5|sha1|sha256>" }`;
  returns MalwareBazaar verdict (+ VirusTotal when the server has a key).
- `GET /api/v1/agent/threat-intel/status` — honest provider states
  (`configured` / `not-configured`).
- Server config: `MalwareBazaar:AuthKey` (or env `ABUSECH_API_KEY`),
  `VirusTotal:ApiKey` (or env). Sample downloads are **disabled by design**.
- MalwareBazaar contract: `POST https://mb-api.abuse.ch/api/v1/` form
  `query=get_info&hash=…` + `Auth-Key` header (https://bazaar.abuse.ch/api/).
  Community API is free under abuse.ch fair-use; commercial use may require the
  paid enhanced API — **not enabled without the operator's approval**.
- Verdict states: `known` / `unknown` (**never "clean"**) / `invalid-hash` /
  `not-configured` / `auth-error` / `error`.
- Desktop routing (ThreatIntelLookupService): intermediary-first when enrolled;
  a local VirusTotal key in Settings keeps working (existing behaviour); without
  the intermediary the app explains that the Auth-Key lives on the server.

## Geo honesty (map + radar)

- Provider: ipwho.is (`fields=success,country,country_code,latitude,longitude,connection`).
- Accuracy class stored on every record: `country-approximate`. Source name
  (`ipwho.is`) is shown in the UI next to the confidence.
- The device's own position is the public-IP estimate (`ResolveLocalGeoAsync`) —
  labelled "This device (approximate)".
- No sample coordinates exist anywhere in the map pipeline.

## External-service dependencies

| Feature | Needs | State when missing |
|---|---|---|
| MalwareBazaar lookup | `ABUSECH_API_KEY` on the server (free at auth.abuse.ch) | `not-configured` chip, honest |
| VirusTotal lookup | `VirusTotal:ApiKey` on the server or in Settings | honest "not configured" |
| GeoIP points | Internet access to ipwho.is | connections listed with "no coordinates" |
| LAN devices | ICMP/ARP on the local network | this host only |
| abuse.ch C2 feeds | bundled feed data (ThreatFeedService) | feed matches show 0, honestly |

## Tests

- `tests/Becetti.Security.Api.Tests/MalwareBazaarServiceTests.cs` — 6 cases
  against the published MalwareBazaar contract (stubbed HTTP; Auth-Key header
  asserted; unknown ≠ clean; no key → no request).
- `tests/Becetti.Security.Core.Tests/ThreatIntelProxyTests.cs` — intermediary
  routing, honest unknown, enrollment guidance (no direct service calls).
- `platform/tests/abusech.test.js` — 12 cases for the platform-side client.
