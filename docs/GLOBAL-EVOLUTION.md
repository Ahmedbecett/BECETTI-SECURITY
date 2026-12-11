# BECETTI SECURITY — Global Cybersecurity Evolution: engine & analytics map

This document maps the 15 domains of the global-evolution plan onto the
**real** engines, services and dashboards that implement them. Nothing here is
a promise: every "implemented" claim is backed by a registered engine or a
platform service with tests. Domains that need an external feed say so
honestly and show their connection state in the UI instead of fabricating data.

## Engine inventory (real, registered, tested)

| Layer | Engines |
|---|---|
| Core analysis (8) | `yara` (382 rules), `sigma` (1,458 SigmaHQ rules), `eventlog`, `sysmon`, `osquery`, `zeek`, `defender`, `clamav` |
| Host — malware | `canary_guard`, `persistence_hunter`, `file_integrity`, `entropy_packer`, `script_auditor`, `webshell_hunter`, `rootkit_scan`, `exfil_watcher` |
| Host — network | `socket_inventory`, `arp_guard`, `dns_guard`, `firewall_audit`, `wfp_filter`, `tls_audit`, `port_scan` |
| Host — hardening | `kernel_hardening`, `mount_audit`, `suid_audit`, `ssh_hardening`, `pam_policy`, `account_audit`, `log_health` |
| Host — ops/privacy | `disk_health`, `package_inventory`, `vuln_match`, `pii_scan`, `resource_abuse` |
| Host — product | `score_engine`, `report_engine`, `detection_gap`, `case_management`, `scheduler`, … |
| **New (this phase)** | `email_security`, `web_guard`, `macro_scanner` (catalogue row 8: planned → host), `behavioral_ai` |

## The 15 domains

| # | Domain | Real implementation | Analytics dashboard |
|---|---|---|---|
| 1 | AI Cybersecurity Engine | `behavioral_ai` (robust z-score anomaly detection, MITRE-ordered correlation stories, false-positive damping, plain-language explanations, real response recommendations), `score_engine`, `detection_gap`, XDR correlations | `eng-ai` |
| 2 | Advanced Malware Protection | YARA + Defender + ClamAV + `macro_scanner` (real OOXML/VBA inspection) + `webshell_hunter` + `entropy_packer` + quarantine responses | `eng-malware` |
| 3 | Real-Time Protection | `sysmon`/`eventlog`/`sigma` live ingestion + `file_integrity` + `canary_guard` + live console stream | `eng-realtime` |
| 4 | Advanced Firewall Center | `firewall_audit` + `wfp_filter` (real Windows Firewall/WFP policy auditing) + response `block_ip` | `eng-firewall` |
| 5 | Network Security Center | `socket_inventory`, `arp_guard`, `dns_guard`, `tls_audit`, `port_scan`, Zeek, XDR network events | `eng-network` + Network Security Center console |
| 6 | Anti-Ransomware Protection | `canary_guard`, `entropy_packer`, `file_integrity`, isolate/kill responses | `eng-ransomware` |
| 7 | Vulnerability Management | `vuln_match`, `package_inventory`, `dependency_audit`, CVE patch catalogue (EPxRT-labelled) | `eng-vuln` |
| 8 | Privacy & Identity | `pii_scan`, `account_audit`, `pam_policy`, audit trail, AI-DLP events | `eng-privacy` |
| 9 | Web Protection | **`web_guard`** (homograph/punycode, brand-lure subdomains, obfuscation, double extensions, DGA-like entropy) + `dns_guard` + `tls_audit` | `eng-web` |
| 10 | Threat Intelligence | intel feeds/indicators/matches, Sigma/YARA rule sets, `detection_gap` | `eng-intel` |
| 11 | Digital Forensics | `case_management`, `file_integrity`, `report_engine`, audit timeline, evidence hashing | `eng-forensics` |
| 12 | Incident Response | incidents + playbooks + `case_management` + `scheduler` + response actions | `eng-incident` |
| 13 | Email Security | **`email_security`** (SPF/DKIM/DMARC result evaluation, spoofing/reply-to hijack, lure language, URL analysis, attachment hashing + YARA + macro scan) | `eng-email` |
| 14 | System Security | hardening suite (`kernel_hardening`, `mount_audit`, `suid_audit`, `ssh_hardening`, `log_health`) + platform services | `eng-system` |
| 15 | Enterprise Security | multi-tenant control plane, RBAC (55 permissions), partner accounts, audit trail, plans/billing tables | `eng-enterprise` |

## Honest external dependencies (no paid service is contacted)

| Capability | State shown in the UI | What it needs |
|---|---|---|
| Security-awareness categories (Link Clicked / Employee Compromised) | `not-connected` | awareness-platform integration |
| Cloud misconfiguration categories | `inventory-only` | AWS/Azure/GCP connector |
| GeoIP / ASN / VPN enrichment | estimated / resolver-optional | `GEO_RESOLVER_URL` (self-hosted) |
| Live Defender / ClamAV verdicts | `not_installed` when absent | engine installed on the endpoint |
| Mail-gateway feeds (M365/Google) | not assumed | gateway API (operator choice, cost disclosed before enabling) |

## MalwareBazaar hash reputation (added 2026-12-11 — real integration)

A VirusTotal-style file-hash lookup against the **real MalwareBazaar Community API** (abuse.ch):
enter an MD5/SHA-1/SHA-256 → family signature, tags, delivery method, first/last seen, ClamAV
verdicts and vendor-intel partners — or an honest "unknown".

- **Where**: hash-reputation card in the Threat-intelligence dashboard, `GET /api/v1/intel/malwarebazaar/:hash`,
  `GET /api/v1/intel/malwarebazaar/status`, `POST /api/v1/intel/malwarebazaar/link` (intel:read / intel:write).
- **Contract**: `POST https://mb-api.abuse.ch/api/v1/` form `query=get_info&hash=…` with the `Auth-Key`
  header, exactly as published at https://bazaar.abuse.ch/api/.
- **Honesty**: "unknown" is never reported as "clean"; the status chip reads `not-configured` until
  `ABUSECH_API_KEY` is set (free key at https://auth.abuse.ch/); results are cached 24h in
  `enrichment_cache` to respect abuse.ch fair-use; sample downloads are disabled by design; commercial
  use may require the paid enhanced API — NOT enabled (no paid service without approval).
- **Local linking**: a confirmed hash can be inserted into `intel_indicators` (source `malwarebazaar`)
  so local detections can match it.
- **Tests**: `platform/tests/abusech.test.js` (12 cases) against the published response shapes.

## Verification

- `soc/`: **126/126 tests** (18 new for email/web/macro/behavioural engines).
- `platform/`: **371/371 tests** (analytics contract + 12 MalwareBazaar integration tests), 407 SQL statements planned / 0 failed, 55/55 permissions.
- Catalogue contract preserved: 150 rows, 10 categories × 15; row 8 (`MacroDocScannerEngine`) upgraded from `planned` to a real registered engine.
