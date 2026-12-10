<div align="center">

# 🛡️ BECETTI SECURITY

### Enterprise-Grade Windows x64 Endpoint Protection, Native YARA v4.6.0 & Global Threat Intelligence Suite

**100% Real Windows APIs · Zero Simulation · Open-Source · 6 Global Languages**

**Current release: `1.3.0.0`** — see [CHANGELOG.md](CHANGELOG.md) for the SOC host,
the 150-engine contract and the authored specification of items 36-75.

[![Official Website](https://img.shields.io/badge/Official_Website-becetti--ai--backend.vercel.app-2563EB?style=for-the-badge&logo=vercel)](https://becetti-ai-backend.vercel.app)
[![GitHub Releases](https://img.shields.io/github/v/release/Ahmedbecett/BECETTI-SECURITY?include_prereleases&style=for-the-badge&color=10B981&label=Windows%20x64%20MSIX)](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases)
[![Build & Test](https://img.shields.io/github/actions/workflow/status/Ahmedbecett/BECETTI-SECURITY/ci.yml?style=for-the-badge&label=CI%20Build%20%26%20MSIX)](https://github.com/Ahmedbecett/BECETTI-SECURITY/actions)
[![Languages](https://img.shields.io/badge/Languages-EN%20%C2%B7%20AR%20%C2%B7%20FR%20%C2%B7%20ES%20%C2%B7%20DE%20%C2%B7%20TR-38BDF8?style=for-the-badge)](src/Becetti.Security.App/Strings)
[![Security Policy](https://img.shields.io/badge/Security-SECURITY.md-F59E0B?style=for-the-badge)](SECURITY.md)

</div>

---

## 🌍 What Makes BECETTI SECURITY Global & Enterprise-Grade?

**BECETTI SECURITY** is a native **WinUI 3 (.NET 8, Windows 10/11 x64)** cybersecurity suite engineered under one unbreakable covenant: **every scan, detection, firewall rule, threat feed indicator, registry audit, and update check is 100% real and verifiable — never simulated.**

### 🔥 Core Global Architecture

| Pillar | Real Capabilities |
| :--- | :--- |
| **🌐 Global Threat Intel & GeoIP Radar** | Live **abuse.ch** feeds (**Feodo Tracker** C2 IPs, **URLhaus** malware domains, **MalwareBazaar** SHA-256 hashes) with offline disk cache, instant IOC lookup, and **Live Outbound GeoIP Radar** (Country / ASN / ISP + 1-Click Windows Firewall App Blocker) |
| **🎯 MITRE ATT&CK Enterprise Framework** | **24 Enterprise ATT&CK techniques** automatically tagged across YARA, Persistence Hunter, Script Auditor, DLL Inspector, Ransomware Canary, ARP Guard, and Threat Feed detections + interactive coverage matrix |
| **🧬 Official Native YARA v4.6.0 Engine** | Bundled official VirusTotal `yara64.exe` / `yarac64.exe` x64, Real-Time Folder Guard (`FileSystemWatcher`), Live Process Memory Scanner, PE Entropy & Authenticode Forensics, **AES-256-GCM Encrypted Quarantine Vault**, and AI YARA Rule Studio |
| **🛡️ Deep EDR & 1-Click Windows Hardening** | Deep Persistence Hunter (Scheduled Tasks, Services, Winlogon, IFEO, AppInit_DLLs), Hosts/DNS Hijack Guard (1-click Cloudflare `1.1.1.2` / Quad9 `9.9.9.9`), Camera & Mic Live Auditor, PowerShell Base64 `-EncodedCommand` Decoder, Phishing & Homograph URL Inspector, SHA-256 File Integrity Monitor (FIM), and 1-Click Hardening Auto-Fix with Restore Point |
| **🔒 Windows Privacy & Anti-Telemetry Hardener** | 6 real, reversible Windows Registry privacy controls (Diagnostic Telemetry, Advertising ID, Tailored Experiences, Windows Error Reporting, Recall/Activity History, Bing Start Search) |
| **🔍 Proactive Defense & Forensics** | Browser Extensions Risk Auditor (Chrome, Edge, Brave, Firefox), Winget Software Patch Manager, Wi-Fi & ARP Spoofing / MITM Guard, Live Process DLL Inspector, DoD 5220.22-M Secure File Shredder, HaveIBeenPwned **k-Anonymity** Password Breach Checker, and 1-Click Forensic Evidence `.ZIP` Bundle |
| **🤖 BECETTI AI Copilot** | **AI Executive Security Briefing** (readable + spoken aloud) directly on the Dashboard + 1-click **"Ask BECETTI AI"** triage on alerts, URLs, extensions, DLLs, and scripts |
| **🌐 6 Global Languages + Onboarding + Auto-Updater** | Instant live switching across **English (`en-US`), العربية RTL (`ar-SA`), Français (`fr-FR`), Español (`es-ES`), Deutsch (`de-DE`), Türkçe (`tr-TR`)**, 3-step First-Run Onboarding Wizard, `Ctrl+K` Command Palette, Windows Hello / PIN Anti-Tamper Lock, System Tray background host, and **GitHub Releases Auto-Updater** |

---

## 📦 Installation (Windows 10 / 11 x64)

### Option 1: Official Signed MSIX Package (Recommended)
1. Open the **[1.3.0.0 release](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases/tag/v1.3.0.0)** (stable tag), the **[official website](https://becetti-ai-backend.vercel.app)**, or **[all releases](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases)**. CI builds are published under per-commit tags (`msix-test-<commit>`); the `v1.3.0.0` release is the reviewed one for this version.
2. Download `BECETTI-SECURITY_1.3.0.3001_x64.msix` and `BecettiTestCert.cer` (needed for this sideload test build — the step-by-step install and the 0x800B010A fix are in that release's `INSTALL.txt`; the certificate's SHA-256 must be `40FC9076...3CA53D`).
3. Launch **BECETTI SECURITY** and complete the 3-step First-Run Setup Wizard.

### Option 2: Winget Manifest Ready
A clean Winget community package manifest template is maintained at [`packaging/winget/Becetti.Security.yaml`](packaging/winget/Becetti.Security.yaml).

### Option 3: Build from Source
Requirements: **Windows 10/11 x64**, **.NET 8 SDK**, **Windows App SDK 1.8**.
```powershell
dotnet restore src/Becetti.Security.App/Becetti.Security.App.csproj
dotnet test tests/Becetti.Security.Core.Tests/Becetti.Security.Core.Tests.csproj -c Release
dotnet build src/Becetti.Security.App/Becetti.Security.App.csproj -c Release -p:Platform=x64
```

---

## 🧪 SOC Engine Host — Eight Real Engines, Verifiable Output

[`soc/`](soc/README.md) is the verification-grade engine host: it **executes**
Microsoft Defender, YARA, ClamAV, Windows Event Log, Sysmon, Sigma, OSQuery and
Zeek against real telemetry and exposes the results through a JSON/SSE API and a
live SOC console (dark enterprise + light mode, electric blue → calm violet,
live charts, health & risk gauges, one console per engine).

```bash
python -m pip install -r soc/requirements.txt
python soc/serve.py --probe                       # honest per-engine availability
python soc/serve.py                               # console on http://localhost:8787
python -m pytest soc/tests -q                     # 53 verification tests
python soc/scripts/catalog_audit.py               # regenerate the 150-engine status matrix
```

| Engine | What actually runs | Example real detection |
| :-- | :-- | :-- |
| Microsoft Defender | `MpCmdRun.exe -Scan -ScanType 3` + `Get-MpThreatDetection` | exit-code contract & detection history |
| YARA | libyara compiling 382 rules from 57 files | `EICAR_Standard_Test_File` |
| ClamAV | `clamscan -d <cvd db>` + `freshclam` state | signature hits with DB path |
| Windows Event Log | `wevtutil` live + binary `.evtx` parsing | 1102 log cleared, 4625 brute force |
| Sysmon | EID 1/3/7/8/10/11/12-14/22/25 analytics | LSASS access mask `0x1010` |
| Sigma | 1,458 SigmaHQ rules via a real Sigma compiler | NTDS.DIT exfil, PsExec service |
| OSQuery | `osqueryi --json` running the baseline pack | credential-dumping command line |
| Zeek | live/captured conn·dns·ssl·notice logs | periodic beacon (CV ≤ 0.22), SMB fan-out |

Engines that cannot execute report `not_installed` with the exact install command
and produce **zero** findings — nothing is ever simulated. Every finding carries
the artifact path + line offset or the command line that produced it.
See [`soc/README.md`](soc/README.md) and [`soc/third-party-notices.md`](soc/third-party-notices.md).

### The 150-engine contract, measured rather than claimed

The engineering specification lists 150 engines across 10 categories. All 150 are
in the catalogue, and every row carries the status the host can actually prove:

| Status | Rows | Meaning |
| :-- | --: | :-- |
| `ok` / `degraded` / `not_installed` | **65** | a real engine executes in this repository (`soc/becetti_soc/hostengines`, 47 engines + the 8 telemetry engines) |
| `in-app` | **34** | implemented in the WinUI app (`src/Becetti.Security.Core/Services`), not run by the SOC host |
| `planned` | **47** | no engine exists yet; such a row can never produce a finding |

94.2 % of the host-engine rows executed during the sweep that generated
[`soc/CATALOG.md`](soc/CATALOG.md); the 4 that did not are Defender (no Windows),
ClamAV (not installed), WFP filters (Windows-only) and the host firewall audit (no
nft/iptables on the box) — each reports its install hint instead of a verdict.
The brief jumped from item 35 straight to item 73, so items 36-75 were never
specified. Those 40 rows now carry a **written specification** —
[`soc/ENGINE-SPEC.md`](soc/ENGINE-SPEC.md), authored in `soc/becetti_soc/spec`:
purpose in English and Arabic, the real data source each engine reads, the
detection rule ids with severity, the acceptance tests, and the limits the engine
admits to. The `reconstructed` flag on those rows is now provenance, not a
placeholder, and `soc/scripts/gen_spec.py` fails the build if the text quotes a
rule id that the named engine does not implement. Item 37 (driver/module
integrity) is no longer prose: it runs as `kernel_integrity` and reads
`/proc/sys/kernel/tainted` and `/sys/module/*/taint`. Nothing in the
matrix is hand-written: `soc/scripts/catalog_audit.py` regenerates it and fails
the build when an invariant breaks (a planned row claiming an engine, a blocked
engine that produced findings, a mismatch between the 150 rows and the registry).

---

## 🗂️ Repository Structure

- `src/Becetti.Security.Core/` — Platform services, YARA orchestration, EDR/Hardening, MITRE ATT&CK, `abuse.ch` Threat Feeds, GeoIP Radar, Privacy Hardener, Auto-Updater, Localization (6 languages)
- `src/Becetti.Security.App/` — WinUI 3 Obsidian Carbon & Cyber Sapphire desktop application + `.resw` catalogs (`en-US`, `ar-SA`, `fr-FR`, `es-ES`, `de-DE`, `tr-TR`)
- `tests/Becetti.Security.Core.Tests/` — Comprehensive xUnit test suite covering Core engines, EDR, Hardening, Forensics, Localization parity, and Global Wave services
- `backend/becetti-ai/` — Vercel-hosted BECETTI AI backend proxy + Official 6-language Global Website (`https://becetti-ai-backend.vercel.app`)
- `packaging/winget/` — Official Winget package manifest
- `soc/` — Real-engine SOC host (Python, stdlib control plane) + live console, 47 catalogue host engines, the 150-engine status matrix ([`soc/CATALOG.md`](soc/CATALOG.md)), the authored specification for items 36-75 ([`soc/ENGINE-SPEC.md`](soc/ENGINE-SPEC.md)), real SigmaHQ/YARA/CVE feeds, captured telemetry corpus and 71 verification tests
- `CHANGELOG.md` — release history; `scripts/check-version.py` — fails the build if the published version drifts

---

## 🔐 Responsible Security Disclosure

Please review [`SECURITY.md`](SECURITY.md) for vulnerability reporting guidelines, cryptographic standards, and our zero-simulation verification policy.
