<div align="center">
  <img src="docs/images/becetti-security.png" alt="BECETTI SECURITY app icon" width="180" />
  <h1>BECETTI SECURITY</h1>
  <p><strong>Your Windows security, privacy, and system-health center.</strong></p>
  <p>A native WinUI 3 desktop application that brings Microsoft Defender, local security tools, system diagnostics, and optional cloud intelligence together in one place.</p>
  <p><a href="https://apps.microsoft.com/detail/9P5MJPPS8K3J"><strong>Download BECETTI SECURITY from the Microsoft Store</strong></a></p>
  <p>👆👆👆</p>

  [![Official Website](https://img.shields.io/badge/Official_Website-becetti--ai--backend.vercel.app-2563EB?style=for-the-badge&logo=vercel)](https://becetti-ai-backend.vercel.app)
  [![GitHub Releases](https://img.shields.io/github/v/release/Ahmedbecett/BECETTI-SECURITY?include_prereleases&style=for-the-badge&color=10B981&label=GitHub%20Releases)](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases)
  [![Build & Test](https://img.shields.io/github/actions/workflow/status/Ahmedbecett/BECETTI-SECURITY/ci.yml?style=for-the-badge&label=CI%20Build%20%26%20Test)](https://github.com/Ahmedbecett/BECETTI-SECURITY/actions)
  [![Languages](https://img.shields.io/badge/Languages-EN%20%C2%B7%20AR%20%C2%B7%20FR%20%C2%B7%20ES%20%C2%B7%20DE%20%C2%B7%20TR-38BDF8?style=for-the-badge)](src/Becetti.Security.App/Strings)
  [![Security Policy](https://img.shields.io/badge/Security-Policy-F59E0B?style=for-the-badge)](SECURITY.md)
</div>

---

## About the application

**BECETTI SECURITY** is a Windows security and maintenance suite built with **WinUI 3 and .NET 8**. It provides a single dashboard for checking device protection and accessing security, privacy, network, and system-management tools. The app integrates with **Microsoft Defender and Windows security features**, and also includes local YARA-based scanning and optional integrations for additional engines and cloud threat-intelligence services.

The goal is to make useful Windows security information easier to understand and act on. Defender status and scan results come from Windows; local scanners report their own results; and optional online lookups depend on an internet connection and the relevant service configuration. When information or a provider is unavailable, the app should report that state rather than present it as a successful check.

> BECETTI SECURITY complements Microsoft Defender; it does not replace Windows Security or guarantee that a device is free of threats. Some system-level actions require administrator approval.

## Features

### Protection, scanning, and response
- **Security dashboard** — a central view of Defender, firewall, device, and security status.
- **Smart scans** — start supported Quick, Full, and Custom scans with Microsoft Defender and review the results reported by the Windows security engine.
- **Protection controls** — inspect real-time protection and security-intelligence status, request supported updates, and manage Defender detections where Windows permissions allow.
- **Local YARA scanning** — scan files and folders with the native YARA engine and bundled rule sets; optional real-time folder monitoring is available through the YARA tools.
- **Multi-engine tools** — view and use supported scanner integrations, including ClamAV and YARA-X when their required binaries are available.
- **Threat handling** — review alerts and findings, use supported quarantine/remediation workflows, and keep a local history of security activity.

### Threat intelligence and incident investigation
- **Public threat feeds** — synchronize indicators from abuse.ch sources such as Feodo Tracker, URLhaus, and MalwareBazaar, with local caching for later use.
- **Reputation checks** — investigate supported IP addresses, URLs, domains, hosting, and network indicators through the available intelligence integrations.
- **Threat analysis** — use configured VirusTotal-backed services and other optional providers for supported lookups. Provider availability and rate limits can affect results.
- **EDR and system inspection** — examine processes, loaded DLLs, startup entries, scheduled tasks, services, scripts, security events, and other persistence or configuration indicators.
- **Incident response** — use available ransomware safeguards, file-integrity checks, Windows Firewall controls, evidence collection, and security reports to help investigate and respond to findings.
- **MITRE ATT&CK context** — map supported findings to relevant techniques to make investigation and reporting easier.

### Network, privacy, identity, and device health
- **Network protection** — inspect active connections, DNS and network configuration, Wi-Fi security, and supported ARP or spoofing indicators; use available per-app firewall and outbound-connection tools.
- **Privacy and browser security** — review supported Windows privacy settings, browser extensions, hosts/DNS configuration, and other security recommendations.
- **Identity and account checks** — access supported data-breach, password, and reputation checks, plus parental-control tools.
- **Device utilities** — review PC health, startup programs, installed software, drivers, and vulnerability information; schedule scans and use the available backup-advice tools.
- **Secure file tools** — use the secure vault and file-shredding features where supported by the current Windows environment.

### AI assistance and usability
- **BECETTI AI** — optional AI chat, alert triage, and security briefings through the configured BECETTI service.
- **Reports and history** — review locally stored security events and create supported security or incident reports.
- **Six interface languages** — English, Arabic (right-to-left), French, Spanish, German, and Turkish.
- **Windows desktop features** — includes onboarding, keyboard navigation and command access, background/system-tray support, and app-lock options.

Feature availability can depend on Windows edition and configuration, administrator permissions, installed scanner binaries, network access, and external service configuration. The interface reports service or permission limitations when they prevent an operation from completing.

## Privacy and honest results

Many checks run locally using Microsoft Defender, Windows APIs, or local scanning engines. Some intelligence, breach-check, and AI features contact online services. When you choose an online analysis, the data needed for that feature—such as a URL, IP address, file hash, or content you submit—may be sent to the configured provider. Review the [privacy policy](store/privacy-policy.md) and the provider's terms before using cloud analysis features.

The app is designed to distinguish a verified result from an unavailable or unconfigured service. Online intelligence complements local protection; it is not a substitute for Microsoft Defender, operating-system updates, or safe computing practices.

## Download

**[Get BECETTI SECURITY from the Microsoft Store](https://apps.microsoft.com/detail/9P5MJPPS8K3J)**

You can also browse [GitHub releases](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases) and the [source code](https://github.com/Ahmedbecett/BECETTI-SECURITY).

## System requirements

- Windows 10 version 1809 or later, or Windows 11.
- The published MSIX package targets Windows desktop on **x64**.
- Microsoft Defender is recommended for the Defender-based protection and scan features.
- An internet connection is needed for online feeds and optional cloud features.
- Administrator approval may be required for protection changes, remediation, firewall rules, and other system-wide actions.

## Build and test from source

Build on a Windows development machine with the **.NET 8 SDK** and the Windows/WinUI build prerequisites used by the project (**Windows App SDK 1.8**).

```powershell
# From the repository root
./scripts/build-yara-win64.ps1
dotnet restore Becetti.Security.sln
dotnet test Becetti.Security.sln -c Release
dotnet build src/Becetti.Security.App/Becetti.Security.App.csproj -c Release -p:Platform=x64
```

The YARA build step prepares the native Windows x64 scanner used by the application. Some cloud-backed functionality also requires the separately configured BECETTI API services.

## Repository layout

| Path | Purpose |
| :--- | :--- |
| `src/Becetti.Security.App/` | WinUI 3 desktop application, views, view models, assets, and six language catalogs. |
| `src/Becetti.Security.Core/` | Security, Windows integration, threat-intelligence, privacy, and system-management services. |
| `src/Becetti.Security.Api/` | ASP.NET Core API for account, device, reputation, and update endpoints. |
| `backend/becetti-ai/` | Serverless BECETTI AI and related backend endpoints. |
| `tests/` | Core and API automated tests. |
| `packaging/` and `scripts/` | Store/MSIX packaging, build, and validation tooling. |
| `docs/` and `store/` | Architecture, API, testing, privacy, and Microsoft Store documentation. |

## Security reporting and license

Please read [`SECURITY.md`](SECURITY.md) for responsible vulnerability disclosure instructions. See [`LICENSE`](LICENSE) and [`THIRD-PARTY-LICENSES/`](THIRD-PARTY-LICENSES/) for license information.
