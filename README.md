# BECETTI SECURITY

**A Windows security dashboard with endpoint monitoring, threat investigation, and an enterprise management platform.**

BECETTI SECURITY brings Windows security information, threat-analysis tools, and operational controls together in one application. The Windows desktop app uses Microsoft Defender and other Windows capabilities where available; the separately deployed management platform adds fleet visibility, policies, alerts, and administration for organizations and managed service providers (MSPs).

## Download from Microsoft Store

[Get BECETTI SECURITY from Microsoft Store](https://apps.microsoft.com/detail/9P5MJPPS8K3J)

👆👆👆

The Store listing is the source for the version currently published by Microsoft. Features described below also include work on the development branch; they are not necessarily present in the Store version until a new package is submitted and published. Availability may depend on Windows configuration, permissions, network access, and connected services.

## Windows desktop protection

The Windows x64 application provides a central place to inspect and manage security tools:

- **Security dashboard:** view Windows antivirus, firewall, real-time protection, security intelligence, and device status.
- **Microsoft Defender integration:** start quick, full, and custom scans, review detections, and manage supported protection and update actions. BECETTI SECURITY works with Microsoft Defender; it does not replace it with a separate antivirus engine.
- **YARA scanning:** use the native YARA engine and rule sets for file and process investigation, folder monitoring, and suspicious-pattern detection.
- **Threat intelligence:** review indicators from supported feeds, including abuse.ch sources, and investigate IP addresses, domains, and file hashes when the relevant services are available.
- **Threat investigation:** explore persistence locations, running processes and DLLs, scripts, browser extensions, hosts and DNS settings, network activity, and other Windows security signals.
- **Privacy and hardening:** review selected Windows privacy settings and security recommendations, with supported reversible controls and elevation-aware operations.
- **Updates and software inventory:** review installed software and available updates using supported package-manager integrations; application updates and Defender signature updates are distinct.
- **Additional tools:** file integrity monitoring, quarantine and forensic evidence tools, password-breach checking, and optional AI-assisted investigation when configured.
- **Accessibility and language:** English, Arabic, French, Spanish, German, and Turkish resources, including right-to-left support for Arabic.

| Pillar | Real Capabilities |
| :--- | :--- |
| **🌐 Global Threat Intel & GeoIP Radar** | Live **abuse.ch** feeds (**Feodo Tracker** C2 IPs, **URLhaus** malware domains, **MalwareBazaar** SHA-256 hashes) with offline disk cache, instant IOC lookup, and **Live Outbound GeoIP Radar** (Country / ASN / ISP + 1-Click Windows Firewall App Blocker) |
| **🎯 MITRE ATT&CK Enterprise Framework** | **24 Enterprise ATT&CK techniques** automatically tagged across YARA, Persistence Hunter, Script Auditor, DLL Inspector, Ransomware Canary, ARP Guard, and Threat Feed detections + interactive coverage matrix |
| **🧬 Official Native YARA v4.6.0 Engine** | Bundled official VirusTotal `yara64.exe` / `yarac64.exe` x64, Real-Time Folder Guard (`FileSystemWatcher`), Live Process Memory Scanner, PE Entropy & Authenticode Forensics, **AES-256-GCM Encrypted Quarantine Vault**, and AI YARA Rule Studio |
| **🛡️ Deep EDR & 1-Click Windows Hardening** | Deep Persistence Hunter (Scheduled Tasks, Services, Winlogon, IFEO, AppInit_DLLs), Hosts/DNS Hijack Guard (1-click Cloudflare `1.1.1.2` / Quad9 `9.9.9.9`), Camera & Mic Live Auditor, PowerShell Base64 `-EncodedCommand` Decoder, Phishing & Homograph URL Inspector, SHA-256 File Integrity Monitor (FIM), and 1-Click Hardening Auto-Fix with Restore Point |
| **🔒 Windows Privacy & Anti-Telemetry Hardener** | 6 real, reversible Windows Registry privacy controls (Diagnostic Telemetry, Advertising ID, Tailored Experiences, Windows Error Reporting, Recall/Activity History, Bing Start Search) |
| **🔍 Proactive Defense & Forensics** | Browser Extensions Risk Auditor (Chrome, Edge, Brave, Firefox), Winget Software Patch Manager, Wi-Fi & ARP Spoofing / MITM Guard, Live Process DLL Inspector, DoD 5220.22-M Secure File Shredder, HaveIBeenPwned **k-Anonymity** Password Breach Checker, and 1-Click Forensic Evidence `.ZIP` Bundle |
| **🤖 BECETTI AI Copilot** | **AI Executive Security Briefing** (readable + spoken aloud) directly on the Dashboard + 1-click **"Ask BECETTI AI"** triage on alerts, URLs, extensions, DLLs, and scripts |
| **🧭 SOC Operations & Enterprise Lab (1.3.0.0)** | Embedded **PowerShell / CMD Terminal**, **Enterprise Threat Lab** (Windows Sandbox launch, AMSI live scan, unbacked-memory hunter, process threat watcher, SIEM/Syslog export), **SOC Analytics** 5-module telemetry dashboards, **Incident Correlation / Attack Story** timeline (SOAR-lite), **Anti-Infostealer Shield**, and live **VirusTotal / MalwareBazaar SHA-256 Lookup** |
| **🌐 6 Global Languages + Onboarding + Auto-Updater** | Instant live switching across **English (`en-US`), العربية RTL (`ar-SA`), Français (`fr-FR`), Español (`es-ES`), Deutsch (`de-DE`), Türkçe (`tr-TR`)**, 3-step First-Run Onboarding Wizard, `Ctrl+K` Command Palette, Windows Hello / PIN Anti-Tamper Lock, System Tray background host, and **GitHub Releases Auto-Updater** |

Some actions require administrator privileges or supported Windows components. Security findings reflect the data available to the application; a clean result is not a guarantee that a device is secure.

## Enterprise and MSP management

The control plane is a separate ASP.NET Core API and web console, not a cloud service automatically included with the Store app. The current development work includes:

- **Multi-tenant fleet management:** organizations, memberships, role-based access, enrollment tokens, and tenant-scoped device views.
- **Device status and alerts:** heartbeats, security posture, last scan, application update status, telemetry, and alert workflows.
- **Central policy and commands:** JSON/YAML policies, signed and expiring remote commands, acknowledgements, and safeguards for destructive actions.
- **Identity and access:** OpenID Connect with PKCE, SAML sign-in, TOTP multi-factor authentication, and recovery options.
- **Operations and integrations:** webhooks, CEF/JSON/Syslog delivery, audit logs, API documentation, and CSV/PDF exports.
- **Patch orchestration:** inventory, staged deployment rings, approval controls, maintenance windows, and result reporting for supported package-manager workflows.
- **Compliance evidence and branding:** measured control reports, signed evidence, tenant branding, and a reviewed plugin and script catalog.
- **Billing and service levels:** optional Stripe seat billing, service-level reports, and Prometheus/Grafana monitoring resources.

Deployment and integration require separate configuration and appropriate infrastructure. Automated tests use test databases and simulated external providers; they do not establish that a particular identity provider, payment account, SIEM, or cloud environment is configured or operational.

### Important limitations

- The Windows MSI deployment flow has not been validated end to end. Its machine-scoped credential design allows local users to access or replace the device credential, so **do not deploy it on shared or untrusted machines**. See [deployment documentation](docs/DEPLOYMENT.md).
- Central DLP enforcement currently covers the **clipboard only**; it does not provide general USB, browser, cloud-upload, or AI-site content inspection. There is no managed USB encryption.
- There is no macOS or Linux endpoint and no macOS PKG installer.
- Compliance reports describe measured controls; they are not a certification. Service-level reports are not a contractual SLA.
- Real-device installation, managed-device recovery, and external-service integrations require further validation before production use.

## Requirements

- Windows 10 or Windows 11, x64, for the desktop application.
- Microsoft Defender and supported Windows features for the corresponding security functions.
- Internet access for Store installation, updates, cloud features, and external threat intelligence.
- Appropriate administrator permissions for privileged operations.
- A separately configured API, PostgreSQL database, and supporting infrastructure for enterprise management.

## Building and testing

Windows development requires the .NET 8 SDK and a supported Visual Studio/MSBuild installation with the Windows App SDK. From the repository root:

```powershell
dotnet restore Becetti.Security.sln
dotnet build Becetti.Security.sln -c Release -p:Platform=x64
dotnet test Becetti.Security.sln -c Release -p:Platform=x64
```

The Windows build/test and PostgreSQL migration checks passed in [this CI run](https://github.com/Ahmedbecett/BECETTI-SECURITY/actions/runs/48335762833). A Store upload package was built and passed structural checks and Windows App Certification Kit checks in [this build](https://github.com/Ahmedbecett/BECETTI-SECURITY/actions/runs/48335763127); that WACK run did not deploy the app. These checks do not replace testing the installed application or real integrations.

## Repository guide

- `src/Becetti.Security.Core/` — Platform services, YARA orchestration, EDR/Hardening, MITRE ATT&CK, `abuse.ch` Threat Feeds, GeoIP Radar, Privacy Hardener, Auto-Updater, Localization (6 languages)
- `src/Becetti.Security.App/` — WinUI 3 Obsidian Carbon & Cyber Sapphire desktop application + `.resw` catalogs (`en-US`, `ar-SA`, `fr-FR`, `es-ES`, `de-DE`, `tr-TR`)
- `tests/Becetti.Security.Core.Tests/` — Comprehensive xUnit test suite covering Core engines, EDR, Hardening, Forensics, Localization parity, and Global Wave services
- `backend/becetti-ai/` — Vercel-hosted BECETTI AI backend proxy + Official 6-language Global Website (`https://becetti-ai-backend.vercel.app`)
- `packaging/winget/` — Official Winget package manifest
- `platform/` — Multi-tenant SOC platform: API, console, migrations (see [`platform/docs/`](platform/docs/))

### What is and is not built

Two documents state the limits rather than leaving them to be discovered:

- [`platform/docs/ENDPOINT-AGENT.md`](platform/docs/ENDPOINT-AGENT.md) — real-time event collection, and the agent capabilities that are **not** implemented (local ONNX triage, minifilter driver, update installation).
- [`platform/docs/SANDBOX.md`](platform/docs/SANDBOX.md) — sample detonation, and why the execution engine is labelled `simulated`.
- `observability/` — Prometheus configuration and Grafana dashboards for the control plane and fleet
- `store/` — Microsoft Store listing art, trailers and submission materials


For setup and limitations, see [Control plane](docs/CONTROL-PLANE.md), [Deployment](docs/DEPLOYMENT.md), [Service levels](docs/SLA.md), and [Store submission](docs/STORE-SUBMISSION.md). For vulnerability reporting, see [SECURITY.md](SECURITY.md).

## License

Copyright © 2026 Ahmed Becetti. All rights reserved. See [LICENSE](LICENSE) for the applicable terms and third-party license information in [`THIRD-PARTY-LICENSES`](THIRD-PARTY-LICENSES).
Please review [`SECURITY.md`](SECURITY.md) for vulnerability reporting guidelines, cryptographic standards, and the zero-simulation policy — including the one component that is honestly labelled simulated, and why.
