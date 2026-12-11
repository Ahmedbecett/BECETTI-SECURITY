# Changelog

All notable changes to BECETTI SECURITY are recorded here.

The version in the newest `## [x.y.z]` heading is the **product version**. The
CI pipeline reads it to publish a versioned release (`v1.3.0`) alongside the
per-commit build. To ship a new version: add a heading and a section describing
what changed for the customer, in that customer's terms rather than in commit
message terms.

Windows package versions are `<major>.<minor>.<build>.0`. The fourth component
is reserved by the Microsoft Store and is always 0; CI stamps a unique fourth
component only on the sideload test builds so Windows treats every one as an
upgrade.

---

## [1.3.0] — 2026-12-10

### The complete security workstation: SOC analytics, enterprise lab and autonomous defense

Version 1.3.0.0 consolidates every feature line into one release. The app is no
longer a collection of tools — it is a workstation an analyst can live in.

**Investigation and response.** An embedded PowerShell/CMD terminal, an Enterprise
Threat Lab (Windows Sandbox launch, AMSI live scanning, unbacked-memory hunting,
live process threat watching, SIEM/Syslog export), SOC Analytics telemetry
dashboards, Incident Correlation that stitches alerts into one attack story, and
live VirusTotal / MalwareBazaar hash lookup with your own API key.

**Autonomous defense.** A Data Breach Monitor watches your email addresses and
tells you when they appear in new breaches. Self-Healing restores the hosts file
and critical settings from snapshots when tampering is detected. Behavioral
Biometrics learns your typing and mouse rhythm and raises an alert when something
is off. The Threat Mesh shares signed threat indicators with other BECETTI
devices on your local network. The Anti-Infostealer Shield watches browser and
wallet data paths and blocks unauthorized access.

**Enterprise control plane.** Organizations, fleet management, enrollment tokens,
signed commands, patch rings, branding, SLA reporting and a Prometheus/Grafana
observability stack — plus a platform agent that only runs when the device is
enrolled.

**Everything else.** ETW kernel telemetry, fullscreen-aware protection, MG Ads
(with a switch in Settings), Store listing materials, and 514 UI strings in six
languages.

**Data integrity.** A full audit removed every fabricated credential, demo
account and simulated engine result from the product surface: demo seeding now
requires explicit operator-supplied credentials (none are compiled in), and the
simulated sandbox engine is off by default — the platform reports honestly when
no analysis engine is connected instead of presenting generated behaviour as a
real verdict. Deterministic test fixtures remain isolated to the test suite and
can never appear in a production deployment.

**The Obsidian & Cyber Sapphire command center.** The dashboard is now a bento
analytical matrix: real-time threat and scan trends, severity breakdown with
live KPIs, engine coverage rings, a live outbound GeoIP radar with top threat
origins, and a detections table with one-click quarantine, IP blocking and
"BECETTI AI" analysis. A command header adds global quick-search (Ctrl+K),
segmented navigation pills with live engine counts, engine-health status, a
dark/light theme toggle and the six-language switcher. Every figure is bound
to real telemetry streams — nothing on screen is simulated.

## [1.1.0] — 2026-12-08

### The Windows app can now report to a SOC

Before this release the desktop app was a strong standalone antivirus. It could
not connect to the BECETTI SOC platform at all, so the 49 detection rules, the
incident queue and the response actions were unreachable in a real deployment.
That is now the product's core loop.

**Connecting the app to your SOC.** Settings gains a SOC Platform page: enter the
address your provider gives you, paste the enrolment code, and the device appears
in the console. No administrator session is needed on the endpoint — the code is
the credential, it works once, and it expires.

**What the app reports.** Security, System and Defender event log records, and
the command line of newly-started processes. Nothing else: no file contents, no
keystrokes, no screen capture. Reporting is **off by default** and the switch is
on that page; turning it off also stops writing the local queue, so nothing is
traced on disk either.

**Never losing an incident.** Events are written to a local queue and removed
only after the SOC confirms receipt. A network outage or a closed laptop delays
reporting instead of losing it. The queue is capped at 5,000 events so a long
outage cannot fill the disk.

**Your SOC can act on the device.** Scans, evidence collection, signature
updates and isolation requests are picked up on check-in. An action the app does
not recognise is refused and recorded, never guessed at.

### A real web console for the whole fleet

The platform had an API but no console: an IT manager could not actually see or
act on 50–500 endpoints without writing scripts. There is now a web console,
served by the platform itself, covering the twelve things a fleet manager
actually does — overview, devices, detections, incidents, policies, playbooks,
hunting, reports, compliance, threat intel, team and settings.

**One product, two surfaces.** The console uses the desktop agent's exact
colour palette and is machine-checked against `App.xaml` in CI: if someone
restyles one and not the other, the build fails.

**Emergency isolation is one confirmed click.** Cut an endpoint off the network
from the device row. The dialog states the consequence, requires a written
reason for the audit trail, and the release control sits in the same place.

**Fleet-wide hardening.** A policy is a named set of hardening switches and
blocked domains with a target. Enabling it pushes it to every matching endpoint
on its next check-in, so "block USB storage everywhere" is a single action.

### Working across several customers

If you are a consultant or a managed service provider, the sign-in screen now
lists every workspace you can reach and switching reloads the whole app for that
customer. Switching issues a new session for that workspace and invalidates the
previous one, so a stolen session is confined to the customer it was issued for.

### Security fixes in this release

- A provider's account can no longer grant itself more access inside a customer
  workspace than a customer responder. Two bugs allowed it to mint device
  enrolment codes and to change workspace settings.
- Replayed telemetry no longer re-raises an alert the analyst has already seen.
- An event field could be parsed with the next field name appended to it, which
  would have matched detection rules against the wrong text.
- The telemetry queue ignored the configured data directory, so two instances
  could share one queue and one device identity.

### Platform (for operators)

- Self-service device enrolment with single-use, expiring codes.
- MSSP partner accounts: one provider, many customers, with a cross-customer
  triage view and a customer-side kill switch that revokes provider access
  without leaving the partnership.
- Plan limits now come from one table; a second hardcoded copy that had drifted
  from the published prices was removed.

---

## [1.0.1] — 2026-11-24

Microsoft Store submission package. No functional change from 1.0.0; the
submission artifact is unsigned and re-signed by Microsoft on ingestion.

---

## [1.0.0] — 2026-11-23

First release: Windows desktop security agent (WinUI 3, self-contained x64).

- Microsoft Defender integration, on-demand and scheduled scans
- Behavioural protection: real-time YARA guard, ransomware canaries, USB
  autorun blocking, hosts-file guard, file-integrity monitoring
- 45 pages covering PC health, startup, software inventory, drivers, browser
  security, breach monitoring, AI assistance and emergency response
- Arabic, English, French, Spanish, German and Turkish interfaces
