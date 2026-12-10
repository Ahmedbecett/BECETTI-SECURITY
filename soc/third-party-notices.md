# SOC Engine Host — Third-Party Notices

The `soc/` host integrates **unmodified** third-party detection content and
open data. Nothing here is re-packaged as BECETTI code: every rule pack and
sample below keeps its own license, and the origin + license are recorded both
here and in `soc/samples/telemetry/SOURCES.json`.

## Detection rule content

| Asset | Upstream | License | Notes |
| :-- | :-- | :-- | :-- |
| `rules/sigma/**` (1,458 rules) | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) `rules/windows/process_creation`, `rules/windows/powershell`, `rules/network` | Detection Rule License (DRL) 1.1 | Real SigmaHQ community rules, executed verbatim by `becetti_soc/sigma/engine.py`. See `rules/sigma/LICENSE`. |
| `rules/yara/community/**` (47 rules) | [Yara-Rules/rules](https://github.com/Yara-Rules/rules) `malware`, `maldocs`, `cve_rules`, `crypto`, `capabilities`, `exploit_kits` | GPLv2 | Executed verbatim by the real YARA engine. See `rules/yara/community/LICENSE`. |
| `rules/yara/builtin/**` (10 rule files) | BECETTI SECURITY | MIT | The app's own bundled rules (MITRE ATT&CK tagged). |
| `rules/cve/windows-advisories.json` (92 advisories) | [trickest/cve](https://github.com/trickest/cve) — an MIT-licensed mirror of NVD advisory text | MIT (mirror) · advisory text from NVD (public domain) | Product, affected version and summary are taken verbatim; each row links to `nvd.nist.gov`. Joined to the live package inventory by `vuln_match`, never presented as a scan result. |

## Sample telemetry (real, publicly captured)

| Asset | Upstream | License |
| :-- | :-- | :-- |
| `samples/telemetry/sysmon/sysmon-mordor-mimikatz-2020-08-07.jsonl` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) — Mordor `empire_mimikatz_logonpasswords` (2020-08-07) | MIT |
| `samples/telemetry/zeek/*.log` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) — APT29 day 1 Zeek logs (host `NASHUA`) | MIT |
| `samples/telemetry/windows/security.evtx`, `system.evtx` | [python-evtx](https://github.com/williballenthin/python-evtx) test fixtures — genuine Windows 10 event logs | Apache-2.0 |
| `samples/files/EICAR.com` | EICAR standard antivirus test file | Public test pattern (not malware) |
| `samples/files/cardholder_export.csv` | BECETTI SECURITY synthetic DLP fixture | MIT | Reserved test numbers (`4111 1111 1111 1111`, `5500 0000 0000 0004`, `3400 000000 00000`) and a `DE00…` placeholder IBAN. No real cardholder data: these are the card networks' public test PANs. |
| Debian package metadata (`/var/lib/dpkg`, `/usr/share/doc/*/copyright`) | the host distribution | respective package licenses | Read-only inventory for `package_inventory`; not redistributed. |

The Sysmon JSONL is the upstream Mordor capture, reduced to the security-relevant
event fields (`Message` truncated at 4 KB). No event was fabricated.

## Engines driven by this host

Microsoft Defender (`MpCmdRun.exe`, Windows-native) · YARA (`yara-python` 4.x,
BSD-3-Clause) · ClamAV (`clamscan`/`freshclam`, GPLv2) · Windows Event Log
(`wevtutil` + bundled EVTX binary parser, Apache-2.0) · Sysmon (Windows event
channel `Microsoft-Windows-Sysmon/Operational`) · Sigma (SigmaHQ rules, DRL 1.1)
· OSQuery (`osqueryi`, Apache-2.0/GPLv2 dual) · Zeek (JSON/TSV log parser,
engine BSD-3-Clause).

## Host-engine catalogue (categories 1-10)

The 45 catalogue host engines in `becetti_soc/hostengines/` are original BECETTI
code (MIT). They read only files the host already has:

| Source read | Used by | Note |
| :-- | :-- | :-- |
| `/etc/*` (passwd, shadow, sshd_config, pam.d, sudoers, hosts, resolv.conf, systemd, cron) | persistence, FIM, PAM, SSH, DNS, account audits | read-only, allow-listed in `hostengines/base.py::ALLOWED_ROOTS` |
| `/proc`, `/sys` (stat, cmdline, fd, net/tcp, net/arp, sys/) | socket inventory, ARP guard, process tree, kernel hardening | read-only, live values |
| the repository working tree | SAST, secret scan, IaC, container, Kubernetes, CI, dependency audit | comments and the detector's own rule tables are excluded to avoid self-matches |
| `dpkg-query` / `rpm` / registry | package inventory + SBOM | `soc/.state/sbom.json` |
| app itself (`web/*.js`, `web/styles.css`, `becetti_soc/server.py`) | console, theming, i18n, palette, API audits | verifies what ships |

No host engine opens a network connection, escalates privileges, writes outside
`soc/.state/`, or executes anything it did not find on `PATH`.
