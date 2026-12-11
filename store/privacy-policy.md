# BECETTI SECURITY — Privacy Policy

**Application:** BECETTI SECURITY
**Publisher:** Ahmedbecetti
**Microsoft Store product ID:** `9P5MJPPS8K3J`
**Package identity:** `Ahmedbecetti.BECETTISECURITY`
**Version scope:** Microsoft Store edition 1.2.0.0 and later (x64, Windows 10 1809+ / Windows 11)
**Effective date:** 11 December 2026
**Last updated:** 11 December 2026
**Public HTML version (use this URL in Partner Center):**
<https://ahmedbecett.github.io/BECETTI-SECURITY/privacy-policy.html>

This document is the Markdown mirror of `privacy-policy.html`. The HTML page is the
authoritative, published version; both describe the same practices and are changed
together.

---

## 1. Who we are

BECETTI SECURITY is a Windows desktop security application published by
**Ahmedbecetti**. This policy explains what the application reads on your device,
what it transmits over the network, when, and what it never collects. It reflects
the actual implementation of the product.

This policy applies to the Microsoft Store build and to the signed x64 package
distributed from the official GitHub repository. It does not describe Microsoft
Store services, Microsoft Defender, or any other Microsoft product, which are
governed by Microsoft's own privacy statements.

## 2. Scope and definitions

- **Local** — processed on your computer and stored in its file system or registry.
  Local data is not visible to the publisher.
- **Transmitted** — sent over the internet to a service named in this policy.
- **Optional feature** — does nothing unless you open it, enter data into it, or
  enable it.

BECETTI SECURITY works without an account. Core functions (Defender status,
scanning, YARA scanning, local hardening, local reporting) work offline.

## 3. Information processed on your device

Stored under `%LocalAppData%\BecettiSecurity` and **not transmitted** unless a
feature you invoke sends that item (see section 4).

**Device and system information** — Windows version/build, architecture, .NET
runtime version, computer name, CPU/memory/disk and service states, firewall
profiles, network adapters, and the Windows security settings the app audits (UAC,
Secure Boot, HVCI, SMBv1, RDP/NLA, Controlled Folder Access, Defender settings,
TPM/BitLocker), plus a locally read installed-application inventory.

**Security findings and events** — Defender status, detections and scan results
(read through Defender's own interfaces, section 6); YARA matches (rule name,
severity, matched indicator snippets, file path); an append-only local event log
(`history.jsonl`); local histories you generate (data-breach checks, which store
the email address you checked; IP reputation checks, which store the IP addresses;
threat-intelligence lookups); and reports/evidence bundles you export to a folder
you choose.

**Files the app can read** — only: files and folders you select for scanning,
hashing, forensic analysis, shredding, or vault encryption; newly created/changed
files under `Downloads`, `Desktop`, `Startup` and `%TEMP%` when Real-Time YARA
Folder Guard is enabled; files on a removable drive at insertion when USB
Auto-Scan is enabled; browser extension `manifest.json` files (Chrome, Edge, Brave,
Firefox); Windows event logs (System, Security, PowerShell Operational, Defender
Operational) for the local SIEM page; the hosts file; and running-process
information. The app does not crawl or upload your documents.

**Settings, credentials, keys held locally** — `settings.json`; cloud session
tokens protected with Windows DPAPI (`tokens.dat`); quarantine and vault AES-256-GCM
keys wrapped with DPAPI; an optional app-lock PIN stored only as a PBKDF2-SHA256
hash with a random salt.

**Clipboard (optional, off by default)** — when Clipboard Hijack Guard is enabled,
clipboard text is compared in memory against the previous value to detect a wallet
address or IBAN being swapped by malware. Alerts show before/after addresses masked;
nothing is written to disk or transmitted.

**Speech** — optional "read aloud" uses the Windows text-to-speech engine locally.

## 4. Information transmitted off your device

Connections to the publisher's own services (the AI relay and any cloud API you
configure) use HTTPS with normal certificate validation, and the app never disables
certificate checking. The domain auditor additionally makes one plain-HTTP probe
(4.9). The app has no analytics SDK, no crash-reporting service and no advertising
identifier.

**4.1 BECETTI cloud API — only if you configure a server address.** The app ships
with no cloud API address. If you enter one, the Cloud pages can send: your email
and password to register/sign in (the server stores only a BCrypt hash); SHA-256
hashes you explicitly check; and a device check-in containing a randomly generated
installation ID (GUID, not derived from hardware), the Windows computer name, the
platform label "Windows", and the app version, so the device appears in your
account's device list. Device list/removal requests also go to that server.

**4.2 BECETTI AI assistant — user-initiated.** Conversation text is sent to the
BECETTI AI relay at `https://becetti-ai-backend-ahmed-d33b.vercel.app` (a
publisher-operated server-side relay hosted on Vercel), forwarded to a Google Gemini
model, and the reply is returned. Only happens when you type a message or press an
AI action. "Generate AI Briefing" sends the live dashboard values (security score,
Defender/firewall states, YARA engine state, shield toggles, threat-feed count,
last-scan text). "Ask AI" actions on security pages send the specific finding you
chose (for example a YARA match with path and indicators, a domain audit summary, an
outbound connection's process/path/remote IP, or a persistence entry). If "share
device state" is enabled (off by default), Defender status details and YARA counters
are added to your first message. Chat history on disk is off by default; when
enabled it is stored locally in `becetti-ai-history.json` and never uploaded as a
file. The relay application does not store conversations; the hosting provider may
keep standard request metadata under its own policies.

**4.3 VirusTotal lookups — user-initiated, via the same relay.** Hash lookups send
the hash. URL lookups send the URL. File content (up to 3 MB) is sent only after you
explicitly confirm an upload, which shares the file with VirusTotal and its partners
under VirusTotal's terms.

**4.4 Have I Been Pwned "Pwned Passwords" — k-anonymity.** The password is hashed
with SHA-1 on your device and only the first five hexadecimal characters are sent;
the full hash and password never leave the device. A local-only strength estimate is
also available.

**4.5 Data-breach email checks** — the email address you submit is forwarded through
the BECETTI AI relay to XposedOrNot, and the address is recorded in your local breach
history.

**4.6 IP reputation lookups** — the IP address you submit is forwarded through the
relay to AbuseIPDB, and recorded in your local IP reputation history.

**4.7 Threat feeds** — pressing Sync downloads public indicator lists from abuse.ch
(Feodo Tracker, URLhaus, MalwareBazaar). No personal data is submitted.

**4.8 YARA rule updates — user-initiated (scheduled updates are off by default).**
Rule files are downloaded from the trusted repositories in section 8. Only the
download is performed; no scan results or device data are sent.

**4.9 Domain/hosting/DNS/IP audits** — for a domain, URL or IP you type, the app
performs standard queries that reveal the target and your network address to the
queried service: DNS-over-HTTPS resolvers (Cloudflare, Google, Quad9, DNS.SB),
`rdap.org`, `crt.sh`, `ipwho.is`, public DNSBLs (Spamhaus, SpamCop, Barracuda,
SORBS, CBL), and a direct connection to the target host to read TLS and HTTP headers.
That probe deliberately includes one unencrypted `http://<domain>/` request, because
detecting a site that still accepts plain HTTP is part of the audit. The app does not
send your identity to any of these services.

**4.10 Application update check** — queries the official GitHub releases API and
compares versions. In Microsoft Store builds the app does not offer direct package
download links; updates come from the Store.

**4.11 Alerts webhook — optional.** If you configure a webhook URL, alert
notifications are POSTed to it when critical events occur: the alert title and
message (which can name the file, rule, or connection involved), the app name, a
timestamp, and a severity level; several alerts may be grouped into one notification.
The destination is chosen entirely by you.

### Local versus remote, at a glance

| Data | Processed | Leaves the device? |
|---|---|---|
| Defender status, detections, scans | Local | No, unless an AI page action includes it |
| YARA results and matched files | Local | No, unless you use "Ask AI" on a match |
| Settings, event log, histories, quarantine, vault | Local | No |
| Clipboard (guard enabled) | Local, in memory | No |
| Speech output | Local (Windows TTS) | No |
| AI chat messages and attached findings | Local, then relay | **Yes**, when you use AI features |
| VirusTotal lookups | Relay | **Yes** — the value, and file content only with explicit confirmation |
| Password breach check | Local hash, then HIBP | Only the 5-character SHA-1 prefix |
| Breach email / IP reputation | Relay | **Yes** — the value you submit |
| Domain/DNS/IP audits | Public resolvers/data | The target you typed is queried publicly |
| Cloud account data (server configured) | That server | **Yes** — email, password (hashed server-side), hash lookups, device check-in |
| Threat feeds, rule updates, update check | Public endpoints | Request only; no personal data |

> **No hidden telemetry.** The Settings "Telemetry" toggle is off by default. In
> version 1.3.0.0 enabling it does **not** collect or transmit anything — the
> application contains no telemetry upload path; the toggle stores a local
> preference only.

## 5. Microsoft Defender integration

BECETTI SECURITY uses **Microsoft Defender**, the antivirus built into Windows, and
does not replace, bypass or disable it; it ships no independent antivirus signature
database. Status and detections are read through Microsoft-supported interfaces
(Defender PowerShell cmdlets and `MpCmdRun.exe`). Scans are requested from Defender
(quick, full, custom path) and the app reports Defender's own exit codes and
detection records — it does not generate independent verdicts. Threat removal is
requested (`Remove-MpThreat`) and then verified by re-reading Defender's detection
list; operations that require administrator elevation report that requirement
accurately instead of working around it. Signature updates ask Defender to fetch
updates from Microsoft's own update service; the app never downloads definitions
itself and never contacts an unofficial source. Real-time protection, cloud
protection and Controlled Folder Access can be toggled on your instruction; Tamper
Protection may block such changes and the app then reports the failure. Defender
data is not sent to the publisher by this integration; it leaves the device only if
you use an AI feature that includes it (4.2). Microsoft's handling of Defender data
is governed by Microsoft's privacy statement.

## 6. YARA engine and rule processing

The app includes the official open-source **YARA** engine (BSD-3-Clause) as a local
detection engine. Scanning of files, folders and process memory is local
(`yara64.exe`); rules are compiled and validated locally with `yarac64.exe` and
invalid rules are rejected without affecting existing rules. Bundled rules ship in
the package (ransomware, infostealers, RATs, cryptominers, webshells, suspicious
scripts, EICAR test pattern). Rule updates are user-initiated (or scheduled only if
you enable scheduling, off by default): rule files are downloaded over HTTPS from
the repositories in section 8, validated with `yarac64.exe`, and only then
activated; downloaded rules are stored under `%LocalAppData%\BecettiSecurity\yara`.
User-imported rules and AI-generated rule text stay on the device and are validated
by `yarac64.exe` before they can be saved. Matches are stored locally and appear in
scans, history and reports; a match leaves the device only if you choose "Ask AI"
for it. A Microsoft Store build does not download third-party engine executables at
runtime.

## 7. Third-party services and external connections

| Service | Purpose | Data involved | Trigger |
|---|---|---|---|
| Microsoft Defender | Antivirus scanning, threat removal | Local only | On-device integration |
| Microsoft Store | Distribution and updates | Handled by Microsoft | Store installs/updates |
| Google Gemini (via `becetti-ai-backend-ahmed-d33b.vercel.app`) | AI assistant replies | Your messages and attached findings | User-initiated |
| VirusTotal (via the same relay) | Malware reputation | Hash/URL; file content only with explicit confirmation (≤ 3 MB) | User-initiated |
| Have I Been Pwned — Pwned Passwords (`api.pwnedpasswords.com`) | Password exposure | First 5 characters of a SHA-1 hash | User-initiated |
| XposedOrNot (via the relay) | Email breach lookup | Email address you submit | User-initiated |
| AbuseIPDB (via the relay) | IP reputation | IP address you submit | User-initiated |
| abuse.ch — Feodo Tracker, URLhaus, MalwareBazaar | Public threat indicators | No personal data | User-initiated sync |
| Cloudflare, Google, Quad9, DNS.SB DoH resolvers | Public DNS checks | Domain you type | User-initiated audit |
| rdap.org / IANA RDAP | Registration data | Domain or IP you type | User-initiated audit |
| crt.sh | Certificate transparency | Domain you type | User-initiated audit |
| ipwho.is | IP geolocation/ASN | Public IPs being inspected | User-initiated audit |
| DNSBLs (Spamhaus, SpamCop, Barracuda, SORBS, CBL) | Blocklist checks | IP being checked | User-initiated audit |
| github.com / api.github.com | Update check, trusted rule downloads | Request only | User-initiated |
| raw.githubusercontent.com (`Neo23x0/signature-base`, `Yara-Rules/rules`) | Open-source YARA rules | Request only | User-initiated |

Third-party services process data under their own privacy policies. The publisher
does not control them and does not share data with them for advertising.

## 8. Storage, retention, and security

**Where data lives** — `%LocalAppData%\BecettiSecurity\` (settings, event log,
histories, YARA rules and compiled rules, quarantine, vault, optional AI history,
WebView cache); the current-user registry (Explorer right-click registration,
privacy-hardener settings you apply); and folders you choose for exported reports,
forensic bundles and vault exports.

**Retention** — local data persists until you delete it; nothing is uploaded or
archived to a server. The event log is an append-only local file you can remove.
Quarantined items remain until you restore or permanently delete them (permanent
deletion overwrites the file first). Vault contents remain encrypted on your device
until you remove them. AI chat history is kept only if enabled and can be cleared in
the app or by deleting the file. Account data on a server you configured is retained
by that server for as long as the account exists, under that operator's policy.

**Security measures** — HTTPS with normal certificate validation for the publisher's
own services (never disabled; the domain auditor's one plain-HTTP probe is by
design); DPAPI (current-user) protection for cloud session tokens and the quarantine
data key, and for the vault key where DPAPI is available; AES-256-GCM encryption for
quarantined and vault files; PBKDF2-SHA256 (with salt)
for the optional app-lock PIN plus optional Windows Hello; no embedded third-party
API keys (keyed lookups go through the publisher's relay, which holds keys
server-side). No method of storage or transmission is perfectly secure; these
measures are not a guarantee against all attacks.

## 9. Data sharing and disclosure

We do not sell personal information and do not use advertising, advertising
identifiers or tracking networks. Data is disclosed only: to services you invoke
(section 7); to a server you or your organization configured (4.1); when required by
law; and where necessary to address fraud, abuse or security incidents affecting the
service. As a practical matter the publisher does not receive your local data and
holds only what a configured cloud server stores.

> **No advertising.** BECETTI SECURITY displays no advertisements and does not
> initialize an advertising SDK at runtime. The ad host component an advertising
> integration would require is neither built by the packaging scripts nor included
> in the application package, so no advertising data can be collected or sent. An
> unused advertising integration exists in the public source repository for
> development reference only; it is not wired to any page, is never started by the
> application, and is not part of the submitted package.

## 10. Your privacy rights and deletion

Because most data never leaves your device, most rights can be exercised directly.

- **Access/portability** — view data in the app's history, report and settings
  pages and in `%LocalAppData%\BecettiSecurity`; for account data on a configured
  server, contact the operator (or us, if we operate it).
- **Correction** — correct settings, histories and account details in the app or by
  contacting us.
- **Deletion** — delete `%LocalAppData%\BecettiSecurity` to remove settings, logs,
  histories, rules, quarantine, vault contents and any saved AI history; or uninstall
  the app (Windows removes its package data). Sign out on the Cloud page to delete
  stored tokens. For account data on a configured server, request deletion from the
  operator; where the publisher operates the server, email
  <ahmedbecetti41@gmail.com> with the account email and the request — the account and
  associated records are deleted except records we are legally required to keep.
  Values submitted to VirusTotal, XposedOrNot, AbuseIPDB or Have I Been Pwned are
  subject to those services' deletion processes.
- **Objection/restriction/withdrawal** — disable any optional feature to stop the
  associated processing; leave the cloud server address blank to stay fully offline;
  withdraw consent by turning the feature off or contacting us.
- **Regional rights** — in the EEA, UK, Switzerland, or a jurisdiction with similar
  laws (including Algeria's Law 18-07), you may have additional rights, including the
  right to complain to your local data-protection authority.
- **Security incidents** — if the publisher becomes aware of a breach affecting data
  it holds, affected users and, where required, supervisory authorities are notified
  without undue delay.

## 11. Children

BECETTI SECURITY is a general-purpose security tool intended for adults and
organizations, is not directed at children, and does not knowingly collect personal
information from children. Contact us if you believe a child has provided personal
information to a service we operate.

## 12. Changes to this policy

Material changes will be reflected on the published page with a new "Last updated"
date. Where a change affects an optional feature, the app continues to require your
action before that feature is used.

## 13. Contact and privacy requests

- **Publisher:** Ahmedbecetti
- **Email:** <ahmedbecetti41@gmail.com>
- **Support in the app:** About → Privacy Policy, and Contact BECETTI
- **Source repository:** <https://github.com/Ahmedbecett/BECETTI-SECURITY>

We aim to respond to privacy requests within 30 days. Include enough information to
identify the request (for account data, the account email address).

---

Microsoft Defender and Windows are products of Microsoft Corporation, governed by
Microsoft's privacy statement. VirusTotal, Have I Been Pwned, XposedOrNot, AbuseIPDB,
abuse.ch and other services named above are third parties governed by their own
policies.
