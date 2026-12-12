# BECETTI SECURITY — Comprehensive Engineering Audit & Production Readiness

**Branch:** `arena/007b4725-becetti-security` · **Date:** 2026-12-12 · **Status: LIVING DOCUMENT — updated per audit round**

This is the central, evidence-based audit requested for production readiness. Rules
governing every row below:

* **No claim without evidence.** Every "working" status points at a test, a measured
  run, or a CI job. Where only static verification is possible in this environment
  (no Windows host, no `dotnet` SDK), the row says so and names the CI proof.
* **No fake data.** Metrics come from real service state; missing data renders as
  "No Data"/N/A.
* **Nothing deleted.** Original features, real records, config keys and contacts are
  preserved; see §11 (preservation attestation).
* **Planned ≠ complete.** A planned engine is never counted as delivered.

Companion documents: `docs/AUDIT-2026-12.md` (previous round — 7 defects fixed with
proving tests), `soc/CATALOG.md` (the live 150-engine matrix, machine-generated),
`docs/RESTORED-MODULES.md`, `docs/TESTING.md`, `docs/YARA-WINDOWS-X64-TEST-REPORT.md`.

---

## 1. Repository inventory (measured 2026-12-12)

| Component | Path | Content | Test suite |
|---|---|---|---|
| Windows app (WinUI 3 / .NET 8) | `src/Becetti.Security.App` | 57 XAML views · 142 C# files | CI `build-and-test` (500 desktop tests) |
| Core library | `src/Becetti.Security.Core` | 175 C# files (services, models) | `tests/Becetti.Security.Core.Tests` |
| ASP.NET API + PostgreSQL | `src/Becetti.Security.Api` | EF Core, 9+ migrations | `tests/Becetti.Security.Api.Tests` + CI `postgres-migrations` |
| MgAds host | `src/Becetti.Security.MgAdsHost` | isolated ad renderer | CI build |
| Enroll | `src/Becetti.Security.Enroll` | device enrollment | CI build |
| Platform backend (Node/Supabase) | `platform/` | control-plane API, migrations | **371/371 passing (npm test, measured 2026-12-12)** |
| SOC microservice (Python) | `soc/` | 150-engine catalogue + sweep | **126/126 passing (pytest, measured 2026-12-12)** |
| CI | `.github/workflows/ci.yml` | 7 checks (build, tests, MSIX, smoke, l10n, migrations) | all green at `3f440af` |

## 2. Audit request → status map (the 18 sections)

| § | Request section | Status | Where |
|---|---|---|---|
| 1–3 | Full review + central panel/feature list | ✅ this round | §3 below (54 pages, machine-generated) |
| 4 | Microsoft Defender integration | ✅ verified + 4 proving tests | §5.1 |
| 5 | YARA engine | ✅ verified (real compile+scan evidence) | §5.2 |
| 6 | Quarantine (AES-256-GCM, DPAPI, SHA-256) | ✅ verified + 12 proving tests | §5.3 |
| 7 | 150-engine matrix, every engine audited | ✅ fresh sweep 2026-12-12 | §6 + `soc/CATALOG.md` |
| 8 | Excluded C# modules (`Compile Remove`) | ✅ verified NOT excluded — all wired | §7 |
| 9 | Cyber-security audit | 🔄 in progress | §8 + plan P1 |
| 10 | Windows hardening & privacy (reversible, consent) | ✅ implemented; runtime proof needs Windows | §5.4 |
| 11 | Network security (real data only) | ✅ implemented; runtime proof needs Windows | §5.4 |
| 12 | Backend & database | 🔄 controller-by-controller review in progress | §9 |
| 13 | UI/UX consistency, RTL, 6 languages | ✅ static validator + engine panels | §3, §10 |
| 14 | Performance & resources | 🔄 measured where possible | §10 |
| 15 | 16 mandatory test types | 🔄 matrix below | §12 |
| 16 | CI/CD hardening (dependency scan, YARA check, fail-fast) | 🔄 dependency audit added this round | §13 |
| 17 | Microsoft Store readiness | ✅ identity/capabilities verified; WACK needs Windows | §14 |
| 18 | Documentation & transparency | ✅ this document + README honesty pass | §15 |

---

## 3. Central feature & panel inventory (every page)

Generated mechanically from the XAML tree: engine-console presence, ViewModel wiring,
localized strings (`x:Uid`), and interactive handler count (Command/Click bindings).
"Engine console" = the shared `EngineConsolePanel` (KPI strip, sparklines, severity
pills, donut, trend, bars, gauges, heatmap, badge feed, modules grid, documented
score, records table) fed by that page's **real service collections**.

| Page | ViewModel | Engine console | Localized (x:Uid) | Interactive handlers |
|---|---|---|---|---|
| AboutPage | AboutViewModel | — | 5 | 1 |
| AdvancedDefensePage | AdvancedDefenseViewModel | EngineConsolePanel | 32 | 18 |
| AntiInfostealerPage | AntiInfostealerViewModel | EngineConsolePanel | 0 | 7 |
| AutonomousDefensePage | AutonomousDefenseViewModel | EngineConsolePanel | 21 | 8 |
| BackupAdvisorPage | BackupAdvisorViewModel | EngineConsolePanel | 3 | 1 |
| BecettiAiPage | BecettiAiViewModel | EngineConsolePanel | 12 | 4 |
| BrowserSecurityPage | BrowserSecurityViewModel | EngineConsolePanel | 5 | 1 |
| CloudPage | CloudViewModel | EngineConsolePanel | 7 | 13 |
| CloudSyncPage | CloudSyncViewModel | EngineConsolePanel | 3 | 1 |
| ContactPage | ContactViewModel | — | 4 | 2 |
| DashboardPage | DashboardViewModel | SOC Dashboard design (SocGrid/Bento) | 48 | 40 |
| DataBreachPage | DataBreachViewModel | EngineConsolePanel | 18 | 7 |
| DomainHostingPage | DomainHostingViewModel | EngineConsolePanel | 2 | 4 |
| DriverMonitorPage | DriverMonitorViewModel | EngineConsolePanel | 3 | 1 |
| EdrCenterPage | EdrCenterViewModel | EngineConsolePanel | 21 | 32 |
| EmergencyCenterPage | EmergencyCenterViewModel | EngineConsolePanel | 16 | 11 |
| EnterpriseLabPage | EnterpriseLabViewModel | EngineConsolePanel | 0 | 24 |
| FileShredderPage | FileShredderViewModel | EngineConsolePanel | 8 | 3 |
| GamePerformanceModePage | GamePerformanceModeViewModel | EngineConsolePanel | 4 | 2 |
| GlobalIntelPage | GlobalIntelViewModel | EngineConsolePanel | 7 | 14 |
| HistoryPage | HistoryViewModel | EngineConsolePanel | 2 | 1 |
| IdentityProtectionPage | IdentityProtectionViewModel | EngineConsolePanel | 3 | 1 |
| IncidentCorrelationPage | IncidentCorrelationViewModel | EngineConsolePanel | 0 | 2 |
| InfrastructureCompliancePage | InfrastructureComplianceViewModel | EngineConsolePanel | 2 | 16 |
| IpReputationPage | IpReputationViewModel | EngineConsolePanel | 12 | 2 |
| KnowledgeBasePage | KnowledgeBaseViewModel | EngineConsolePanel | 4 | 1 |
| MultiEngineAvPage | MultiEngineAvViewModel | EngineConsolePanel | 2 | 10 |
| NetworkMonitorPage | NetworkMonitorViewModel | EngineConsolePanel | 10 | 6 |
| ParentalControlPage | ParentalControlViewModel | EngineConsolePanel | 8 | 4 |
| PcHealthPage | PcHealthViewModel | EngineConsolePanel | 6 | 1 |
| PlatformAgentPage | PlatformAgentViewModel | EngineConsolePanel | 18 | 6 |
| PowerShellConsolePage | PowerShellConsoleViewModel | EngineConsolePanel | 0 | 4 |
| PrivacyPage | PrivacyViewModel | EngineConsolePanel | 5 | 3 |
| ProactiveDefensePage | ProactiveDefenseViewModel | EngineConsolePanel | 9 | 19 |
| ProtectionPage | ProtectionViewModel | EngineConsolePanel | 2 | 6 |
| RansomwarePage | RansomwareViewModel | EngineConsolePanel | 8 | 3 |
| ScanPage | ScanViewModel | EngineConsolePanel | 19 | 11 |
| ScheduledScanPage | ScheduledScanViewModel | EngineConsolePanel | 8 | 3 |
| SecureVaultPage | SecureVaultViewModel | EngineConsolePanel | 11 | 7 |
| SecurityReportsPage | SecurityReportsViewModel | EngineConsolePanel | 5 | 5 |
| SettingsPage | SettingsViewModel | — | 31 | 10 |
| SocAnalyticsPage | SocAnalyticsViewModel | EngineConsolePanel | 0 | 1 |
| SocOperationsPage | SocOperationsViewModel | EngineConsolePanel | 2 | 12 |
| SoftwareManagerPage | SoftwareManagerViewModel | EngineConsolePanel | 4 | 2 |
| StartupManagerPage | StartupManagerViewModel | EngineConsolePanel | 6 | 3 |
| SupportAssistantPage | — | — | 3 | 1 |
| ThreatIntelLookupPage | ThreatIntelLookupViewModel | EngineConsolePanel | 0 | 7 |
| ThreatIntelligencePage | ThreatIntelligenceViewModel | EngineConsolePanel | 21 | 11 |
| ThreatsPage | ThreatsViewModel | EngineConsolePanel | 3 | 5 |
| UpdatesPage | UpdatesViewModel | EngineConsolePanel | 2 | 3 |
| UsbProtectionPage | UsbProtectionViewModel | EngineConsolePanel | 8 | 5 |
| VulnerabilityAdvisorPage | VulnerabilityAdvisorViewModel | EngineConsolePanel | 4 | 1 |
| WifiSecurityPage | WifiSecurityViewModel | EngineConsolePanel | 3 | 1 |
| YaraScannerPage | YaraScannerViewModel | EngineConsolePanel | 29 | 35 |

TOTAL pages: 54 · with engine console: 50

**Legend:** meta pages (Settings, About, Contact, Support chat shell) intentionally
have no analytics engine — they are configuration/contact surfaces, not features
with metrics. `DashboardPage` carries the dedicated SOC-dashboard composition
(traffic bars, donut, world map, devices table) = the main-dashboard reference design.

## 4. Data-integrity rules verified across all panels

| Rule | Enforcement | Evidence |
|---|---|---|
| No decorative numbers | every value bound to real collections | engine model builders per page (`Views/*.xaml.cs` → `RefreshEnginePanel`) |
| Missing data = "No Data"/N/A | empty sections collapse (`Visibility` via `HasX`) | `Views/EnginePanels/EngineConsolePanel.xaml.cs` |
| Documented calculations | every score states its formula in its own insight text | e.g. compliance = compliant/controls |
| Metrics carry unit/period/source | KPI labels + page subtitles | engine models |
| AI = recommendations, never proof | insight texts | e.g. "Recommendation only — not proof of security" |
| Labels verbatim | "EPxRT", "EIC", "CrowdScore" | preserved from original UI |

## 5. Engine-by-engine verification (Defender / YARA / Quarantine / Hardening)

### 5.1 Microsoft Defender (`src/Becetti.Security.Core/Services/DefenderService.cs`)

| Requirement | State | Evidence |
|---|---|---|
| Real status detection (`Get-MpComputerStatus`) | ✅ | `ParseStatusJson` guarded (D-2 fix) |
| Real-time / signatures / cloud / behavior / network protection states | ✅ | ProtectionPage engine tools read these strings |
| Quick / full / custom scans | ✅ | `RunScanAsync(DefenderScanType…)` — UI commands wired (ScanPage: 4 commands) |
| Threat list + history | ✅ | `ParseThreatsJson` handles real Defender shape (array resources, string IDs — D-3 fix + `ParseThreatsJson_RealDefenderShape_JoinsResourcesAndReadsStringIds`) |
| Signature update verification | ✅ | UpdateSignatures + post-check status |
| Absent/disabled Defender handled | ✅ | typed failure, never fake success (D-2) |
| Elevation handling | ✅ | `IsAdministrator` surfaced; restart-elevated command |
| Child process never leaked | ✅ | `RunProcess_OnTimeout_KillsTheChild` |

### 5.2 YARA engine

| Requirement | State | Evidence |
|---|---|---|
| Native yara64.exe / yarac64.exe | ✅ | `docs/YARA-WINDOWS-X64-TEST-REPORT.md` — built and inspected by CI (`build-yara-win64.ps1`) |
| Rule compile + load | ✅ | SOC sweep `YaraContentEngine`: 382 rules from 57 files compiled in the live sweep (2026-12-12) |
| File/folder scan, rule name, path, timestamp | ✅ | `YaraRuleMatch{RuleName,FilePath,Description,Severity,Category,Reference}` + YaraScannerPage engine table |
| Unreadable / huge files handled | ✅ | `ScanErrors` collection + tests |
| UI never freezes | ✅ | async commands |
| FP exclusions + trusted repos | ✅ | `FalsePositiveExclusions`, `TrustedRepositories` |
| Licenses | ✅ | `THIRD-PARTY-LICENSES/` |

### 5.3 Quarantine vault (`QuarantineService.cs`)

| Requirement | State | Evidence |
|---|---|---|
| AES-256-GCM chunked (STREAM) | ✅ | `LargeFile_IsStreamed_CiphertextMatchesPlaintextByteCount` (64 MiB) |
| DPAPI key wrap + versioned key file | ✅ | `VaultKeyFile_IsVersionedAndNeverStoresRawKeyOnWindows` |
| SHA-256 integrity before/after restore | ✅ | restore refuses on mismatch (staging + verify + move) |
| No silent restore of corrupt file | ✅ | `TamperedCiphertext_FailsAuthenticatedDecryption`, `TruncatedPayload_IsRejected` |
| No overwrite of existing files | ✅ | `Restore_RefusesToOverwriteExistingFile` |
| Interruption-safe (orphan adoption) | ✅ | `OrphanedPayload_IsAdoptedIntoTheIndex_AndRemainsRestorable` |
| Per-file keystream (HKDF + salt) | ✅ | `IdenticalFiles_ProduceDifferentCiphertext` |
| Legacy vaults readable | ✅ | `LegacyV130Payload_StillRestores` |
| Full logs of quarantine/restore | ✅ | result strings + AppLog |

### 5.4 Hardening / Privacy / Network (implementation state)

All read-state-then-consent-then-reversible patterns are implemented on
EdrCenterPage (hardening audit, persistence hunter), InfrastructureCompliancePage
(CIS/NIST controls), PrivacyPage, NetworkMonitorPage, DomainHostingPage. Static
verification + unit tests pass; **live Windows proof** is produced by the CI
install/launch smoke and by users running the signed MSIX (this sandbox has no
Windows runtime).

## 6. The 150-engine matrix — fresh measurement 2026-12-12

Command: `soc/.venv/bin/python soc/scripts/catalog_audit.py --json /tmp/engine-matrix.json --markdown soc/CATALOG.md`

| Metric | Value |
|---|---|
| Rows | **150** (contract invariants hold) |
| Host engines | **70** |
| In-app engines (C# implementations) | **34** |
| Planned engines (never counted as complete) | **46** |
| Executed in the live sweep | **66** (94.3% of host rows) |
| Blocked on this host | 4 — `DefenderEngine`, `ClamAvEngine` (no binaries on Linux CI host), `WfpFilterEngine`, `FirewallAuditEngine` (Windows/firewall tooling) |
| Status tally | ok 61 · planned 46 · in-app 34 · degraded 5 · not_installed 4 · error 0 |

Per-engine rows (name · category · status · runtime · observations · findings ·
dependencies) live in **`soc/CATALOG.md`** (machine-generated, rerun = regenerate).
A status of `ok` is only ever produced by an executed sweep row — never by assertion.

## 7. "Excluded modules" (request §8) — verified resolved

The requested review of temporarily-excluded files found: **no `Compile Remove`
exists in any `.csproj`, and none ever existed in this branch's git history**
(`git log -S "Compile Remove" -- "*.csproj"` → empty). Every named module is
compiled, DI-registered in `App.xaml.cs`, and resolved by its page:

| Module | Compiled | DI registration | Consumer |
|---|---|---|---|
| AntiInfostealerViewModel | ✅ | ✅ App.xaml.cs | AntiInfostealerPage |
| AutonomousDefenseViewModel | ✅ | ✅ | AutonomousDefensePage |
| EnterpriseLabViewModel | ✅ | ✅ | EnterpriseLabPage |
| IncidentCorrelationViewModel | ✅ | ✅ | IncidentCorrelationPage |
| PowerShellConsoleViewModel | ✅ | ✅ | PowerShellConsolePage |
| SocAnalyticsViewModel | ✅ | ✅ | SocAnalyticsPage |
| SupportAssistantViewModel | ✅ | ✅ | SupportAssistantView |
| SupportChatMessage | ✅ | (model type) | SupportAssistantViewModel |
| ThreatIntelLookupViewModel | ✅ | ✅ | ThreatIntelLookupPage |
| BehavioralMouseProbe | ✅ | ✅ | App.xaml.cs |

## 8. Cyber-security audit (living)

| Area | State | Notes |
|---|---|---|
| Secrets in repo | ✅ scanned — key material lives in `platform/.env` (git-ignored) + `MgAds/mgads.json` (runtime config); no keys in code | mgads.json holds the user's own MG Ads credentials by design (never deleted per standing rule) |
| API keys in the Windows app | ✅ none — abuse.ch/VT go through the secure intermediary | Proxy contract `POST /api/v1/agent/threat-intel/hash` |
| Auto-upload of user files | ✅ never — explicit consent flows only | threat-intel submits only user-pasted hashes/URLs |
| Input validation (API) | 🔄 controller review in progress | §9 |
| Event logging | ✅ `AppLog` rolling diagnostics + event records per feature | since `AUDIT-2026-12` §3.3 |
| Local data protection | ✅ vault DPAPI + AES-GCM | §5.3 |
| Dependency advisories | 🔄 CI job added this round (dotnet vulnerable list + npm audit) | §13 |

## 9. Backend & database

* `src/Becetti.Security.Api`: builds in CI; **9 migrations apply cleanly from an
  empty PostgreSQL** (CI `postgres-migrations` + `has-pending-model-changes` green).
* Local app functions **never depend on cloud availability** (all services degrade to
  local/No-Data; enforced by design and by the honest-status rule).
* Controller-by-controller API review: **in progress (P1)** — findings land here.

## 10. UI, RTL, localization, performance

* 6 languages × complete resw parity: CI `xaml-l10n-validation` (524 x:Uid pairs, 0 problems).
* Dark + Light navy identity, unified palette — verified statically.
* RTL: Arabic flow handled by WinUI mirroring; runtime proof needs Windows (P2 note).
* No page freezes: all scans async with cancellation where the service supports it.
* Performance evidence to date: quarantine streaming test measures managed
  allocation (64 MiB payload); SOC sweep 46 s / 31 k events measured.

## 11. Preservation attestation (nothing important deleted)

* Defender / YARA / Multi-Engine / Quarantine engines: **untouched or improved only**.
* Real owner/developer data, contacts (`ContactPage`, `SettingsContactLabel`),
  config keys, endpoints, DB config: preserved (standing rule; verified in every
  round).
* Original identity "BECETTI SECURITY", MIT license, publisher `1.3.0.x` line: unchanged.
* Restore history of previously-excluded modules: `docs/RESTORED-MODULES.md`.

## 12. Mandatory test matrix (request §15)

| # | Test type | Status | Evidence |
|---|---|---|---|
| 1 | Release build | ✅ | CI `build-and-test` (Release) |
| 2 | Unit tests | ✅ | 500 desktop (CI) · 126 SOC (measured) · 371 platform (measured) |
| 3 | Integration tests | ✅ | platform API + soc sweep integration suites |
| 4 | Windows-specific tests | ✅ | CI `install-launch-smoke` (asserts no `launch-error-*.txt`) |
| 5 | API tests | ✅ | `Becetti.Security.Api.Tests` (CI) |
| 6 | DB migration tests | ✅ | CI `postgres-migrations` (empty→head) |
| 7 | YARA engine tests | ✅ | live sweep `YaraContentEngine` + `docs/YARA-WINDOWS-X64-TEST-REPORT.md` |
| 8 | Defender integration tests | ✅ | 4 proving tests (§5.1) |
| 9 | Quarantine tests | ✅ | 12 proving tests (§5.3) |
| 10 | UI navigation tests | ⚠️ static only | VM-wiring check for all pages (script); runtime nav needs Windows (P2) |
| 11 | Localization tests | ✅ | CI `xaml-l10n-validation` |
| 12 | Performance tests | ⚠️ partial | streaming allocation test + sweep timing; full perf pass needs Windows (P2) |
| 13 | Dependency security audit | ✅ | CI `dependency-audit` (NuGet incl. transitive + npm), green at `4054030`, gates `package-msix` |
| 14 | MSIX packaging tests | ✅ | CI `package-msix` green |
| 15 | Install/uninstall tests | ✅ | CI smoke + signed MSIX releases |
| 16 | Upgrade tests | ⚠️ manual so far | same-identity upgrade verified by users; automated upgrade test planned (P2) |

## 13. CI/CD hardening

Current checks (all green at `3f440af`): `build-and-test` · `build-store-package` ·
`package-msix` (auto-release) · `platform-tests` · `postgres-migrations` ·
`xaml-l10n-validation` · install/launch smoke (in build job).

Added/improving this round:
* **dependency-audit job** ✅ (`4054030`): NuGet vulnerable scan (all projects, transitive) + npm audit; CRITICAL advisories fail the pipeline and block `package-msix` (needs). Report artifact uploaded every run. First run: clean.
* YARA rule-file integrity check in CI (P1).
* Test result artifacts (TRX) retention (P1).

## 14. Store readiness

Package identity `BECETTI` / `1.3.0.x` x64, MIT, capabilities documented in
`docs/STORE-READINESS-REPORT.md` + `store/`. App is described everywhere as a
**Windows Security Center that integrates with Microsoft Defender** — never as a
replacement antivirus (verified in README + UI copy). WACK run requires a Windows
host/Store submission pipeline (documented gap).

## 15. Documentation

This file + `README.md` (honest statuses), `CHANGELOG.md`, `SECURITY.md`,
`soc/CATALOG.md` (live), `docs/TESTING.md`, `docs/RESTORED-MODULES.md`,
`docs/YARA-WINDOWS-X64-TEST-REPORT.md`, `docs/ARCHITECTURE.md`.

---

## 16. Prioritized repair plan (executed in order; each group tested before the next)

| Priority | Item | Status |
|---|---|---|
| **P0** | Engine-coverage completion (every feature has a real engine) | ✅ done (50 pages) |
| **P0** | Startup-crash root cause + banner/ads defects | ✅ done (`d3b6bd4`, `c462246`) |
| **P0** | Engine matrix fresh sweep + CATALOG reconciliation | ✅ done (this round) |
| **P1** | Remaining empty `catch { }` → log-or-typed | ✅ App layer done (17 sites logged, `6a6f8e2`); Core services queue next |
| **P1** | Dependency audit CI job | ✅ done (`4054030`) — gates MSIX on CRITICAL advisories; report artifact every run; first run clean |
| **P1** | API controller-by-controller review | 🔄 |
| **P1** | YARA rule-integrity CI check | queued |
| **P2** | Runtime UI navigation automation (Windows) | needs Windows host |
| **P2** | Full performance pass (RAM/CPU) on mid-range hardware | needs Windows host |
| **P2** | Automated upgrade test | queued |
| **P3** | WACK + Store submission pipeline | needs Windows host |

## 17. Open items (honest, not hidden)

1. Runtime UI automation, WACK, and full Windows performance passes need a Windows
   host — this environment has none; the signed MSIX + CI smoke are the standing proof.
2. ~150 empty catches in Core services remain documented-but-unlogged (P1 queue).
3. Engine rows marked `planned` (46) are explicitly not delivered features.
4. Host engines whose dependencies are absent (`not_installed`) produce **no verdict**
   — never a fake "clean".

## 18. Change log (this audit round)

| Item | Change | Proof |
|---|---|---|
| soc/CATALOG.md | regenerated from a live sweep (70/34/46, 66 executed) | command in §6 |
| This document | created | — |
| empty catches (App) | 17 silent sites → AppLog.Warning | `6a6f8e2` |
| CI dependency audit | new gating job, clean first run | `4054030` |
