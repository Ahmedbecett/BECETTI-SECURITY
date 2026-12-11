# BECETTI SOC — Real Analysis Engines & Command Console

This directory is the **verification-grade** half of BECETTI SECURITY: a local
engine host that *actually executes* the eight analysis engines and a live
console that renders their real output. There are no placeholder verdicts, no
simulated findings and no "engine name" badges: every number in the console was
produced by a process that ran on this machine.

```
soc/
├── serve.py                  # entry point (serve / --once / --scan / --probe)
├── requirements.txt
├── becetti_soc/
│   ├── engines/              # the eight engines (one file each)
│   │   ├── defender.py       # Microsoft Defender  (MpCmdRun.exe)
│   │   ├── yara_engine.py    # YARA               (libyara / yara64.exe)
│   │   ├── clamav.py         # ClamAV             (clamscan + freshclam)
│   │   ├── event_log.py      # Windows Event Log  (wevtutil + python-evtx)
│   │   ├── sysmon.py         # Sysmon             (live channel + captures)
│   │   ├── sigma_engine.py   # Sigma              (SigmaHQ rule pack)
│   │   ├── osquery_engine.py # OSQuery            (osqueryi SQL pack)
│   │   └── zeek_engine.py    # Zeek               (network logs)
│   ├── sigma/engine.py       # real Sigma rule compiler + matcher
│   ├── ingest/               # Sysmon JSONL · EVTX · Zeek JSON/TSV · live wevtutil
│   ├── orchestrator.py       # ingest → run engines → score → publish
│   ├── scoring.py            # risk index, sensor posture, host health
│   ├── reporting.py          # JSON / CSV / standalone HTML evidence report
│   ├── server.py             # dependency-free HTTP + SSE API
│   └── state.py, models.py   # thread-safe store + normalised event model
├── rules/
│   ├── sigma/                # 1,458 real SigmaHQ rules (DRL 1.1)
│   ├── yara/builtin/         # BECETTI's 10 MITRE-tagged rule files
│   ├── yara/community/       # 47 Yara-Rules.org files (GPLv2)
│   └── osquery/              # endpoint baseline pack (real SQL)
├── samples/                  # real captured telemetry (see SOURCES.json)
├── web/                      # the console (vanilla JS, no build step)
└── tests/test_engines.py     # 29 verification tests
```

## Quick start

```bash
python -m pip install -r soc/requirements.txt
python soc/serve.py                     # boot engines, sweep, serve on 0.0.0.0:8787
```

Open <http://localhost:8787>. On Windows the Defender, Event Log and Sysmon
engines run against the *live* machine. On Linux/macOS (or a sandbox) they
analyse the bundled real captures and say so, engine by engine.

```bash
python soc/serve.py --probe                       # honest availability table
python soc/serve.py --once | jq '.engines[]'      # one sweep, engine ledger
python soc/serve.py --scan soc/samples/files/EICAR.com
python soc/serve.py --port 9000
```

## The eight engines

| # | Engine | What actually runs | Detection logic |
| :- | :-- | :-- | :-- |
| 1 | **Microsoft Defender** | `MpCmdRun.exe -SignatureUpdate`, `-Scan -ScanType 3 -File … -DisableRemediation -ReturnHR`, plus `Get-MpThreatDetection` / `Get-MpComputerStatus` via PowerShell | Documented exit-code contract (0 clean, 2 threats) + detection history |
| 2 | **YARA** | Real `libyara` (`yara-python`) compiling **382 rules** from 57 files; CLI fallback to `yara64.exe` | Rule matches with rule file, tags, metadata and matched-string offsets |
| 3 | **ClamAV** | `clamscan --infected --stdout -d <db>` with the host's own CVD database, `--version` parsed for engine state | `FOUND` signature hits, DB path and signature count disclosed |
| 4 | **Windows Event Log** | Live `wevtutil qe <channel> /f:xml` on Windows; real binary `.evtx` parsing (python-evtx) for images and captures | 1102/104 log clearing, 4625 brute-force windows, 7045 service installs, 4720 mass account creation, 4648 explicit credentials |
| 5 | **Sysmon** | `Microsoft-Windows-Sysmon/Operational` (live) or captured Sysmon streams | EID 10 LSASS access masks, EID 1 encoded PowerShell / LOLBins / Office→shell, EID 8 injection, EID 25 tampering, registry persistence, executable drops, pipe patterns |
| 6 | **Sigma** | The full SigmaHQ Windows `process_creation`, `powershell` and `network` rule set evaluated by a purpose-built Sigma compiler | Conditions, quantifiers (`1 of them`, `all of selection_*`), modifiers (`contains`, `re`, `base64offset`, `cidr`, `fieldref`, `windash`, `all`, …) |
| 7 | **OSQuery** | `osqueryi --json "<sql>"` executing the pack in `rules/osquery/becetti_endpoint_baseline.conf` | Process/port/service/account/patch analysis of the returned rows |
| 8 | **Zeek** | Live `logs/current/*.log` or captured JSON/TSV | Periodic-beacon detection (coefficient of variation), long upload exfiltration shape, SMB/RDP/WinRM fan-out, DNS-label entropy, self-signed TLS, Zeek notices |

### Honesty rules the host enforces

* `not_installed` is a first-class state: the engine returns **zero findings**
  and an `install_hint` — it never invents a verdict (`test_unavailable_engines_never_fabricate_findings`).
* Every finding carries `source_ref` = the artifact path and the 1-based
  line/record offset that triggered it, or the exact command line that produced it.
* Rule files that fail to parse are counted and reported (`skipped`), not dropped
  silently. The current pack parses **1,458/1,458** rules with zero failures.
* Multi-engine scans return `engines_not_installed` alongside the verdict.

## Architecture

```
telemetry (real) ─┐
 sysmon JSONL     │   ┌──────────────┐   ┌───────────────────────────────┐
 evtx images      ├──▶│ ingest/      │──▶│ normalised Event model        │
 zeek logs        │   │ loaders      │   │ (source, channel, eid, fields)│
 live wevtutil    ┘   └──────────────┘   └──────────────┬────────────────┘
                                                       │
        ┌──────────────────────────────────────────────┼───────────────────────┐
        ▼              ▼              ▼                ▼              ▼        ▼
   Defender        YARA          ClamAV         EventLog/Sysmon   Sigma   OSQuery   Zeek
        └──────────────┴──────────────┴────────────────┴──────────────┴────────┴───────┘
                              findings (severity, ATT&CK, evidence)
                                          │
                             ┌────────────▼─────────────┐
                             │ scoring: risk / posture  │
                             └────────────┬─────────────┘
                                          │
                    ┌─────────────────────┴───────────────────────┐
                    ▼                                             ▼
            JSON / SSE API (:8787)                        web/ console + reports
```

Sweeps are incremental: artifacts are re-parsed only when their size or mtime
change; otherwise the previous real window is re-scored. A cold sweep over the
bundled 64 MB corpus takes ~40 s, a tick ~2 s.

## Console

`web/` is the SOC console, matching the reference design language: dark
enterprise by default with a light mode, electric-blue → calm-violet gradient
system, live SVG charts (area, bars, donuts, gauges, sparklines), system-health
and risk gauges, and **a separate console for each engine** (`#/engine/yara`,
`#/engine/zeek`, …) showing that engine's state, version, executable, command,
exit code, record counts, severity split, top subjects, ATT&CK techniques and
its own detection table.

Other routes: command overview, engine matrix + execution ledger, detections
with facets, ATT&CK coverage matrix, Zeek network monitoring, normalised
telemetry, detection content inventory, and multi-engine scan.

* English ⇄ العربية with full RTL switch (`Ctrl+K` command palette, `Esc` to close)
* Live via Server-Sent Events, with a polling safety net
* Evidence reports: `/api/report?format=html|csv|json`

## API

| Method | Route | Purpose |
| :-- | :-- | :-- |
| GET | `/api/health` | liveness, engine health, sweep counter |
| GET | `/api/overview` | KPIs, risk + posture, metrics history, coverage |
| GET | `/api/engines` | real state of all eight engines |
| POST | `/api/engines/{id}/probe` | re-run that engine's real version/status probe |
| GET | `/api/findings` | filtered findings + facets |
| GET | `/api/findings/{id}` | one finding with verbatim evidence |
| POST | `/api/findings/{id}/status` | `open` / `acknowledged` / `closed` |
| GET | `/api/events` | normalised telemetry |
| GET | `/api/attack` | ATT&CK techniques from real detections |
| GET | `/api/rules` | Sigma + YARA inventory |
| GET | `/api/stream` | SSE: `metrics`, `findings`, `engine` |
| POST | `/api/sweep` / `/api/scan` | force a sweep / scan real paths |
| GET | `/api/report` | HTML / CSV / JSON evidence report |

## Verification

```bash
python -m pytest soc/tests -q      # 29 passed
```

The suite asserts, among other things, that Sigma really finds NTDS.DIT
exfiltration and PsExec in the Mordor capture, that the Sysmon engine catches
LSASS access, that the Event Log engine finds log clearing (1102), that the
YARA pack flags EICAR, that the Zeek engine detects a synthetic-but-mathematical
beacon (CV ≤ 0.22), and that missing engines produce no findings.

Bundled telemetry provenance and licences: [`samples/telemetry/SOURCES.json`](samples/telemetry/SOURCES.json)
and [`third-party-notices.md`](third-party-notices.md).

## The 150-engine contract

The engineering specification lists 150 engines in 10 categories. The console has
a dedicated **150-engine contract** view (`#/contract`) built exactly like the
prescribed card pattern — KPI tiles, then a coverage chart, then a live table with
a per-row action:

```
┌ KPI ────────────┬ KPI ────────────┬ KPI ────────────┬ KPI ────────────┐
│ 150 rows        │ 65 executed     │ 4 blocked       │ 43.3 % coverage │
└─────────────────┴─────────────────┴─────────────────┴─────────────────┘
┌ Coverage split ─────────────────────────────────────────────────────────┐
│ 1 Malware      ███████████████░░░  11/15   (host / in-app / planned)     │
│ … 10 categories …                                                       │
└─────────────────────────────────────────────────────────────────────────┘
┌ Engine matrix ──────────────────────────────────────────────────────────┐
│ #  Engine class              Category   Status   Deps   Findings Runtime │
│ 001 CanaryWatcherEngine      Malware    ok       os     0        0 ms    │
│ 002 PersistenceHunterEngine  Malware    ok       cron…  0        8 ms    │
│ 080 DlpEgressEngine          Privacy    planned  WFP    0        —       │
└─────────────────────────────────────────────────────────────────────────┘
```

Every row is clickable and opens a detail page with the engine id, the backing
class, the dependency list, the runtime state, the install hint (when blocked),
the severity split of its findings and a **Run this engine now** button that
executes that single engine through `POST /api/catalog/{id}/run`.

Statuses are never authored by hand:

| Status | Meaning |
| :-- | :-- |
| `ok` / `degraded` / `not_installed` / `error` | a real engine exists and ran. Blocked engines carry the install command and report **zero** findings. |
| `in-app` | implemented in `src/Becetti.Security.Core/Services`, not executed by the SOC host |
| `planned` | no engine exists; the row can never produce a finding |
| `reconstructed` | provenance flag: the brief jumped from item 35 to item 73, so items 36-75 never had text. They now carry an authored specification in `becetti_soc/spec`, rendered to [`ENGINE-SPEC.md`](ENGINE-SPEC.md) |

`soc/CATALOG.md` is generated by `python soc/scripts/catalog_audit.py --markdown
soc/CATALOG.md`, which executes the suite first and then asserts the invariants
(150 unique rows, 15 per category, no planned row with an engine, no findings
from a blocked engine). CI runs it on Linux and Windows.

### Host-engine packages

| Module | Category | Engines |
| :-- | :-- | :-- |
| `hostengines/malware.py` | 1 | canary watcher, persistence hunter, FIM, entropy, script auditor, web shell hunter, rootkit indicators, exfil watcher |
| `hostengines/network.py` | 2 | socket inventory, ARP guard, DNS guard, firewall audit, WFP filters, TLS/keys, port-scan detection |
| `hostengines/hardening.py` | 3-5 | kernel tunables, mount options, SUID/SGID, sshd, PAM policy, account audit |
| `hostengines/devsecops.py` | 7-8 | secret scan, SAST, dependency audit, Terraform, containers, Kubernetes, CI trust |
| `hostengines/ops.py` | 5-6, 9 | log health, disk, SBOM, advisory matching, PII/DLP, process tree, detector validation |
| `hostengines/platform.py` | 10 | posture score, evidence reporting, ATT&CK gaps, console/theme/i18n/palette/API/scheduler/case audits |

## Mapping to the WinUI app

The console mirrors the app's navigation (`MainWindow.xaml`) 1:1, so the pages
`DashboardPage`, `MultiEngineAvPage`, `EdrCenterPage`, `SocOperationsPage`,
`NetworkMonitorPage` and `YaraEnginePage` can host the same sections with
`WebView2` pointing at this host, or port `soc/web/*.js` renderers into
`ViewModels/` unchanged — the JSON contracts above are the seam.
