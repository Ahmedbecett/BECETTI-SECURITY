# Changelog

All notable changes to BECETTI SECURITY. Versions follow the four-part MSIX
scheme `Major.Minor.Build.Revision`; the fourth field is reserved by the
Microsoft Store for retail builds and is stamped per CI run for sideload builds.

## 1.3.0.0 — 2026-12-10

### The SOC host: contract, specification, and the engines behind both

- **150-engine contract console** (`soc/web`, `#/contract`): KPI tiles, a
  per-category coverage chart and a live matrix of all 150 contracted engines,
  with a detail page for every row (status, dependencies, runtime state, install
  hint, severity split, and a *Run this engine now* button).
- **69 host engines** execute real checks on the machine that runs the console
  (47 catalogue engines plus the eight telemetry engines and the platform
  engines). Blocked rows report `not_installed` with the exact install command
  and produce **zero** findings — the console never invents a verdict.
- **Authored specification for items 36-75.** The delivered brief jumped from
  item 35 to item 73, so 40 contracted rows had no text. Those rows now carry a
  written specification in `soc/becetti_soc/spec` — purpose in English and
  Arabic, the real data sources each engine reads, the detection rules with
  severity, acceptance tests and stated limits — rendered to
  `soc/ENGINE-SPEC.md` and shown as a Specification panel on every row's detail
  page.
- **The specification is enforced, not decorative.** `soc/scripts/gen_spec.py
  --check` reads the source of the engine that backs each row and fails the
  build if the spec quotes a rule id that engine cannot emit. During authoring
  it caught four specs promising detections that did not exist, and the response
  was to implement the detections:
  - `eventlog:bruteforce-spray` — one source failing against many accounts with
    few tries each (password spraying).
  - `eventlog:bruteforce-success` — a successful logon within 15 minutes of a
    failed-logon burst for the same account (critical).
  - `gateway-flap` / `gateway-incomplete` — the default gateway's hardware
    address changed between sweeps, or the neighbour entry never resolved.
  - `root-injected` — a root CA in the local trust store that the distribution
    did not ship.
  - `inode-exhaustion`, `disk-wear`, `update-pending`, `update-held`,
    `update-repo-stale`, `advisory-build-unknown`, `score-driver-missing`.
  - `sudo-nopasswd` is now audited by the SUID/sudo engine, not only by the
    persistence hunter.
- **Driver / kernel-module integrity is a real engine** (`kernel_integrity`,
  contract row 37): Linux kernel taint bits, per-module taint from
  `/sys/module/*/taint`, `modules_disabled`, and unsigned image loads from
  Sysmon event ids 6/7 on Windows. Where `/proc/modules` is unreadable the
  engine says so instead of reporting "0 modules, clean".
- **Outcome-measuring engines run after the finding upsert** (`score_engine`,
  `report_engine`, `detection_gap`, `case_management`), so the score and the
  evidence report describe the sweep that just finished rather than the previous
  one.

### Fixes found by measuring against a real host

- SUID/SGID audit deduplicates by inode: on usrmerge systems `/bin/mount` and
  `/usr/bin/mount` are one binary, and were reported twice.
- SSH host-key size thresholds are per algorithm (ed25519 ≈ 400 B, RSA ≈ 2.4 KB),
  so valid key material is no longer flagged as truncated.
- Contract rows serve their specification on `/api/catalog` and
  `/api/catalog/{id}`, so the matrix and the detail page cannot disagree.

### Cross-platform correctness (found by CI annotations, not by guesswork)

The SOC host was written on Linux and its CI annotations exposed five real bugs
that only appear elsewhere. Each one is fixed at the cause, with a regression test:

- **`serve.py` could not print its own report on Windows.** A cp1252 console
  cannot encode Arabic titles, arrows or en dashes, so `--once` died with
  `UnicodeEncodeError` *after* a successful sweep. Streams are now UTF-8, and a
  new `--out <file>` writes the report straight to disk, so no terminal encoding
  sits between a sweep and its verifier.
- **`disk_health` claimed Windows and read `/proc/mounts`.** It now enumerates
  drives on Windows and degrades honestly when there is no mount table; the
  POSIX-only `df -Pi` inode pass is skipped where `df` does not exist.
- **`package_inventory` called `os.uname()`**, which does not exist on Windows, so
  an optional SBOM write failed the entire inventory. Guarded, with a hostname
  fallback.
- **`webshell_hunter` treated a root-only read as an engine failure.** A web root
  outside the read allow-list (e.g. `/var/www` on a runner) raised out of the
  guard and reported `error` with zero observations. Such roots are now counted
  and named; the engine degrades only when nothing readable is left.
- **`suid_audit` died listing `/etc/sudoers.d`** when the account could not read
  it - aborting a SUID result that had already been computed. Now reported as a
  stated limit: "not readable by this account".

### Honesty fixes in the sweep itself

- **A budget-deferred engine no longer looks like one that ran and found
  nothing.** The placeholder was being written into the store the console reads;
  it now stays in the sweep report and `coverage.deferred`, and the previous real
  result is preserved. The host-engine loop is extracted so this is unit-tested.
- **The CI sweep contract is a testable script** (`soc/scripts/ci_sweep_check.py`)
  instead of inline YAML: every registered engine must be either a measured state
  or an explicitly deferred one, the sets must be disjoint, counts must agree, no
  engine may error, and the five core engines must be `ok`. `tests/test_ci_contract.py`
  pins each clause with synthetic reports. Failures are emitted as check
  annotations, which stay readable even when runner logs are not.
- **`pytest` runs in-process in CI** (`soc/scripts/run_tests_ci.py`) with one
  annotation per failing test, and the signed package is published to a release
  from `main` only, so one release no longer holds two differently-stamped
  packages of identical code.

### Product shell

- Version unified at **1.3.0.0** across `Directory.Build.props`, both MSIX
  manifests, the API health/version DTOs, the WinUI footer/About/updater views,
  the SOC API, the packaging scripts and the CI stamping step
  (`1.3.0.<run>`). `scripts/check-version.py` fails if any of those drift.
- English + Arabic UI throughout the new views, in both the dark and the light
  palette.
- The captured Zeek corpus (12 logs, 1725 records) is committed again: the root
  `.gitignore`'s `*.log` rule had silently excluded it, so a fresh clone failed
  three network-engine tests for a reason unrelated to code.

## 1.0.0.0 — 2026-11-28

- First Store-submittable package: WinUI 3 / .NET 8 x64, native YARA 4.6,
  MITRE ATT&CK EDR, abuse.ch feeds, GeoIP radar, 1-click Windows hardening,
  AES-256-GCM quarantine, BECETTI AI in six languages.
