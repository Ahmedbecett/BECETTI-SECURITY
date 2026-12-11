"""Category 10 (+ two data-protection rows) — the product's own surface, verified.

These engines inspect the console, the API and the deployment that is running
right now.  They are not marketing checks: each one parses a real file or reads a
real runtime structure, and reports a finding when the assertion fails — for
example a missing palette token, an English/Arabic string drift, or a sweeper
thread that stopped advancing.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import Counter
from pathlib import Path

from .base import (PATHS, REPO_ROOT, HostEngine, HostReport, engine, read_text)
from ..models import iso, utcnow

WEB = PATHS.web


@engine
class ScoreEngine(HostEngine):
    """Number 74: recomputes the posture score from live engine results."""

    engine_id = "score_engine"
    name = "Security score"
    description = "Recomputes risk and posture from the live engine results and findings."
    mitre_hint = "T1562 — measured defence posture"
    catalog_numbers = (74,)
    priority = 92
    est_seconds = 0.1
    post_sweep = True

    def collect(self, ctx) -> HostReport:
        from ..scoring import assess_posture, assess_risk
        from ..state import STORE

        report = HostReport()
        engines = STORE.engine_list()
        findings = STORE.finding_list()
        if not engines:
            report.state = "degraded"
            report.degraded_reason = "No engine results in this session yet."
            return report
        posture = assess_posture(engines, STORE.host_metrics)
        risk = assess_risk(findings, engines)
        report.observations = len(engines)
        report.metric("posture", posture.score)
        report.metric("grade", posture.grade)
        report.metric("risk", risk.score)
        report.metric("open_findings", len(findings))
        report.detail = (f"posture {posture.score}/100 ({posture.grade}), risk {risk.score}/100 "
                         f"({risk.level}) over {len(engines)} engines and {len(findings)} findings")
        # A weighted factor with no measurement is a missing driver, not a zero: the
        # grade is low because nobody looked, and that reason must be visible.
        blind = [f for f in posture.factors
                 if f.get("state") in ("not_installed", "pending") and f.get("weight", 0) > 0]
        if blind:
            report.findings.append(self.finding(
                rule_id="score-driver-missing", rule_name="Posture driver has no measurement",
                severity="medium",
                title=f"{len(blind)} weighted posture driver(s) were never measured",
                description=("These factors carry weight in the score but no engine produced a "
                             "value, so the grade rests on absence rather than evidence."),
                subject=", ".join(str(f.get("name") or f.get("engine")) for f in blind[:5]),
                technique="T1562", tactic="defense-evasion",
                evidence={"drivers": [{k: f.get(k) for k in ("name", "engine", "state", "weight")}
                                      for f in blind[:10]]},
                source_ref={"origin": "scoring.assess_posture", "key": "factors"}, confidence=90,
            ))
        if posture.score < 62:
            failing = [f for f in posture.factors if f["state"] in ("not_installed", "error", "pending")]
            report.findings.append(self.finding(
                rule_id="posture-below-c", rule_name="Posture below grade C",
                severity="high", title=f"Posture {posture.score}/100 (grade {posture.grade})",
                description=("The fleet does not cover enough of the estate for the console to "
                             "claim a hardened posture. The factors below are the exact gaps."),
                subject="posture", technique="T1562", tactic="defense-evasion",
                evidence={"score": posture.score, "grade": posture.grade,
                          "failing": failing[:8]},
                source_ref={"origin": "scoring.assess_posture", "key": "score"}, confidence=95,
            ))
        return report


@engine
class ReportEngine(HostEngine):
    """Number 75: serialises live evidence into CSV + HTML and measures the result."""

    engine_id = "report_engine"
    name = "Evidence reporting"
    description = "Builds the CSV and HTML evidence report from live findings and verifies it."
    catalog_numbers = (75,)
    priority = 94
    est_seconds = 1.0
    post_sweep = True

    def collect(self, ctx) -> HostReport:
        from ..reporting import build_csv, build_html_report
        from ..state import STORE

        report = HostReport()
        try:
            csv_text = build_csv(STORE)
            html_text = build_html_report(STORE)
        except Exception as exc:  # noqa: BLE001
            report.state = "error"
            report.error = f"{type(exc).__name__}: {exc}"
            return report
        out = PATHS.ensure_state() / "reports"
        out.mkdir(parents=True, exist_ok=True)
        stamp = utcnow().strftime("%Y%m%dT%H%M%S")
        (out / f"findings-{stamp}.csv").write_text(csv_text, encoding="utf-8")
        (out / f"findings-{stamp}.html").write_text(html_text, encoding="utf-8")
        rows = max(0, len(csv_text.strip().splitlines()) - 1)
        report.observations = rows
        report.metric("csv_bytes", len(csv_text))
        report.metric("html_bytes", len(html_text))
        report.metric("rows", rows)
        report.detail = (f"{rows} findings serialised to CSV ({len(csv_text)} B) and HTML "
                         f"({len(html_text)} B)")
        report.artifacts = [str(out / f"findings-{stamp}.csv"), str(out / f"findings-{stamp}.html")]
        if rows == 0 and STORE.sweep_count:
            report.findings.append(self.finding(
                rule_id="empty-report", rule_name="Evidence report has no rows",
                severity="medium", title="The generated report contains no findings",
                description=("A report with a header and zero rows means nothing was detected or "
                             "the store is empty; either way it is not evidence of a clean estate."),
                subject=str(out), technique="T1562", tactic="defense-evasion",
                evidence={"csv_bytes": len(csv_text)},
                source_ref={"origin": str(out), "check": "row-count"}, confidence=70,
            ))
        return report


@engine
class DetectionGapEngine(HostEngine):
    """Number 135: ATT&CK tactics with zero real detections."""

    engine_id = "detection_gap"
    name = "Detection gap analysis"
    description = "Maps real detections onto ATT&CK tactics and names the blind spots."
    mitre_hint = "TA0001-TA0043 — coverage measurement"
    catalog_numbers = (135,)
    priority = 93
    est_seconds = 0.2
    post_sweep = True

    #: The tactics the contract expects to have at least one telemetry source.
    EXPECTED = {
        "initial-access", "execution", "persistence", "privilege-escalation",
        "defense-evasion", "credential-access", "discovery", "lateral-movement",
        "collection", "exfiltration", "impact",
    }

    def collect(self, ctx) -> HostReport:
        from ..state import STORE

        report = HostReport()
        findings = [f for f in STORE.finding_list() if f.status != "closed"]
        observed = Counter(f.tactic for f in findings if f.tactic)
        report.observations = len(observed)
        report.metric("tactics_observed", len(observed))
        report.metric("findings", len(findings))
        report.detail = f"{len(observed)} ATT&CK tactics have at least one real detection"
        missing = sorted(self.EXPECTED - set(observed))
        if not findings:
            report.state = "degraded"
            report.degraded_reason = "No findings in this session, so no tactic can be observed yet."
        if findings and missing:
            report.findings.append(self.finding(
                rule_id="no-detection-tactic", rule_name="Tactic with no detection content",
                severity="medium",
                title=f"{len(missing)} ATT&CK tactics produced no detection",
                description=("Nothing in the current telemetry exercised these tactics. Either the "
                             "estate is genuinely quiet there or the detection content is absent — "
                             "the second is far more common."),
                subject=", ".join(missing[:6]), technique="TA0001", tactic="discovery",
                evidence={"missing": missing, "observed": dict(observed)},
                source_ref={"origin": "/api/attack", "check": "tactic-coverage"}, confidence=60,
            ))
        return report


@engine
class LiveConsoleEngine(HostEngine):
    """Number 136: the served UI must actually be the one in this repository."""

    engine_id = "live_console"
    name = "Live console"
    description = "Hashes the served SPA assets and checks the SSE wiring exists."
    catalog_numbers = (136,)
    priority = 95
    est_seconds = 0.3

    ASSETS = ("index.html", "styles.css", "lib.js", "app.js")

    def collect(self, ctx) -> HostReport:
        from .base import sha256_file

        report = HostReport()
        present, missing = [], []
        sizes = {}
        for name in self.ASSETS:
            path = WEB / name
            if path.exists():
                present.append(name)
                sizes[name] = path.stat().st_size
            else:
                missing.append(name)
        report.observations = len(present)
        report.metric("assets", len(present))
        report.metric("bytes", sum(sizes.values()))
        report.detail = (f"{len(present)}/{len(self.ASSETS)} SPA assets on disk "
                         f"({sum(sizes.values())} bytes)")
        for name in missing:
            report.findings.append(self.finding(
                rule_id="asset-missing", rule_name="Console asset missing",
                severity="high", title=f"web/{name} is missing",
                description="The server would return 404 for a file the SPA needs to boot.",
                subject=f"web/{name}", technique="T1562", tactic="defense-evasion",
                source_ref={"origin": str(WEB / name), "check": "exists"}, confidence=95,
            ))
        app_js = read_text(WEB / "app.js") + read_text(WEB / "lib.js")
        if present and "EventSource" not in app_js and "/api/stream" not in app_js:
            report.findings.append(self.finding(
                rule_id="sse-missing", rule_name="No live update channel in the UI",
                severity="medium", title="app.js has no SSE subscription",
                description="The console would only refresh on a timer.",
                subject="web/app.js", technique="T1562", tactic="defense-evasion",
                source_ref={"origin": str(WEB / "app.js"), "check": "EventSource"}, confidence=80,
            ))
        for name in present:
            report.artifacts.append(f"{name}:{sha256_file(WEB / name)[:12]}")
        return report


@engine
class ThemingEngine(HostEngine):
    """Number 137: both palettes exist and carry the contracted colour tokens."""

    engine_id = "theming"
    name = "Dark / light theming"
    description = "Verifies the dark and light palettes and the contracted palette values."
    catalog_numbers = (137,)
    priority = 96
    est_seconds = 0.3

    REQUIRED_DARK = {"bg": "#05080f", "panel": "#0a1120", "border": "#16203a"}
    CONTRACT = {"#0B1120": "spec background", "#111827": "spec card", "#1E293B": "spec border",
                "#3B82F6": "spec accent"}

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        css = read_text(WEB / "styles.css")
        if not css:
            report.state = "not_installed"
            report.error = "web/styles.css is not readable"
            return report
        has_light = bool(re.search(r'html\[data-theme="light"\]', css))
        has_dark = ":root" in css
        report.observations = css.count("--")
        report.metric("custom_properties", report.observations)
        report.metric("light_theme", has_light)
        report.detail = (f"{report.observations} custom properties; dark={has_dark}, light={has_light}")
        if not (has_dark and has_light):
            report.findings.append(self.finding(
                rule_id="theme-missing", rule_name="Theme branch missing",
                severity="medium", title="Only one colour scheme is defined",
                description="The contract requires a dark and a light palette.",
                subject="web/styles.css", technique="T1562", tactic="defense-evasion",
                source_ref={"origin": str(WEB / "styles.css"), "check": "data-theme"}, confidence=90,
            ))
        for token, label in self.CONTRACT.items():
            if token.lower() not in css.lower():
                report.findings.append(self.finding(
                    rule_id="palette-token", rule_name="Contracted palette token absent",
                    severity="low", title=f"{label} {token} is not used in the stylesheet",
                    description=("The 150-engine specification prescribes a fixed palette for the "
                                 "engine cards; this token is missing from the implementation."),
                    subject=token, technique="T1562", tactic="defense-evasion",
                    evidence={"token": token, "label": label},
                    source_ref={"origin": str(WEB / "styles.css"), "check": token}, confidence=85,
                ))
        return report


@engine
class BilingualEngine(HostEngine):
    """Number 138: the Arabic and English dictionaries must not drift."""

    engine_id = "bilingual"
    name = "Bilingual EN/AR UI"
    description = "Parses both i18n dictionaries and reports key drift and RTL wiring."
    catalog_numbers = (138,)
    priority = 97
    est_seconds = 0.3

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        src = read_text(WEB / "app.js")
        if not src:
            report.state = "not_installed"
            report.error = "web/app.js is not readable"
            return report
        m = re.search(r"const I18N = \{(.*?)\n  \};", src, re.S)
        if not m:
            report.state = "error"
            report.error = "I18N dictionary not found in app.js"
            return report
        body = m.group(1)
        if "ar: {" not in body:
            report.state = "degraded"
            report.degraded_reason = "No Arabic dictionary."
            return report
        en_part, ar_part = body.split("ar: {", 1)
        # Keys are "<name>: \"text\"" pairs. Anchoring on the quote (rather than
        # any word followed by a quote-able character) stops prose inside the
        # translations from being parsed as keys, which used to report phantom
        # drift such as 'real' or 'gradient'.
        key_re = re.compile(r'([A-Za-z0-9_]+):\s*"')
        # Only top-level keys: a key sits at the start of its line. Without the
        # anchor, "... block it for real:" inside a translation parses as a key
        # called 'real' and the engine reports drift that does not exist.
        line_key = re.compile(r'^\s{4,6}([A-Za-z0-9_]+):\s*"', re.M)
        en_keys = set(line_key.findall(en_part))
        ar_keys = set(line_key.findall(ar_part))
        if len(en_keys) < 20 or len(ar_keys) < 20:          # dictionary layout changed
            en_keys, ar_keys = set(key_re.findall(en_part)), set(key_re.findall(ar_part))
        rtl = 'dir = state.lang === "ar"' in src or 'dir="rtl"' in src
        report.observations = len(en_keys | ar_keys)
        report.metric("en_keys", len(en_keys))
        report.metric("ar_keys", len(ar_keys))
        report.metric("rtl", rtl)
        report.detail = f"{len(en_keys)} EN and {len(ar_keys)} AR strings, RTL wired={rtl}"
        for key in sorted(en_keys ^ ar_keys)[:20]:
            missing_in = "ar" if key in en_keys else "en"
            report.findings.append(self.finding(
                rule_id="i18n-drift", rule_name="Translation key drift",
                severity="low", title=f"'{key}' exists only in {missing_in.upper()}",
                description="The other locale would render the raw key at runtime.",
                subject=key, technique="T1562", tactic="defense-evasion",
                evidence={"key": key, "present_in": "en" if key in en_keys else "ar"},
                source_ref={"origin": str(WEB / "app.js"), "key": key}, confidence=90,
            ))
        if not rtl:
            report.findings.append(self.finding(
                rule_id="rtl-missing", rule_name="RTL direction not applied",
                severity="medium", title="Arabic layout direction is not set",
                description="Without dir=rtl the Arabic interface mirrors incorrectly.",
                subject="web/app.js", technique="T1562", tactic="defense-evasion",
                source_ref={"origin": str(WEB / "app.js"), "check": "dir"}, confidence=85,
            ))
        return report


@engine
class CommandPaletteEngine(HostEngine):
    """Number 139: the keyboard jump-to has to be wired, not decorative."""

    engine_id = "command_palette"
    name = "Command palette"
    description = "Verifies the Ctrl+K handler, the palette element and its route list."
    catalog_numbers = (139,)
    priority = 98
    est_seconds = 0.2

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        src = read_text(WEB / "app.js")
        html = read_text(WEB / "index.html")
        checks = {
            "element": 'id="cmdk"' in src or 'id="cmdk"' in html,
            # Real handler in app.js: (ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k"
            "shortcut": re.search(r'ev\.key\.toLowerCase\(\)\s*===\s*"k"', src) is not None,
            "routes": bool(re.search(r"const NAV = \[", src)),
        }
        report.observations = sum(checks.values())
        for k, v in checks.items():
            report.metric(k, v)
        report.detail = f"{sum(checks.values())}/{len(checks)} palette checks pass"
        for name, ok in checks.items():
            if not ok:
                report.findings.append(self.finding(
                    rule_id=f"palette-{name}", rule_name="Command palette incomplete",
                    severity="low", title=f"Command palette check failed: {name}",
                    description="A keyboard surface that is only declared but not wired is dead UI.",
                    subject=f"cmd-k:{name}", technique="T1562", tactic="defense-evasion",
                    source_ref={"origin": str(WEB / "app.js"), "check": name}, confidence=80,
                ))
        return report


@engine
class CaseManagementEngine(HostEngine):
    """Number 144: the finding lifecycle must not silently stall."""

    engine_id = "case_management"
    name = "Case management"
    description = "Audits the real open/acknowledged/closed lifecycle of every finding."
    catalog_numbers = (144,)
    priority = 99
    est_seconds = 0.2
    post_sweep = True

    #: A finding acknowledged but untouched for a week is a stalled case.
    STALE_HOURS = 168

    def collect(self, ctx) -> HostReport:
        from ..state import STORE

        report = HostReport()
        findings = STORE.finding_list()
        if not findings:
            report.state = "degraded"
            report.degraded_reason = "No findings to triage yet."
            return report
        states = Counter(f.status for f in findings)
        now = utcnow()
        stale = []
        for f in findings:
            if f.status == "acknowledged":
                age_h = (now - f.ts).total_seconds() / 3600
                if age_h > self.STALE_HOURS:
                    stale.append((f, round(age_h, 1)))
        report.observations = len(findings)
        for k, v in states.items():
            report.metric(k, v)
        report.detail = (f"{states.get('open', 0)} open, {states.get('acknowledged', 0)} "
                         f"acknowledged, {states.get('closed', 0)} closed")
        for f, age in stale[:12]:
            report.findings.append(self.finding(
                rule_id="stalled-case", rule_name="Acknowledged but never resolved",
                severity="medium", title=f"Stalled case: {f.title[:70]}",
                description=(f"This {f.severity} finding has been acknowledged for {age} hours. "
                             "Unresolved cases are how a real intrusion stays undetected."),
                subject=f.subject or f.rule_name, technique="T1562", tactic="defense-evasion",
                evidence={"status": f.status, "age_hours": age, "severity": f.severity},
                source_ref={"origin": f"/api/findings/{f.id}", "key": "status"}, confidence=70,
            ))
        return report


@engine
class SchedulerEngine(HostEngine):
    """Number 148: the autonomous sweeper must actually be ticking."""

    engine_id = "scheduler"
    name = "Scan scheduler"
    description = "Checks the live sweeper thread, its interval and the last tick age."
    catalog_numbers = (148,)
    priority = 100
    est_seconds = 0.1

    def collect(self, ctx) -> HostReport:
        from ..config import SETTINGS
        from ..orchestrator import ORCHESTRATOR
        from ..state import STORE

        report = HostReport()
        thread = getattr(ORCHESTRATOR, "_sweep_thread", None)
        alive = bool(thread and thread.is_alive())
        last = STORE.last_sweep
        age = None
        if last:
            from ..models import parse_ts
            ts = parse_ts(last)
            if ts:
                age = round((utcnow() - ts).total_seconds(), 1)
        sweeps = [t.name for t in threading.enumerate() if "sweeper" in t.name]
        report.observations = 1 + len(sweeps)
        report.metric("interval_s", SETTINGS.poll_seconds)
        report.metric("sweeps", STORE.sweep_count)
        report.metric("last_age_s", age)
        report.metric("thread_alive", alive)
        age_text = f"{age}s ago" if age is not None else "never"
        report.detail = (f"interval {SETTINGS.poll_seconds}s, {STORE.sweep_count} sweeps, "
                         f"sweeper thread alive={alive}, last tick {age_text}")
        if thread is not None and not alive:
            report.findings.append(self.finding(
                rule_id="sweeper-dead", rule_name="Sweep scheduler stopped",
                severity="high", title="The collection thread is not running",
                description=("No autonomous sweep is scheduled, so the console would freeze at "
                             "its last snapshot while still claiming to be live."),
                subject="scheduler", technique="T1562.001", tactic="defense-evasion",
                evidence={"thread": str(thread), "last_sweep": last},
                source_ref={"origin": "orchestrator.Sweeper", "key": "is_alive"}, confidence=90,
            ))
        elif age is not None and age > SETTINGS.poll_seconds * 6 + 60:
            report.findings.append(self.finding(
                rule_id="sweeper-stale", rule_name="Sweeps have stopped landing",
                severity="medium", title=f"Last sweep was {int(age)}s ago",
                description=f"The configured interval is {SETTINGS.poll_seconds}s.",
                subject="scheduler", technique="T1562.001", tactic="defense-evasion",
                evidence={"age_s": age, "interval_s": SETTINGS.poll_seconds},
                source_ref={"origin": "state.last_sweep", "key": "age"}, confidence=75,
            ))
        return report


@engine
class ApiGatewayEngine(HostEngine):
    """Number 149: the HTTP API is the product — verify its routes exist in code."""

    engine_id = "api_gateway"
    name = "API gateway"
    description = "Introspects the real route table and checks every documented endpoint."
    catalog_numbers = (149,)
    priority = 101
    est_seconds = 0.2

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        server_src = read_text(PATHS.root / "becetti_soc" / "server.py")
        if not server_src:
            report.state = "not_installed"
            report.error = "server.py is not readable"
            return report
        routes = sorted(set(re.findall(r'route == "(/api/[a-z/{}_-]+)"', server_src)))
        prefixes = sorted(set(re.findall(r'route\.startswith\("(/api/[a-z/{}_-]+)"\)', server_src)))
        documented = sorted(set(re.findall(r"^\s{2}(GET|POST)\s+(/api/[a-z/?{}_|=-]+)", server_src, re.M)))
        report.observations = len(routes) + len(prefixes)
        report.metric("exact_routes", len(routes))
        report.metric("prefix_routes", len(prefixes))
        report.metric("documented", len(documented))
        report.detail = (f"{len(routes)} exact and {len(prefixes)} pattern routes implemented; "
                         f"{len(documented)} documented in the module header")
        undocumented = [r for r in routes if not any(r.split("?")[0].rstrip("/") in d[1] for d in documented)]
        if undocumented:
            report.findings.append(self.finding(
                rule_id="undocumented-route", rule_name="Route implemented but not documented",
                severity="info", title=f"{len(undocumented)} endpoints are undocumented",
                description="An API surface nobody documents is one nobody reviews.",
                subject=", ".join(undocumented[:8]), technique="T1562", tactic="discovery",
                evidence={"undocumented": undocumented},
                source_ref={"origin": "becetti_soc/server.py", "check": "route-docstring"},
                confidence=80,
            ))
        return report
