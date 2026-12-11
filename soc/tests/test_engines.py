"""End-to-end tests for the BECETTI SOC engine host.

These are *verification* tests: they assert that real detections are produced by
the real engines from the real sample telemetry, and that engines which cannot
execute say so instead of inventing a verdict.

Run:  python -m pytest soc/tests -q          (or: python soc/tests/run_tests.py)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SOC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC))

from becetti_soc.config import PATHS  # noqa: E402
from becetti_soc.engines import REGISTRY  # noqa: E402
from becetti_soc.engines.base import ScanContext  # noqa: E402
from becetti_soc.ingest import load_artifact, load_evtx, load_sysmon_jsonl, load_zeek  # noqa: E402
from becetti_soc.models import Event, parse_ts  # noqa: E402
from becetti_soc.scoring import assess_posture, assess_risk, engine_health  # noqa: E402
from becetti_soc.sigma.engine import build_index, compile_condition, evaluate, load_rules  # noqa: E402

SYSMON = PATHS.telemetry / "sysmon" / "sysmon-mordor-mimikatz-2020-08-07.jsonl"
SYSMON_DC = PATHS.telemetry / "sysmon" / "sysmon-mordor-dc-2020-09-10.jsonl"
ZEEK_CONN = PATHS.telemetry / "zeek" / "NASHUA_conn.log"
EVTX_SEC = PATHS.telemetry / "windows" / "security.evtx"


# --------------------------------------------------------------------- fixtures
@pytest.fixture(scope="session")
def sigma_rules():
    rules, skipped = load_rules(PATHS.sigma_rules)
    assert rules, "no Sigma rules parsed"
    assert not skipped, f"Sigma rules failed to parse: {skipped[:3]}"
    return rules


@pytest.fixture(scope="session")
def sysmon_events():
    events = list(load_sysmon_jsonl(SYSMON))
    assert len(events) > 5000
    return events


@pytest.fixture(scope="session")
def dc_events():
    return list(load_sysmon_jsonl(SYSMON_DC))


# ------------------------------------------------------------------------ ingest
def test_parse_ts_accepts_real_formats():
    assert parse_ts("2020-08-07 14:32:22.692").year == 2020
    assert parse_ts("2020-11-02T04:12:58.211Z").tzinfo is not None
    assert parse_ts("1588205199.82437").year == 2020  # Zeek epoch
    assert parse_ts("") is None
    assert parse_ts("not-a-date") is None


def test_sysmon_capture_is_real_and_normalised(sysmon_events):
    channels = {e.channel for e in sysmon_events}
    assert "Microsoft-Windows-Sysmon/Operational" in channels
    assert "Security" in channels
    events = [e for e in sysmon_events if e.channel.startswith("Microsoft-Windows-Sysmon")]
    assert {e.event_id for e in events} & {"1", "3", "7", "10", "12", "13"}
    # evidence offsets must point at real lines in the file
    sample = events[0]
    line = SYSMON.read_text(encoding="utf-8", errors="replace").splitlines()[sample.line - 1]
    assert json.loads(line)["Channel"].startswith("Microsoft-Windows-Sysmon")


def test_evtx_binary_parsing_real_records():
    events = list(load_evtx(EVTX_SEC))
    assert len(events) > 1000
    assert {e.event_id for e in events} & {"4624", "4672", "1100", "4907"}
    assert all(e.origin.endswith("security.evtx") and e.line >= 1 for e in events)


def test_zeek_json_logs_parse_with_fields():
    events = list(load_zeek(ZEEK_CONN))
    assert len(events) > 400
    conn = events[0]
    assert conn.event_id == "conn"
    flat = conn.flat()
    assert flat.get("id_orig_h") == "10.0.1.6" and "id_resp_p" in flat
    # canonical Zeek aliases must resolve too (what SigmaHQ network rules use)
    assert flat.get("src_ip") == "10.0.1.6"
    assert conn.ts is not None


# ------------------------------------------------------------------------- sigma
def test_sigma_pack_is_the_real_sigmahq_pack(sigma_rules):
    assert len(sigma_rules) > 1200
    ids = [r.rule_id for r in sigma_rules]
    assert len(set(ids)) == len(ids), "duplicate rule ids in pack"
    assert any("powershell" in r.title.lower() for r in sigma_rules)
    # every rule must expose the compiled condition that produced it
    assert all(r.condition is not None and r.condition_src for r in sigma_rules)


@pytest.mark.parametrize("condition", [
    "selection and not filter",
    "selection or filter",
    "1 of selection_*",
    "all of them",
    "selection and (filter_a or filter_b)",
    "not 1 of filter_*",
    "keywords",
])
def test_sigma_condition_compiler(condition):
    blocks = ["selection", "selection_a", "filter", "filter_a", "filter_b", "keywords"]
    assert compile_condition(condition, blocks) is not None


def test_sigma_detects_real_credential_access(sigma_rules, dc_events):
    findings = list(evaluate(sigma_rules, dc_events, index=build_index(sigma_rules)))
    assert findings, "Sigma produced no detections on a known-malicious capture"
    titles = {f.rule_name.lower() for f in findings}
    assert any("ntds" in t or "credential" in t or "psexec" in t or "lsass" in t for t in titles), titles
    # every finding must be traceable to an event and offset
    for f in findings:
        assert f.source_ref.get("origin") and f.source_ref.get("line", 0) >= 1
        assert f.engine == "sigma"


def test_sigma_does_not_match_benign_event(sigma_rules):
    benign = Event(id="t1", source="sysmon", channel="Microsoft-Windows-Sysmon/Operational",
                   event_id="1", host="H", ts=parse_ts("2024-01-01T00:00:00Z"),
                   message="Process Create",
                   fields={"Image": "C:\\Windows\\System32\\notepad.exe",
                           "CommandLine": "notepad.exe C:\\Users\\a\\notes.txt",
                           "ParentImage": "C:\\Windows\\explorer.exe"})
    findings = list(evaluate(sigma_rules, [benign], index=build_index(sigma_rules)))
    assert findings == [], [f.rule_name for f in findings]


# ------------------------------------------------------------------------ engine
def test_every_engine_is_registered_and_probes_honestly():
    ids = [e.engine_id for e in REGISTRY.all()]
    # The eight telemetry engines keep their fixed order at the head of the fleet;
    # catalogue host engines follow them in priority order (see test_hostengines).
    assert ids[:8] == ["defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek"]
    assert len(ids) > 8, "catalogue host engines are not registered"
    for engine in REGISTRY.all():
        result = engine.probe()
        assert result.state in ("ok", "degraded", "not_installed", "error")
        if result.state == "not_installed":
            assert result.install_hint, f"{engine.engine_id} gave no install hint"
        if result.state == "ok":
            assert result.detail


def test_yara_compiles_the_bundled_and_community_rules():
    engine = REGISTRY.get("yara")
    result = engine.probe()
    if result.state == "not_installed":
        pytest.skip("YARA library unavailable on this host")
    stats = engine._compile_stats  # type: ignore[attr-defined]
    assert stats["rules"] > 100
    assert stats["files_failed"] == 0, stats["failures"]


def test_yara_matches_eicar():
    engine = REGISTRY.get("yara")
    if engine.probe().state == "not_installed":
        pytest.skip("YARA library unavailable on this host")
    ctx = ScanContext(targets=[PATHS.sample_files / "EICAR.com"])
    _, findings = engine.run(ctx)
    assert findings, "EICAR was not detected by the YARA pack"
    assert any("eicar" in (f.rule_name + f.rule_id).lower() for f in findings)


def test_sysmon_engine_detects_lsass_access(dc_events):
    engine = REGISTRY.get("sysmon")
    ctx = ScanContext(events=dc_events)
    result, findings = engine.run(ctx)
    assert result.state == "ok"
    assert result.records_in > 1000
    ids = {f.rule_id for f in findings}
    assert any(rule in ids for rule in ("sysmon:lsass-access", "sysmon:remote-thread",
                                        "sysmon:process-tampering", "sysmon:registry-persistence")), ids


def test_eventlog_engine_finds_log_clearing(dc_events):
    engine = REGISTRY.get("eventlog")
    result, findings = engine.run(ScanContext(events=dc_events))
    assert result.records_in > 0
    assert any(f.rule_id == "eventlog:log-cleared:1102" for f in findings), [f.rule_id for f in findings]


def test_eventlog_bruteforce_math_is_real():
    from becetti_soc.engines.event_log import BRUTEFORCE_THRESHOLD, _analyse
    from datetime import timedelta

    base = parse_ts("2024-03-01T10:00:00Z")
    events = []
    for i in range(BRUTEFORCE_THRESHOLD + 2):
        events.append(Event(
            id=f"e{i}", source="windows_security", channel="Security", event_id="4625",
            host="DC1", ts=base + timedelta(seconds=20 * i),
            fields={"TargetUserName": "administrator", "IpAddress": "10.0.0.66"},
        ))
    findings = _analyse(events)
    hits = [f for f in findings if f.rule_id == "eventlog:bruteforce-4625"]
    assert len(hits) == 1
    assert hits[0].evidence["count"] >= BRUTEFORCE_THRESHOLD
    assert hits[0].evidence["source"] == "10.0.0.66"


def test_zeek_beacon_and_fanout_detection():
    from datetime import timedelta
    from becetti_soc.engines.zeek_engine import _analyse

    base = parse_ts("2024-05-01T00:00:00Z")
    events = [
        Event(id=f"c{i}", source="zeek", channel="zeek:conn", event_id="conn",
              host="WS1", ts=base + timedelta(seconds=60 * i),
              fields={"id_orig_h": "10.0.0.5", "id_resp_h": "203.0.113.9",
                      "id_resp_p": "443", "duration": 0.2, "orig_bytes": 240, "resp_bytes": 900})
        for i in range(20)
    ]
    findings = _analyse(events)
    beacon = [f for f in findings if f.rule_id == "zeek:beacon-periodic"]
    assert beacon, [f.rule_id for f in findings]
    assert beacon[0].evidence["cv"] <= 0.22
    assert beacon[0].evidence["port"] == "443"


def test_zeek_engine_reads_captured_logs():
    engine = REGISTRY.get("zeek")
    result, findings = engine.run(ScanContext())
    assert result.state == "ok"
    assert result.records_in > 1000
    assert findings


def test_osquery_evaluates_pack_rules():
    engine = REGISTRY.get("osquery")
    result, findings = engine.run(ScanContext())
    assert result.records_in > 10
    assert any(f.rule_id == "osquery:suspicious_process" for f in findings)


def test_unavailable_engines_never_fabricate_findings():
    for engine in (REGISTRY.get("defender"), REGISTRY.get("clamav")):
        result, findings = engine.run(ScanContext(targets=[PATHS.sample_files / "EICAR.com"]))
        if result.state == "not_installed":
            assert findings == []
            assert result.install_hint
            assert result.detail


def test_scan_verdict_reports_missing_engines():
    from becetti_soc.orchestrator import Orchestrator

    orch = Orchestrator()
    report = orch.scan_targets([PATHS.sample_files / "EICAR.com"])
    assert report["verdict"] in ("malicious", "clean", "unknown")
    assert isinstance(report["engines_not_installed"], list)
    assert report["engines_executed"] + len(report["engines_not_installed"]) <= 3


# ------------------------------------------------------------------------ scoring
def test_risk_scoring_is_monotonic_and_discriminating():
    from becetti_soc.models import Finding

    class OK:
        state = "ok"

    def mk(n, sev):
        return [Finding(engine="x", rule_id=f"r{i}", rule_name="r", severity=sev, title="t") for i in range(n)]

    empty = assess_risk([], [OK()]).score
    medium = assess_risk(mk(2, "medium"), [OK()]).score
    critical = assess_risk(mk(3, "critical"), [OK()]).score
    assert empty < medium < critical <= 100
    assert 0 <= assess_risk(mk(400, "critical"), [OK()]).score <= 100


def test_posture_penalises_missing_engines():
    from becetti_soc.models import EngineResult, utcnow

    def res(eid, state):
        return EngineResult(engine_id=eid, engine_name=eid, state=state, started_at=utcnow())

    healthy = assess_posture([res(e, "ok") for e in
                              ("defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek")], {})
    blind = assess_posture([res("defender", "ok"), res("yara", "not_installed")], {})
    assert healthy.score == 100 and healthy.grade == "A"
    assert blind.score < 60
    health = engine_health([res("a", "ok"), res("b", "error")])
    assert health["ok"] == 1 and health["error"] == 1


# ---------------------------------------------------------------------- reporting
def test_reports_render_without_engines_running():
    from becetti_soc.reporting import build_csv, build_html_report, report_payload
    from becetti_soc.state import STORE

    payload = report_payload(STORE)
    assert "risk" in payload and "engines" in payload
    assert "severity,risk" in build_csv(STORE)
    html = build_html_report(STORE)
    assert "<table>" in html and "Engine execution record" in html


# --------------------------------------------------------------------------- API
def test_api_endpoints_serve_real_data():
    """Boot the orchestrator against the sample corpus and exercise the API layer."""
    from becetti_soc.orchestrator import Orchestrator
    from becetti_soc.state import STORE

    orch = Orchestrator()
    orch.boot()
    report = orch.sweep(full=True, auto_samples=True)
    assert report.events > 10000
    assert report.findings > 0
    assert STORE.finding_list()
    risk = assess_risk(STORE.finding_list(), STORE.engine_list())
    assert 0 <= risk.score <= 100
    # the finding window must carry engine + evidence provenance
    for f in STORE.finding_list()[:50]:
        assert f.engine in {e.engine_id for e in REGISTRY.all()}
        assert f.source_ref
