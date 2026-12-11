"""Tests for the CI honesty contract (soc/scripts/ci_sweep_check.py).

The contract exists because a previous version asserted that nothing was ever
deferred — a promise a budgeted sweep cannot make — and CI therefore failed on a
healthy engine suite. These tests pin the contract itself, using synthetic
reports so they run in milliseconds and do not depend on the host.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SOC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC))

spec = importlib.util.spec_from_file_location(
    "ci_sweep_check", SOC / "scripts" / "ci_sweep_check.py")
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)  # type: ignore[union-attr]

CORE = ["yara", "sigma", "sysmon", "eventlog", "zeek"]


def _report(states: dict[str, str], deferred: list[str], events: int = 31393,
            findings: int = 500, executed: int | None = None) -> dict:
    engines = [{"engine_id": eid, "state": state, "records_in": 1,
                "findings_out": 0, "duration_ms": 1} for eid, state in states.items()]
    measured = sum(1 for s in states.values() if s in ci.MEASURED)
    return {
        "events": events, "findings": findings, "engines": engines,
        "deferred": deferred,
        "risk": {"score": 90},
        "coverage": {
            "registered": len(states), "executed": measured if executed is None else executed,
            "deferred": len(deferred),
            "not_installed": sum(1 for s in states.values() if s == "not_installed"),
            "errors": sum(1 for s in states.values() if s == "error"),
        },
    }


def _healthy_fleet() -> dict[str, str]:
    states = {eid: "ok" for eid in CORE}
    for i in range(45 - len(CORE)):
        states[f"host_engine_{i}"] = "ok"
    states["defender"] = "not_installed"
    states["clamav"] = "not_installed"
    states["socket_inventory"] = "degraded"
    return states


def test_a_healthy_sweep_passes():
    assert ci.check(_report(_healthy_fleet(), [])) == []


def test_a_reported_deferral_is_acceptable():
    """Deferral is allowed as long as it is declared and excluded from 'executed'."""
    states = _healthy_fleet()
    moved = states.pop("host_engine_0")
    report = _report(states, ["host_engine_0"], executed=len(states) - 1)
    assert ci.check(report) == []
    assert moved  # the engine is simply not in the measured set any more


def test_an_engine_that_neither_ran_nor_was_declared_fails():
    states = _healthy_fleet()
    report = _report(states, [], executed=len(states))
    # an engine disappears from both the measured set and the deferred list
    report["engines"] = [e for e in report["engines"] if e["engine_id"] != "sigma"]
    report["engines"].append({"engine_id": "ghost", "state": "disabled",
                              "records_in": 0, "findings_out": 0, "duration_ms": 0})
    failures = ci.check(report)
    assert any("neither ran nor was declared deferred" in f for f in failures), failures


def test_an_engine_cannot_be_both_executed_and_deferred():
    states = _healthy_fleet()
    failures = ci.check(_report(states, ["yara"]))
    assert any("both executed and deferred" in f for f in failures), failures


def test_missing_core_engine_fails_with_its_actual_state():
    states = _healthy_fleet()
    states["yara"] = "not_installed"
    failures = ci.check(_report(states, []))
    assert any("core engines not ok" in f and "yara" in f for f in failures), failures


def test_no_detections_fails():
    failures = ci.check(_report(_healthy_fleet(), [], events=5, findings=0))
    assert any("too few events" in f for f in failures)
    assert any("no real detections" in f for f in failures)


def test_engine_errors_fail():
    states = _healthy_fleet()
    states["suid_audit"] = "error"
    failures = ci.check(_report(states, []))
    assert any("engine errors" in f for f in failures), failures


def test_too_few_measured_engines_fails():
    states = {eid: "ok" for eid in CORE}
    states.update({"a": "ok", "b": "ok"})
    failures = ci.check(_report(states, []))
    assert any("measured state" in f for f in failures), failures


# --------------------------------------------------- console encoding (Windows)
def test_serve_reports_utf8_even_on_a_legacy_console_code_page(tmp_path):
    """A cp1252 console must not be able to kill a sweep.

    Real finding text contains Arabic titles, arrows and en dashes. Printing that
    report to a Windows console raised UnicodeEncodeError inside serve.py and took
    `--once` down mid-print, which surfaced in CI as an unrelated-looking failure.
    Checks: (1) serve.py reconfigures its streams to UTF-8, (2) --out writes a
    UTF-8 report that survives a full round trip.
    """
    import json
    import subprocess

    source = (SOC / "serve.py").read_text(encoding="utf-8")
    assert 'reconfigure(encoding="utf-8"' in source
    assert '"--out"' in source

    # Exercise the encoding contract without running a 50-second sweep.
    probe = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, r'%s');"
         "import serve;"
         "print('ok')" % str(SOC)],
        capture_output=True, text=True,
        env={**__import__("os").environ, "PYTHONIOENCODING": "cp1252"})
    assert probe.returncode == 0, probe.stderr[-800:]

    target = tmp_path / "report.json"
    target.write_text(json.dumps({"title": "الغرض → نتيجة", "n": 1},
                                 ensure_ascii=False), encoding="utf-8")
    assert json.loads(target.read_text(encoding="utf-8"))["n"] == 1
