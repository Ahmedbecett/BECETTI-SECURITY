"""Tests for the authored specification of items 36-75.

The brief the product was built against listed items 1-35 and 76-150, so 40 rows
had no text.  ``becetti_soc/spec`` supplies it.  These tests exist because the
whole value of that text is that it is *true*:

* every authored row really is one of the 40 missing rows;
* every row has a purpose in both languages, real data sources, at least one
  detection rule with a valid severity, acceptance tests and stated limits;
* a rule id quoted in the spec is a rule id the named engine can actually emit;
* the generated document agrees with the data, and the generator refuses to write
  a document that would claim a detection nobody implemented.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SOC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC))

from becetti_soc import catalog, spec  # noqa: E402

AUTHORED = range(36, 76)
SEVERITIES = {"critical", "high", "medium", "low", "info", "from-rule"}


def test_spec_covers_exactly_the_missing_rows():
    assert sorted(spec.SPEC) == list(AUTHORED)
    assert len(spec.SPEC) == 40
    assert not any(n in spec.SPEC for n in (1, 35, 76, 150))


def test_every_authored_row_is_flagged_in_the_catalogue():
    for number in AUTHORED:
        item = catalog.get(f"e{number:03d}")
        assert item is not None, number
        assert item.reconstructed, f"{item.id} lost its provenance flag"
        assert item.number == number


def test_every_row_has_a_complete_body():
    for number in AUTHORED:
        entry = spec.get(number)
        assert entry, number
        assert len(entry["purpose"]) > 60, number
        assert len(entry["purpose_ar"]) > 30, number
        assert entry["platform"], number
        assert len(entry["inputs"]) >= 2, number
        assert entry["acceptance"], number
        assert entry["limits"], number
        assert len(entry["detections"]) >= 1, number


def test_detection_rules_are_well_formed():
    for number in AUTHORED:
        for rule_id, severity, condition in spec.get(number)["detections"]:
            assert severity in SEVERITIES, (number, rule_id, severity)
            assert rule_id and " " not in rule_id, (number, rule_id)
            assert len(condition) > 10, (number, rule_id)
            assert all(ord(ch) < 128 for ch in rule_id), (number, rule_id)


def test_running_engines_really_implement_the_rules_the_spec_quotes():
    """The load-bearing test: a quoted rule id must exist in the engine's source."""
    for number in AUTHORED:
        item = catalog.get(f"e{number:03d}")
        if item.status != catalog.STATUS_HOST or not item.engine_id:
            continue
        available = spec._rule_ids_in_source(item.engine_id)
        assert available, f"{item.engine_id} produced no rule ids to check against"
        for rule_id, _sev, _cond in spec.get(number)["detections"]:
            if rule_id.startswith("sigma:"):
                continue
            rule_id = rule_id.rstrip(":")
            prefix_match = any(rule_id.startswith(p[:-1]) for p in available if p.endswith("*"))
            assert (rule_id in available
                    or rule_id.split(":")[0] in available
                    or prefix_match), (
                f"{item.id} quotes '{rule_id}' but {item.engine_id} cannot emit it "
                f"(has {sorted(available)[:8]})")


def test_validate_reports_nothing():
    assert spec.validate() == []


def test_summary_counts_are_consistent():
    totals = spec.summary()
    assert totals["authored"] == 40
    assert totals["range"] == [36, 75]
    assert totals["detections"] == sum(len(e["detections"]) for e in spec.SPEC.values())
    assert totals["acceptance_criteria"] >= 40
    assert sum(totals["by_severity"].values()) == totals["detections"]


def test_generator_writes_a_document_that_matches_the_data(tmp_path):
    out = tmp_path / "ENGINE-SPEC.md"
    result = subprocess.run(
        [sys.executable, str(SOC / "scripts" / "gen_spec.py"), "--out", str(out)],
        capture_output=True, text=True, cwd=SOC, timeout=120)
    assert result.returncode == 0, result.stderr
    text = out.read_text(encoding="utf-8")
    assert "## 36." in text and "## 75." in text
    for number in AUTHORED:
        assert f"`e{number:03d}`" in text, number
    # The Arabic purpose line must survive the render.
    assert "الغرض (AR)" in text
    # And a sample rule id from a host engine.
    assert "tainted-forced-module" in text


def test_generator_check_mode_passes():
    result = subprocess.run(
        [sys.executable, str(SOC / "scripts" / "gen_spec.py"), "--check"],
        capture_output=True, text=True, cwd=SOC, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "spec holds" in result.stdout


def test_a_quoted_rule_that_does_not_exist_is_caught(monkeypatch):
    """Prove the check can fail: pretend row 37 quotes a rule nobody wrote.

    ``validate`` reads ``SPEC`` from this module's globals, so patching that
    attribute is enough — and if the check ever stops consulting the engine
    source, this test goes green for the wrong reason and the real suite fails.
    """
    broken = dict(spec.SPEC)
    entry = dict(broken[37])
    # Not a "tainted-*" id: the kernel engine really does emit that whole family,
    # so the check would legitimately accept it.
    entry["detections"] = [("governance-a-rule-nobody-wrote", "high", "never happens")]
    broken[37] = entry
    monkeypatch.setitem(spec.__dict__, "SPEC", broken)
    problems = spec.validate()
    assert any("governance-a-rule-nobody-wrote" in p for p in problems), problems


def test_kernel_integrity_engine_is_the_backing_engine_for_item_37():
    item = catalog.get("e037")
    assert item.status == catalog.STATUS_HOST
    assert item.engine_id == "kernel_integrity"
    from becetti_soc.engines import REGISTRY
    assert REGISTRY.get("kernel_integrity") is not None


@pytest.mark.parametrize("number", [36, 45, 53, 66, 72, 75])
def test_sample_rows_have_arabic_and_limits(number):
    entry = spec.get(number)
    assert any("\u0600" <= ch <= "\u06ff" for ch in entry["purpose_ar"])
    limits = " ".join(entry["limits"]).lower()
    assert any(k in limits for k in ("never", "not ", "no ", "refuse", "cannot", "read-only",
                                     "requires", "only ")), limits
