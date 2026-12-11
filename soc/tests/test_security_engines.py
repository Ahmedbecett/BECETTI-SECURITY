"""Tests for the inbound-threat engines and the behavioural analytics engine.

These tests keep the honesty contract under pressure: real fixtures must be
detected with reproducible evidence, clean controls must stay silent, and an
engine with nothing to scan must say ``degraded`` and produce ZERO findings.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SOC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC))

from becetti_soc.engines import REGISTRY  # noqa: E402
from becetti_soc.engines.base import ScanContext  # noqa: E402
from becetti_soc.hostengines.inbound import (  # noqa: E402
    EmailSecurityEngine, MacroDocScannerEngine, WebGuardEngine, analyse_url,
)
from becetti_soc.hostengines.behavioral import BehavioralAiEngine  # noqa: E402
from becetti_soc.models import Finding  # noqa: E402
from becetti_soc.state import STORE  # noqa: E402

FIXTURES = SOC / "samples" / "files"
MAIL = FIXTURES / "mail"
DOCS = FIXTURES / "docs"
URLS = FIXTURES / "urls"


# ---------------------------------------------------------------- registry
def test_new_engines_are_registered_with_honest_metadata():
    for engine_id, cls in (("email_security", EmailSecurityEngine),
                           ("web_guard", WebGuardEngine),
                           ("macro_scanner", MacroDocScannerEngine),
                           ("behavioral_ai", BehavioralAiEngine)):
        engine = REGISTRY.get(engine_id)
        assert engine is not None, engine_id
        assert isinstance(engine, cls)
        assert engine.name and engine.description
        result = engine.probe()
        assert result.state == "ok", result


# --------------------------------------------------------------- URL unit
def test_analyse_url_flags_dangerous_schemes_and_obfuscation():
    verdicts = analyse_url("javascript:alert(document.cookie)")
    assert verdicts and verdicts[0]["severity"] == "critical"
    ids = {v["rule_id"] for v in analyse_url("http://user@192.168.1.10:8443/login")}
    assert "url.at_obfuscation" in ids
    assert "url.ip_literal" in ids
    assert "url.unusual_port" in ids


def test_analyse_url_flags_homographs_and_brand_lures():
    ids = {v["rule_id"] for v in analyse_url("https://xn--micrsoft-9ib.com/account")}
    assert "url.punycode" in ids
    ids = {v["rule_id"] for v in analyse_url("http://paypal.com.secure-update-check.ru/login/verify")}
    assert "url.brand_subdomain" in ids
    assert "url.http_credential" in ids


def test_analyse_url_leaves_normal_https_alone():
    verdicts = [v for v in analyse_url("https://github.com/Ahmedbecett/BECETTI-SECURITY")
                if v["severity"] in ("critical", "high")]
    assert verdicts == []


def test_analyse_url_flags_double_extension_downloads():
    ids = {v["rule_id"] for v in analyse_url("https://cdn.example-files.top/report.pdf.exe")}
    assert "url.double_extension" in ids


# -------------------------------------------------------------- email engine
def test_email_engine_detects_the_phishing_message():
    engine = EmailSecurityEngine()
    report = engine.collect(ScanContext(extra={"mail_dirs": [str(MAIL)]}))
    assert report.state == "ok"
    rules = {f.rule_id for f in report.findings if "phish_credential_lure" in f.subject}
    # authentication failure triad
    assert any(r.startswith("email_security:auth.spf_fail") for r in rules)
    assert any(r.startswith("email_security:auth.dkim_fail") for r in rules)
    assert any(r.startswith("email_security:auth.dmarc_fail") for r in rules)
    # hijack + lure + payload
    assert "email_security:spoof.reply_to" in rules
    assert "email_security:lure.language" in rules
    assert "email_security:attach.double_extension" in rules
    # every finding carries reproducible evidence
    for f in report.findings:
        assert f.source_ref.get("file"), f
        assert f.confidence > 0


def test_email_engine_keeps_the_legit_message_quiet():
    engine = EmailSecurityEngine()
    report = engine.collect(ScanContext(extra={"mail_dirs": [str(MAIL)]}))
    noisy = [f for f in report.findings
             if "legit_notification" in f.subject and f.severity in ("critical", "high")]
    assert noisy == []
    # the passing authentication chain is never misreported as failed
    assert not any("legit_notification" in f.subject and "auth." in f.rule_id and "fail" in f.rule_id
                   for f in report.findings)


def test_email_engine_reports_spoofed_display_name_and_softfail():
    engine = EmailSecurityEngine()
    report = engine.collect(ScanContext(extra={"mail_dirs": [str(MAIL)]}))
    rules = {f.rule_id for f in report.findings if "spoofed_invoice" in f.subject}
    assert "email_security:auth.spf_softfail" in rules
    assert "email_security:auth.dmarc_fail" in rules


def test_email_engine_degrades_without_mail_and_finds_nothing():
    engine = EmailSecurityEngine()
    report = engine.collect(ScanContext(extra={"mail_dirs": ["/nonexistent-mail-dir"]}))
    # the repository sample mailbox is still scanned by default — so use a
    # monkeypatched empty target list instead for the honest-zero contract.
    engine2 = EmailSecurityEngine()
    engine2._mail_targets = lambda ctx: []   # type: ignore[method-assign]
    empty = engine2.collect(ScanContext())
    assert empty.state == "degraded"
    assert empty.findings == []
    assert empty.degraded_reason
    assert report.observations >= 1  # the sample mailbox is real input


# ------------------------------------------------------------- macro engine
def test_macro_scanner_detects_the_real_macro_document():
    engine = MacroDocScannerEngine()
    report = engine.collect(ScanContext(extra={"doc_dirs": [str(DOCS)]}))
    rules = {f.rule_id for f in report.findings if "invoice_macro" in f.subject}
    assert "macro_scanner:vbaproject_present" in rules
    assert "macro_scanner:auto_exec" in rules
    assert "macro_scanner:suspicious_api" in rules
    assert report.metrics["documents_scanned"] >= 2


def test_macro_scanner_keeps_the_clean_document_quiet():
    engine = MacroDocScannerEngine()
    report = engine.collect(ScanContext(extra={"doc_dirs": [str(DOCS)]}))
    assert not any("notes_clean" in f.subject for f in report.findings)


def test_macro_scanner_degrades_without_documents():
    engine = MacroDocScannerEngine()
    engine.collect  # sanity
    e = MacroDocScannerEngine()
    import becetti_soc.hostengines.inbound as inbound
    original = inbound.walk
    inbound.walk = lambda *a, **k: []
    try:
        empty = e.collect(ScanContext(extra={"doc_dirs": ["/nonexistent-docs"]}))
    finally:
        inbound.walk = original
    assert empty.state == "degraded"
    assert empty.findings == []


# -------------------------------------------------------------- web engine
def test_web_guard_analyses_the_real_feed_and_flags_lures():
    engine = WebGuardEngine()
    report = engine.collect(ScanContext(extra={"url_sources": [str(URLS / "feed.txt")]}))
    assert report.state == "ok"
    subjects = " ".join(f.subject for f in report.findings)
    assert "paypal.com.secure-update-check.ru" in subjects
    assert "xn--micrsoft-9ib.com" in subjects
    assert "192.168.50.100" in subjects
    # the safe control entry is never flagged critical/high
    assert not [f for f in report.findings
                if "github.com/notifications" in f.subject and f.severity in ("critical", "high")]


# ---------------------------------------------------------- behavioral engine
_SEED = {"n": 0}


def _seeded_finding(rule: str, host: str, tactic: str, ts: datetime, severity: str = "high",
                    dedupe: str = "") -> Finding:
    _SEED["n"] += 1
    f = Finding(engine="sigma", rule_id=rule, rule_name=rule, severity=severity,  # type: ignore[arg-type]
                title=f"{rule} on {host} #{_SEED['n']}", host=host, tactic=tactic,
                subject=f"{rule}-subject-{_SEED['n']}",
                technique_ids=["T1059"], ts=ts)
    f.dedupe_key = dedupe or f"seed-{_SEED['n']}"
    return f


def test_behavioral_engine_degrades_on_an_empty_store():
    STORE.findings.clear()
    engine = BehavioralAiEngine()
    report = engine.collect(ScanContext())
    assert report.state == "degraded"
    assert report.findings == []


def test_behavioral_engine_builds_a_correlation_story():
    STORE.findings.clear()
    base = datetime.now(timezone.utc) - timedelta(hours=2)
    STORE.upsert_findings([
        _seeded_finding("proc.mimikatz", "WORKSTATION5", "execution", base, "critical"),
        _seeded_finding("persist.runkey", "WORKSTATION5", "persistence", base + timedelta(minutes=12), "high"),
        _seeded_finding("cred.dcsync", "WORKSTATION5", "credential-access", base + timedelta(minutes=40), "critical"),
    ])
    engine = BehavioralAiEngine()
    report = engine.collect(ScanContext())
    stories = [f for f in report.findings if f.rule_id == "behavioral_ai:correlation.story"]
    assert stories, report.detail
    story = stories[0]
    assert "WORKSTATION5" in story.subject
    assert "execution" in story.description and "persistence" in story.description
    # the recommended action is one of the platform's real response types
    assert any(action in story.description for action in
               ("isolate", "kill_process", "quarantine_file", "block_ip"))
    assert report.metrics["correlation_stories"] >= 1


def test_behavioral_engine_damps_recurring_findings():
    STORE.findings.clear()
    now = datetime.now(timezone.utc)
    # Alert fatigue: the same rule hitting the same host three times (three
    # distinct subjects) versus one rule that fired once and only once.
    STORE.upsert_findings([
        _seeded_finding("noise.rule", "HOST1", "execution", now, "low"),
        _seeded_finding("noise.rule", "HOST1", "execution", now, "low"),
        _seeded_finding("noise.rule", "HOST1", "execution", now, "low"),
        _seeded_finding("unique.rule", "HOST2", "execution", now, "low"),
    ])
    engine = BehavioralAiEngine()
    report = engine.collect(ScanContext())
    assert report.metrics["findings_total"] == 4
    assert report.metrics["findings_new"] == 1
    assert report.metrics["findings_recurring"] == 3
    assert "new" in report.detail and "recurring" in report.detail


def test_behavioral_engine_detects_a_rate_anomaly():
    STORE.findings.clear()
    now = datetime.now(timezone.utc)
    seed = []
    # quiet baseline: one event per hour for six hours…
    for h in range(6, 1, -1):
        seed.append(_seeded_finding("quiet.rule", "HOST3", "discovery", now - timedelta(hours=h)))
    # …then a burst of 14 in the current hour.
    for i in range(14):
        seed.append(_seeded_finding("quiet.rule", "HOST3", "discovery", now - timedelta(minutes=i)))
    STORE.upsert_findings(seed)
    engine = BehavioralAiEngine()
    report = engine.collect(ScanContext())
    anomalies = [f for f in report.findings if f.rule_id == "behavioral_ai:anomaly.rate"]
    assert anomalies, report.detail
    assert "quiet.rule" in anomalies[0].subject
    assert "z-score" in anomalies[0].description
    assert report.metrics["rate_anomalies"] >= 1


def test_behavioral_summary_names_real_counts():
    STORE.findings.clear()
    now = datetime.now(timezone.utc)
    STORE.upsert_findings([
        _seeded_finding("a", "H1", "execution", now, "critical"),
        _seeded_finding("b", "H2", "persistence", now, "high"),
    ])
    engine = BehavioralAiEngine()
    report = engine.collect(ScanContext())
    assert "2 findings" in report.detail
    assert "1 critical" in report.detail
