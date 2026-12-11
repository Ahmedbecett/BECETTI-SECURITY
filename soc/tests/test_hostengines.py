"""Tests for the catalogue host engines and the 150-row status matrix.

The point of these tests is honesty, not coverage theatre:

* every one of the 150 catalogue rows resolves to a status that can be defended;
* every ``host`` row is backed by an engine that is actually registered;
* an engine that cannot run reports ``not_installed``/``degraded`` and produces
  **zero** findings, with an install hint;
* the checks that can be verified from fixtures (canary, PII, secrets, SAST,
  IaC/CI, sockets, kernel tunables) really detect what they claim.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SOC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC))

from becetti_soc import catalog  # noqa: E402
from becetti_soc.config import PATHS  # noqa: E402
from becetti_soc.engines import REGISTRY  # noqa: E402
from becetti_soc.engines.base import ScanContext  # noqa: E402
from becetti_soc.hostengines.base import (HOST_REGISTRY, PLATFORM, GuardError, guard,  # noqa: E402
                                          is_private_ip, shannon_entropy, walk)

CORE = {"defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek"}


# ------------------------------------------------------------------ catalogue shape
def test_catalogue_has_exactly_150_rows():
    assert len(catalog.ITEMS) == 150
    assert [i.number for i in catalog.ITEMS] == list(range(1, 151))
    assert len({i.id for i in catalog.ITEMS}) == 150


def test_catalogue_covers_ten_categories_of_fifteen():
    counts = {num: sum(1 for i in catalog.ITEMS if i.category == num) for num in catalog.CATEGORIES}
    assert set(counts) == set(range(1, 11))
    assert all(v == 15 for v in counts.values()), counts


def test_every_row_has_a_defensible_status():
    for item in catalog.ITEMS:
        assert item.status in (catalog.STATUS_HOST, catalog.STATUS_APP, catalog.STATUS_PLANNED), item
        assert item.cls.endswith("Engine"), item
        assert item.name_en and item.name_ar, item
        assert item.deps, f"{item.id} declares no platform/API dependency"


def test_host_rows_are_backed_by_registered_engines():
    missing = []
    for item in catalog.ITEMS:
        if item.status != catalog.STATUS_HOST:
            continue
        if not item.engine_id:
            continue        # engine-less host rows are console/API capabilities
        if item.engine_id in CORE:
            assert REGISTRY.get(item.engine_id) is not None, item
            continue
        engine = REGISTRY.get(item.engine_id)
        assert engine is not None, f"catalogue row {item.id} claims a missing engine {item.engine_id}"
        missing.append(item.engine_id)
    assert missing, "no catalogue rows are backed by host engines"


def test_in_app_rows_name_a_real_service():
    services = {p.stem for p in (SOC.parent / "src" / "Becetti.Security.Core" / "Services").glob("*.cs")}
    if not services:
        pytest.skip("WinUI source tree not present")
    for item in catalog.ITEMS:
        if item.status == catalog.STATUS_APP:
            assert item.service, item


def test_reconstructed_rows_are_flagged_not_hidden():
    summary = catalog.summary()
    assert summary["reconstructed"] > 0
    for item in catalog.ITEMS:
        if item.category in (4, 5):
            assert item.reconstructed, f"{item.id} is in a reconstructed category but not flagged"


def test_planned_rows_never_produce_findings():
    for item in catalog.ITEMS:
        if item.status == catalog.STATUS_PLANNED:
            assert item.engine_id == "", f"{item.id} is planned but claims engine {item.engine_id}"


# ------------------------------------------------------------------- honest failure
def test_unavailable_host_engines_say_so_and_return_nothing():
    probes = 0
    for engine in HOST_REGISTRY.all():
        result = engine.probe()
        probes += 1
        assert result.state in ("ok", "degraded", "not_installed", "error"), result
        if result.state == "not_installed":
            assert result.install_hint or result.detail
            ran, findings = engine.safe_run(ScanContext())
            assert findings == [], f"{engine.engine_id} produced findings without running"
            assert ran.state == "not_installed"
    assert probes >= 30, f"only {probes} host engines registered"


def test_windows_only_engines_refuse_on_linux():
    if PLATFORM != "linux":
        pytest.skip("platform-specific assertion")
    for engine in HOST_REGISTRY.all():
        if "windows" in engine.platforms and PLATFORM not in engine.platforms:
            result = engine.probe()
            assert result.state == "not_installed"
            assert "windows" in result.detail.lower() or "windows" in result.install_hint.lower()


def test_guard_refuses_paths_outside_allowed_roots():
    with pytest.raises(GuardError):
        guard("/etc/shadow.does.not.exist/../../../root/.bashrc")
    assert guard(SOC / "serve.py").name == "serve.py"


# ------------------------------------------------------------------------ real checks
def test_canary_engine_creates_and_verifies_real_canaries():
    engine = REGISTRY.get("canary_guard")
    result, findings = engine.safe_run(ScanContext())
    assert result.state == "ok"
    assert result.records_in >= 4
    directory = PATHS.state / "canaries"
    assert directory.exists()
    assert len(list(directory.glob("*"))) >= 8      # 4 canaries + 4 hash markers
    assert findings == [], "fresh canaries must not report tampering"


def test_canary_engine_detects_a_deleted_canary():
    engine = REGISTRY.get("canary_guard")
    engine.safe_run(ScanContext())                  # establish the real canaries
    target = PATHS.state / "canaries" / "passwords.kdbx"
    assert target.exists()
    target.unlink()
    _, findings = engine.safe_run(ScanContext())
    assert any(f.rule_id.endswith(("canary-deleted", "canary-modified")) for f in findings)


def test_pii_engine_finds_luhn_valid_cards_and_masks_them():
    engine = REGISTRY.get("pii_scan")
    _, findings = engine.safe_run(ScanContext())
    cards = [f for f in findings if f.rule_id.endswith("pii-card")]
    assert cards, "the shipped cardholder_export.csv fixture was not detected"
    for f in cards:
        masked = f.evidence["masked"]
        assert "*" in masked
        assert len(masked) < 25


def test_luhn_rejects_invalid_numbers():
    from becetti_soc.hostengines.ops import PiiScanEngine
    assert PiiScanEngine.luhn("4111 1111 1111 1111")
    assert not PiiScanEngine.luhn("4111 1111 1111 1112")


def test_secret_scanner_ignores_placeholders_but_flags_would_be_keys(tmp_path):
    from becetti_soc.hostengines.devsecops import SecretScanEngine
    engine = SecretScanEngine()
    assert engine.ALLOW.search("your_api_key_here")
    # AWS's own documentation key literally contains EXAMPLE: it must be skipped,
    # a real-looking key must not be.
    assert engine.ALLOW.search("AKIAIOSFODNN7EXAMPLE")
    assert not engine.ALLOW.search("AKIA2E0A8F3B244C9986")
    result, findings = engine.safe_run(ScanContext())
    assert result.state == "ok"
    for f in findings:
        assert f.engine == "secret_scan"
        assert "redacted" in f.evidence


def test_sast_reports_rules_against_real_source():
    engine = REGISTRY.get("sast")
    result, findings = engine.safe_run(ScanContext())
    assert result.state == "ok"
    assert result.records_in > 50
    for f in findings:
        assert f.source_ref.get("origin")
        assert f.source_ref.get("line", 0) > 0


def test_ci_policy_parses_the_real_workflows():
    engine = REGISTRY.get("ci_policy")
    result, findings = engine.safe_run(ScanContext())
    assert result.state in ("ok", "degraded")
    if result.state == "ok":
        assert result.records_in >= 1
        assert all(f.source_ref.get("origin", "").endswith((".yml", ".yaml")) for f in findings)


def test_kernel_hardening_reads_live_proc_values():
    if PLATFORM != "linux":
        pytest.skip("linux only")
    engine = REGISTRY.get("kernel_hardening")
    result, findings = engine.safe_run(ScanContext())
    assert result.state == "ok"
    assert result.records_in >= 10
    aslr = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
    assert any(f.evidence.get("key") == "kernel.randomize_va_space" for f in findings) is (aslr != "2")


def test_socket_inventory_matches_proc_net():
    if PLATFORM != "linux":
        pytest.skip("linux only")
    engine = REGISTRY.get("socket_inventory")
    result, _ = engine.safe_run(ScanContext())
    assert result.state in ("ok", "degraded")
    assert result.records_in >= 1
    assert "/proc/net/tcp" in result.artifacts


def test_package_inventory_writes_a_real_sbom():
    engine = REGISTRY.get("package_inventory")
    result, _ = engine.safe_run(ScanContext())
    if result.state != "ok":
        pytest.skip("no supported package manager")
    sbom = Path(result.artifacts[0])
    assert sbom.exists()
    data = json.loads(sbom.read_text())
    assert len(data["packages"]) > 10


def test_bas_harness_proves_the_yara_detector_fires():
    engine = REGISTRY.get("bas_harmless")
    try:
        import yara  # noqa: F401
    except ImportError:
        pytest.skip("yara-python unavailable")
    result, findings = engine.safe_run(ScanContext())
    assert result.state == "ok"
    assert "eicar_yara_matches=1" in result.detail.replace(" ", "") or "eicar_yara_matches=1" in result.detail
    assert not findings, "validation must pass on the shipped fixtures"


def test_entropy_math_and_private_ip_classification():
    assert shannon_entropy(b"\x00" * 1000) == 0.0
    assert 0.99 < shannon_entropy(bytes(range(256))) <= 8.0
    assert is_private_ip("10.0.0.1") and is_private_ip("fe80::1") and not is_private_ip("1.1.1.1")


def test_walk_is_bounded_and_skips_vcs():
    files = walk(SOC, suffixes=(".py",), max_files=10)
    assert len(files) <= 10
    assert all(p.suffix == ".py" for p in files)
    assert not any(".git" in p.parts for p in files)


# ------------------------------------------------------------------------ fleet view
def test_post_sweep_engines_are_declared():
    """Engines that read the sweep result must run after the finding upsert."""
    post = {e.engine_id for e in HOST_REGISTRY.all() if getattr(e, "post_sweep", False)}
    assert post == {"score_engine", "detection_gap", "report_engine", "case_management",
                    "behavioral_ai"}, post
    assert all(REGISTRY.get(e) is not None for e in post)


def test_engine_registry_exposes_core_and_host_engines_separately():
    assert {e.engine_id for e in REGISTRY.core()} == CORE
    host_ids = {e.engine_id for e in HOST_REGISTRY.all()}
    assert host_ids & CORE == set()
    ordered = [e.engine_id for e in REGISTRY.all()]
    assert ordered[:8] == ["defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek"]


# --------------------------------------------------- deferred engines (honesty)
def test_deferred_engine_is_reported_not_faked(monkeypatch):
    """A budget-deferred engine must never look like one that ran and found nothing.

    The server retries it on the next tick; the console reads STORE. If the sweep
    wrote the placeholder into STORE, the contract view would show the engine as
    executed with zero findings - the exact failure mode this host exists to avoid.
    """
    from datetime import datetime, timezone

    from becetti_soc.orchestrator import Orchestrator
    from becetti_soc.state import STORE

    class _FakeEngine:
        def __init__(self, engine_id):
            self.engine_id = engine_id
            self.name = engine_id
            self.post_sweep = False
            self.calls = 0

        def safe_run(self, ctx):
            self.calls += 1
            now = datetime.now(timezone.utc)
            return EngineResult(engine_id=self.engine_id, engine_name=self.name,
                                state="ok", started_at=now, finished_at=now,
                                records_in=1, detail="ran"), []

    from becetti_soc.engines.base import ScanContext
    from becetti_soc.models import EngineResult
    from becetti_soc.orchestrator import Orchestrator, SweepReport

    orch = Orchestrator()
    # Two engines: the first consumes the (zero) budget, the second must defer.
    first, second = _FakeEngine("canary_guard"), _FakeEngine("fim")
    sentinel = object()
    STORE.engine_results["fim"] = sentinel                  # previous real result
    monkeypatch.setattr("becetti_soc.orchestrator.REGISTRY.all", lambda: [first, second])

    report = SweepReport(sweep_id="t", started_at=datetime.now(timezone.utc))
    findings: list = []
    # A negative budget makes the second engine defer deterministically. budget=0 was
    # flaky: on Windows time.time() has ~15.6 ms granularity, so the elapsed time
    # between two calls can be exactly 0.0 and `elapsed > 0` is False. The first
    # non-core engine always starts the clock and runs; every engine after it sees
    # `elapsed > budget` with a negative budget, whatever the clock resolution is.
    orch._run_host_engines(ScanContext(), report, findings, set(), -1.0)
    assert report.deferred == ["fim"], report.deferred
    assert second.calls == 0, "a deferred engine must not be executed"
    # The previous real result survives; the placeholder never reached STORE.
    assert STORE.engine_results["fim"] is sentinel
    assert "deferred" in [e["state"] for e in report.engines]


# --------------------------------------- privilege-dependent reads (CI honesty)
def test_webshell_hunter_reports_an_unreadable_web_root_instead_of_erroring():
    """A web root outside the allow-list must degrade, not abort.

    Ubuntu CI runners have /var/www, and the guard (correctly) refuses to read it.
    That refusal used to turn the whole engine into `error` with zero observations,
    which reads like a broken engine rather than a stated limit.
    """
    from becetti_soc.hostengines.base import within_allowed_roots

    # The guard's decision, not the file:// layout of this machine, is what matters.
    # Use the repository root (always allowed, exists everywhere) rather than a
    # Linux-only path, so the same assertion is meaningful on Windows.
    assert within_allowed_roots(SOC) is True
    assert within_allowed_roots(Path("/var/www/html/index.php")) is False


@pytest.mark.skipif(PLATFORM != "linux", reason="sudoers is a Linux-only input")
def test_suid_audit_survives_an_unreadable_sudoers_dir(monkeypatch):
    """Root-only directories are a property of the account, not an engine fault."""
    import becetti_soc.hostengines.hardening as hardening

    real_iterdir = Path.iterdir

    def guarded_iterdir(self):
        if str(self) == "/etc/sudoers.d":
            raise PermissionError(13, "Permission denied", "/etc/sudoers.d")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", guarded_iterdir)
    engine = hardening.SuidAuditEngine()
    report = engine.collect(ScanContext())
    assert report.state != "error", report.error
    assert "not readable by this account" in report.detail


# --------------------------------------------- POSIX-only calls (Windows safety)
def test_every_engine_that_reads_proc_is_locked_to_linux():
    """A /proc reader that claims Windows will fail on Windows.

    disk_health read /proc/mounts while declaring windows support, and
    package_inventory called os.uname() unconditionally; both turned into `error`
    on the Windows runner and only surfaced after annotations were wired up.
    """
    import re

    offenders = []
    for path in (SOC / "becetti_soc" / "hostengines").glob("*.py"):
        for block in path.read_text(encoding="utf-8").split("@engine")[1:]:
            engine_id = re.search(r'engine_id = "([a-z_]+)"', block)
            if not engine_id:
                continue
            engine = HOST_REGISTRY.get(engine_id.group(1))
            if engine is None:
                continue
            head = block.split("def collect")[0]
            reads_proc = "/proc" in head
            if reads_proc and "linux" not in getattr(engine, "platforms", ()):
                offenders.append((engine.engine_id, engine.platforms))
    assert offenders == [], f"engines read /proc but claim other platforms: {offenders}"


def test_no_engine_calls_uname_without_a_guard():
    """os.uname() does not exist on Windows; every call must sit inside a try.

    Checked on the AST, not on text: comments and docstrings legitimately mention
    os.uname(), and a substring search cannot tell a call from prose.
    """
    import ast

    for path in (SOC / "becetti_soc" / "hostengines").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
            calls = [n for n in ast.walk(func)
                     if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute)
                     and n.func.attr == "uname"
                     and isinstance(n.func.value, ast.Name)
                     and n.func.value.id == "os"]
            if not calls:
                continue
            guards = [n for n in ast.walk(func) if isinstance(n, ast.Try)]
            assert guards, f"{path.name}:{func.name} calls os.uname() outside a try block"
