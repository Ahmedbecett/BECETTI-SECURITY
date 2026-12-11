"""Engine 3/8 — ClamAV (real ``clamscan`` / ``freshclam`` execution)."""

from __future__ import annotations

import re
import time
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..models import EngineResult, Finding, utcnow
from ..tooling import find_tool, probe_version, run_tool

INSTALL_HINT = (
    "Install Cisco Talos ClamAV: https://github.com/Cisco-Talos/clamav/releases "
    "(clamav-*-win-x64.zip) → extract to C:\\Program Files\\ClamAV, then run "
    "`freshclam` once to fetch the signature DB."
)

_FOUND_RE = re.compile(r"^(?P<path>.+?):\s+(?P<sig>[A-Za-z0-9_.\-]+)\s+FOUND$", re.M)
_INFECTED_RE = re.compile(r"^Infected files:\s*(?P<n>\d+)", re.M)
_SCANNED_RE = re.compile(r"^Scanned files:\s*(?P<n>\d+)", re.M)


class ClamAvEngine(Engine):
    engine_id = "clamav"
    name = "ClamAV"
    category = "content"
    description = "Cisco Talos signature engine with the host's real virus database."
    mitre_hint = "T1204.002 — malicious file execution"

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        exe = find_tool("clamav")
        fresh = find_tool("freshclam")
        if not exe:
            result.state = "not_installed"
            result.detail = "clamscan was not found on this host."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started)

        result.executable = exe
        ver = run_tool([exe, "--version"], timeout=60)
        result.version = ((ver["stdout"] or ver["stderr"]).strip().splitlines() or [""])[0][:160]
        result.command = ver["command"]
        db = _db_dir(exe)
        sig_count = _signature_count(db)
        result.state = "ok" if sig_count else "degraded"
        result.detail = (
            f"Signature DB {db} · {sig_count} signature entries"
            if sig_count else
            f"Engine present but no signature database at {db} — run freshclam."
        )
        if not sig_count:
            result.install_hint = (f"Run: {fresh or 'freshclam'} --stdout  (downloads ~250 MB of signatures)")
        result.artifacts = [str(db)]
        return self._finish(result, started)

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        exe = find_tool("clamav")
        if not exe:
            result.state = "not_installed"
            result.detail = "clamscan missing — no signature verdict was produced."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started), []

        targets = [Path(p) for p in ctx.targets if Path(p).exists()]
        if not targets and ctx.extra.get("auto_sample_dir"):
            targets = [Path(ctx.extra["auto_sample_dir"])]
        if not targets:
            result.state = "degraded"
            result.detail = "No scan target supplied."
            return self._finish(result, started), []

        findings: list[Finding] = []
        db = _db_dir(exe)
        result.executable = exe
        result.version = ((run_tool([exe, "--version"], timeout=60)["stdout"] or "").strip().splitlines() or [""])[0][:160]
        result.records_in = len(targets)

        for target in targets:
            res = run_tool([exe, "--no-summary", "--infected", "--stdout", "-d", str(db), str(target)],
                           timeout=1800)
            result.command = res["command"]
            result.exit_code = res["exit_code"]
            text = res["stdout"] or ""
            # clamscan exit codes: 0 clean, 1 virus found, 2 error.
            if res["exit_code"] == 1 or _FOUND_RE.search(text):
                for match in _FOUND_RE.finditer(text):
                    sig = match.group("sig")
                    findings.append(Finding(
                        engine=self.engine_id,
                        rule_id=f"clamav:{sig}",
                        rule_name=f"ClamAV {sig}",
                        severity=_severity_for(sig),
                        title=f"ClamAV signature hit: {sig}",
                        description=f"{match.group('path')} matched signature {sig}.",
                        subject=match.group("path"),
                        technique_ids=["T1204.002"],
                        evidence={"signature": sig, "database": str(db),
                                  "raw": text.strip()[:3000]},
                        source_ref={"tool": exe, "command": res["command"],
                                    "exit_code": res["exit_code"]},
                        confidence=93, ts=utcnow(),
                    ))
            elif res["exit_code"] not in (0,):
                result.state = "degraded"
                result.error = (result.error + " " + (res["error"] or ""))[:1500]

        result.detail = (f"clamscan over {len(targets)} target(s) with DB {db}; "
                         f"{len(findings)} signature hit(s).")
        result.artifacts = [str(db)]
        return self._finish(result, started, findings), findings


def _db_dir(exe: str) -> Path:
    p = Path(exe).resolve().parent
    for candidate in (p / "database", p.parent / "share" / "clamav", Path("/var/lib/clamav"),
                      Path("C:/Program Files/ClamAV/database")):
        if candidate.exists():
            return candidate
    return p / "database"


def _signature_count(db: Path) -> int:
    if not db.exists():
        return 0
    total = 0
    for pattern in ("*.cvd", "*.cld", "*.hdb", "*.hsb", "*.ndb", "*.ldb", "*.sdb"):
        for f in db.glob(pattern):
            try:
                # CVD/CLD headers carry the signature count; plain DBs count lines.
                if f.suffix in (".cvd", ".cld"):
                    with f.open("rb") as fh:
                        head = fh.read(512)
                    marker = head.find(b":")
                    digits = re.findall(rb"\d{4,}", head[:200])
                    total += int(digits[0]) if digits else 1
                else:
                    with f.open("rb") as fh:
                        total += sum(1 for _ in fh)
            except OSError:
                continue
    return total


def _severity_for(sig: str) -> str:
    low = sig.lower()
    if any(k in low for k in ("ransom", "banker", "stealer", "keylog", "backdoor", "rootkit")):
        return "critical"
    if any(k in low for k in ("trojan", "worm", "exploit", "mirai", "botnet", "miner")):
        return "high"
    if "eicar" in low or "test" in low:
        return "low"
    return "medium"


REGISTRY.register(ClamAvEngine())
