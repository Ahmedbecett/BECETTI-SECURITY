"""Host engines — the checks that run on the machine itself.

The original eight engines analyse telemetry artefacts (evtx, sysmon jsonl, zeek
logs, yara rules).  The catalogue contracts 150 engines, most of which are *host*
checks: read a sysctl, hash a canary, parse a Dockerfile, walk a source tree.

This package implements those as first-class engines with exactly the same
honesty contract as the original eight:

* every engine declares the platform and the tooling it needs.  If a requirement
  is absent the engine reports ``not_installed`` (or ``degraded``) together with
  an install hint and produces **zero** findings;
* every finding carries a ``source_ref`` describing the real file, line, key or
  command it was derived from, so a reviewer can reproduce it by hand;
* engines are strictly read-only.  They may read files under the allowed roots
  below and they may inspect the process table / procfs, nothing else.  The only
  writes any engine performs go to the SOC state directory, and only the canary
  and FIM engines do that (to create and baseline their own artefacts);
* a per-sweep time budget keeps the console responsive: engines that could not
  run are reported as ``deferred`` and picked up on the next tick, never faked.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Sequence

from ..config import PATHS, SETTINGS
from ..models import EngineResult, Finding, utcnow
from ..engines.base import Engine, ScanContext

PLATFORM = "windows" if os.name == "nt" else ("macos" if platform.system().lower() == "darwin" else "linux")
REPO_ROOT = PATHS.root.parent          # the repository the console runs from
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0

#: Directories a host engine may read.  Anything outside is refused by
#: :func:`guard`, which turns a path escape into a visible engine error instead of
#: a silent read of something unrelated.
ALLOWED_ROOTS: tuple[Path, ...] = tuple(
    p for p in (
        REPO_ROOT, Path("/etc"), Path("/usr/lib"), Path("/lib"), Path("/usr/share/doc"),
        Path("/var/log"),
        Path("/var/spool/cron"), Path("/proc"), Path("/sys"), Path("/tmp"), Path.home(),
        Path("C:/Windows/System32/drivers/etc"), Path("C:/ProgramData"),
    ) if p.exists()
)

#: Files larger than this are never read whole by a host engine.
MAX_READ = 8 * 1024 * 1024


class GuardError(RuntimeError):
    """Raised when an engine tries to read outside its allowed roots."""


def guard(path: Path | str) -> Path:
    """Allow-list check on the *lexical* path; a resolved path is never followed.

    Symlinks are deliberately not resolved: on real systems /etc/systemd units are
    symlinked to /dev/null (masked), and following that link would let a caller
    escape the allow-list.  Engines read through the lexical path instead.
    """
    p = Path(path)
    absolute = p if p.is_absolute() else (Path.cwd() / p)
    lexical = Path(os.path.normpath(str(absolute)))
    for root in ALLOWED_ROOTS:
        try:
            lexical.relative_to(root.absolute())
            return lexical
        except ValueError:
            continue
    raise GuardError(f"refusing to read outside allowed roots: {p}")


def within_allowed_roots(path: Path | str) -> bool:
    """True when ``guard`` would accept this path (no exception, no I/O)."""
    try:
        guard(path)
        return True
    except GuardError:
        return False


def read_text(path: Path | str, limit: int = MAX_READ) -> str:
    """Read a real file, refusing paths outside the allowed roots."""
    p = guard(path)
    try:
        if p.stat().st_size > limit:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                return fh.read(limit)
        return p.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return ""


def read_bytes(path: Path | str, limit: int = MAX_READ) -> bytes:
    p = guard(path)
    try:
        return p.read_bytes()[:limit]
    except OSError:
        return b""


def walk(root: Path | str, suffixes: Iterable[str] | None = None, max_files: int = 4000,
         skip: Sequence[str] = (".git", "node_modules", "__pycache__", ".state", ".venv", "dist", "build"),
         max_bytes: int = MAX_READ) -> list[Path]:
    """Bounded, deterministic directory walk.  Never follows symlinked dirs."""
    base = guard(root)
    wanted = {s.lower() for s in suffixes} if suffixes else None
    out: list[Path] = []
    if not base.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not d.startswith("."))
        for name in sorted(filenames):
            if wanted is not None and Path(name).suffix.lower() not in wanted:
                continue
            p = Path(dirpath) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                continue
            out.append(p)
            if len(out) >= max_files:
                return out
    return out


def tool(name: str) -> str | None:
    return shutil.which(name)


def run(args: Sequence[str], timeout: int = 30) -> dict:
    """Run a real command with a hard timeout.  Never uses a shell."""
    cmd = " ".join(str(a) for a in args)
    if not args:
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmd,
                "error": "empty command"}
    try:
        proc = subprocess.run([str(a) for a in args], capture_output=True, text=True,
                              errors="replace", timeout=timeout)
        return {
            "ok": proc.returncode == 0, "exit_code": proc.returncode,
            "stdout": proc.stdout or "", "stderr": proc.stderr or "",
            "command": cmd, "error": "" if proc.returncode == 0 else (proc.stderr or "").strip()[:600],
        }
    except FileNotFoundError:
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmd,
                "error": f"executable not found: {args[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmd,
                "error": f"timed out after {timeout}s"}
    except OSError as exc:
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmd,
                "error": str(exc)[:400]}


def sha256_file(path: Path | str, limit: int = MAX_READ) -> str:
    h = hashlib.sha256()
    h.update(read_bytes(path, limit))
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from math import log2
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum((c / total) * log2(c / total) for c in counts if c)


def redact(value: str) -> str:
    """Never publish a secret an engine happened to find in full."""
    if not value:
        return ""
    if len(value) <= 8:
        return value[:2] + "***"
    return f"{value[:4]}…{value[-4:]} ({len(value)} chars)"


EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def is_private_ip(ip: str) -> bool:
    text = str(ip)
    if ":" in text:                      # IPv6: link-local, ULA, loopback, mapped
        low = text.lower()
        return (low.startswith(("fe80", "fc", "fd", "::1", "::ffff:127"))
                or low in ("::", "::1"))
    parts = [int(p) for p in re.findall(r"\d+", text)[:4]] if re.fullmatch(r"[\d.]+", text) else []
    if len(parts) != 4:
        return True                       # unparseable ⇒ treat as internal, never as egress
    return (parts[0] in (10, 127) or (parts[0] == 192 and parts[1] == 168)
            or (parts[0] == 172 and 16 <= parts[1] <= 31) or (parts[0] == 169 and parts[1] == 254)
            or parts[0] == 0 or parts[0] >= 224)


@dataclass
class HostReport:
    """What one host engine observed during one sweep."""

    observations: int = 0
    findings: list[Finding] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    detail: str = ""
    artifacts: list[str] = field(default_factory=list)
    command: str = ""
    exit_code: int | None = None
    state: str = "ok"
    degraded_reason: str = ""
    error: str = ""

    def metric(self, key: str, value) -> None:
        self.metrics[key] = value


class HostEngine(Engine):
    """Base class for catalogue host engines."""

    category = "host"
    platforms: tuple[str, ...] = ("linux", "windows", "macos")
    requires: tuple[str, ...] = ()          # tool names / python modules
    require_modules: tuple[str, ...] = ()   # importable python modules
    engine_version = "1.0"
    catalog_numbers: tuple[int, ...] = ()
    est_seconds: float = 0.4
    priority: int = 60                      # lower runs first
    #: Engines that read the *result* of a sweep (posture, gaps, reports, case
    #: hygiene) must run after the findings have been stored, otherwise they would
    #: measure the previous sweep.  The orchestrator runs them in a second phase.
    post_sweep: bool = False
    install_hint = ""

    # ------------------------------------------------------------------ probe
    def _missing(self) -> tuple[list[str], list[str]]:
        missing_tools = [t for t in self.requires if not tool(t)]
        missing_mods: list[str] = []
        for mod in self.require_modules:
            try:
                __import__(mod)
            except Exception:  # noqa: BLE001
                missing_mods.append(mod)
        return missing_tools, missing_mods

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        result.engine_name = self.name
        result.version = self.engine_version
        missing_tools, missing_mods = self._missing()
        platform_ok = PLATFORM in self.platforms
        if not platform_ok:
            result.state = "not_installed"
            result.detail = (f"Requires {'/'.join(self.platforms)}; this host is {PLATFORM}. "
                             "The engine refuses to report anything it cannot observe.")
            result.install_hint = self.install_hint or f"Run this engine on a {'/'.join(self.platforms)} host."
        elif missing_tools or missing_mods:
            result.state = "not_installed"
            bits = []
            if missing_tools:
                bits.append("missing tools: " + ", ".join(missing_tools))
            if missing_mods:
                bits.append("missing python modules: " + ", ".join(missing_mods))
            result.detail = "; ".join(bits)
            result.install_hint = self.install_hint or "Install: " + ", ".join(missing_tools + missing_mods)
        else:
            result.state = "ok"
            result.detail = f"Ready on {PLATFORM}. Read-only checks; no elevated privileges required."
            if IS_ROOT:
                result.detail += " Running as root (full visibility)."
        self._finish(result, started)
        return result

    # -------------------------------------------------------------------- run
    def collect(self, ctx: ScanContext) -> HostReport:  # pragma: no cover - abstract
        raise NotImplementedError

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        result.engine_name = self.name
        result.version = self.engine_version
        missing_tools, missing_mods = self._missing()
        if PLATFORM not in self.platforms or missing_tools or missing_mods:
            probe = self.probe()
            probe.started_at = result.started_at
            return probe, []

        report = HostReport()
        try:
            report = self.collect(ctx)
        except GuardError as exc:
            report.state = "error"
            report.error = str(exc)
        except Exception as exc:  # noqa: BLE001 - surfaced, never swallowed
            report.state = "error"
            report.error = f"{type(exc).__name__}: {exc}"

        if report.state == "not_installed":
            # The engine discovered mid-collection that it cannot run here: publish
            # the probe verdict (with its install hint) instead of an empty result.
            probe = self.probe()
            probe.started_at = result.started_at
            probe.findings_out = 0
            probe.records_in = report.observations
            probe.duration_ms = int((time.time() - started) * 1000)
            probe.detail = report.error or probe.detail
            return probe, []

        result.state = report.state
        result.records_in = report.observations
        result.findings_out = len(report.findings)
        result.detail = report.detail or f"{report.observations} observations on {PLATFORM}"
        result.command = report.command
        result.exit_code = report.exit_code
        result.artifacts = report.artifacts[:12]
        result.error = report.error
        if report.state == "degraded" and report.degraded_reason:
            result.detail = f"{result.detail} · {report.degraded_reason}"
            result.install_hint = self.install_hint
        if report.metrics:
            result.detail = f"{result.detail} · " + ", ".join(
                f"{k}={v}" for k, v in list(report.metrics.items())[:6])
        self._finish(result, started)
        return result, report.findings

    # ---------------------------------------------------------------- helpers
    def finding(self, *, rule_id: str, rule_name: str, severity: str, title: str,
                description: str = "", subject: str = "", technique: str = "",
                tactic: str = "", evidence: dict | None = None,
                source_ref: dict | None = None, confidence: int = 80,
                host: str = "") -> Finding:
        return Finding(
            engine=self.engine_id, rule_id=f"{self.engine_id}:{rule_id}",
            rule_name=rule_name, severity=severity,  # type: ignore[arg-type]
            title=title, description=description,
            technique_ids=[technique] if technique else [], tactic=tactic,
            host=host or platform.node(), subject=subject,
            evidence=evidence or {}, source_ref=source_ref or {},
            confidence=confidence, ts=utcnow(),
        )


class HostRegistry:
    def __init__(self) -> None:
        self.engines: list[HostEngine] = []

    def register(self, engine: HostEngine) -> HostEngine:
        self.engines.append(engine)
        return engine

    def all(self) -> list[HostEngine]:
        return sorted(self.engines, key=lambda e: (e.priority, e.engine_id))

    def get(self, engine_id: str) -> HostEngine | None:
        for e in self.engines:
            if e.engine_id == engine_id:
                return e
        return None


HOST_REGISTRY = HostRegistry()


def engine(cls: type[HostEngine]) -> type[HostEngine]:
    """Class decorator: instantiate, register in the host registry and in the
    shared engine registry so the orchestrator runs it like any other engine."""
    from ..engines.base import REGISTRY

    instance = cls()
    HOST_REGISTRY.register(instance)
    REGISTRY.register(instance)
    return cls
