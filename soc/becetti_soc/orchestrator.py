"""Sweep orchestrator: ingest → run the eight engines → score → publish."""

from __future__ import annotations

import asyncio
import os
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import catalog
from .config import PATHS, SETTINGS
from .engines.base import REGISTRY, ScanContext
from .ingest import SUPPORTED_SUFFIXES, load_artifact
from .models import EngineResult, Event, Finding, iso, utcnow
from .scoring import assess_posture, assess_risk, engine_health, host_metrics
from .state import MetricsSample, STORE


@dataclass
class SweepReport:
    sweep_id: str
    started_at: datetime
    finished_at: datetime | None = None
    duration_ms: int = 0
    events: int = 0
    findings: int = 0
    new_findings: int = 0
    engines: list[dict] = field(default_factory=list)
    deferred: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    risk: dict = field(default_factory=dict)
    posture: dict = field(default_factory=dict)
    sources: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "sweep_id": self.sweep_id, "started_at": iso(self.started_at),
            "finished_at": iso(self.finished_at), "duration_ms": self.duration_ms,
            "events": self.events, "findings": self.findings,
            "new_findings": self.new_findings, "engines": self.engines,
            "deferred": self.deferred, "coverage": self.coverage,
            "risk": self.risk, "posture": self.posture, "sources": self.sources,
            "errors": self.errors,
        }


class Orchestrator:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sweep_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.last_report: SweepReport | None = None
        self.history: list[dict] = []
        self.cursor: dict[str, dict] = {}
        #: Last real result per engine, so the console can keep showing a measured
        #: value while an engine waits for its turn instead of a blank.
        self._last_good: dict[str, object] = {}
        self._last_window: list[Event] = []
        self._booted = False

    # ------------------------------------------------------------------- boot
    def boot(self) -> list[EngineResult]:
        """Probe every engine once so the console shows real state immediately."""
        results = []
        for engine in REGISTRY.all():
            result = engine.probe()
            STORE.set_engine_result(result)
            results.append(result)
        STORE.collectors = {
            r.engine_id: {"state": r.state, "detail": r.detail}
            for r in results
        }
        self._booted = True
        return results

    # ---------------------------------------------------------------- ingestion
    def _telemetry_files(self) -> list[Path]:
        explicit = os.environ.get("BECETTI_SOC_TELEMETRY")
        files: list[Path] = []
        if explicit:
            for part in explicit.split(os.pathsep):
                p = Path(part)
                if p.is_file():
                    files.append(p)
                elif p.is_dir():
                    files.extend(sorted(p.rglob("*")))
        else:
            files.extend(sorted(PATHS.telemetry.rglob("*")))
        return [f for f in files if f.is_file() and f.suffix.lower() in SUPPORTED_SUFFIXES]

    def ingest(self, full: bool = False, extra_paths: list[Path] | None = None) -> tuple[list[Event], list[dict]]:
        """Parse telemetry files, re-reading only artifacts that changed on disk."""
        sources: list[dict] = []
        events: list[Event] = []
        files = self._telemetry_files() + list(extra_paths or [])
        for path in files:
            key = str(path)
            try:
                stat = path.stat()
            except OSError:
                continue
            size, mtime = stat.st_size, stat.st_mtime
            cached = self.cursor.get(key)
            if not full and cached and cached.get("size") == size and cached.get("mtime") == mtime:
                sources.append({"path": str(path), "ok": True, "records": cached["records"],
                                "new": 0, "bytes": size, "unchanged": True,
                                "kind": path.suffix.lower().lstrip(".")})
                continue
            try:
                parsed = list(load_artifact(path))
            except Exception as exc:  # noqa: BLE001
                sources.append({"path": str(path), "ok": False, "error": str(exc)[:300]})
                continue
            self.cursor[key] = {"records": len(parsed), "size": size, "mtime": mtime}
            events.extend(parsed)
            STORE.ingested_bytes += size
            sources.append({
                "path": str(path), "ok": True, "records": len(parsed),
                "new": len(parsed), "bytes": size,
                "kind": path.suffix.lower().lstrip("."),
            })
        return events, sources

    # ------------------------------------------------------------------- sweep
    def _run_host_engines(self, ctx, report: SweepReport, all_findings: list,
                          core_ids: set[str], budget: float) -> None:
        """Run the non-core host engines inside a wall-clock budget.

        The eight telemetry engines always run. Catalogue host engines share
        ``budget`` seconds so a slow filesystem can never stall the console; an
        engine that runs out of budget is recorded as ``deferred`` for the next
        tick - never silently skipped, never executed as a placeholder, and never
        written to STORE, because a placeholder there would look exactly like
        "this engine ran and found nothing".
        """
        host_started = 0.0
        for engine in REGISTRY.all():
            if getattr(engine, "post_sweep", False):
                continue                       # executed in phase 2 (after the upsert)
            if engine.engine_id not in core_ids:
                if host_started == 0.0:
                    host_started = time.time()
                elif (time.time() - host_started) > budget:
                    previous = STORE.engine_result(engine.engine_id)
                    previous_version = getattr(previous, "version", "") or ""
                    result = EngineResult(
                        engine_id=engine.engine_id, engine_name=engine.name,
                        state="deferred", started_at=utcnow(), finished_at=utcnow(),
                        version=previous_version,
                        detail=("Deferred: the host-engine time budget "
                                f"({budget:.0f}s) was exhausted this tick; it runs on the next one."),
                    )
                    report.engines.append(result.to_dict())
                    report.deferred.append(engine.engine_id)
                    continue
            result, findings = engine.safe_run(ctx)
            report.engines.append(result.to_dict())
            all_findings.extend(findings)
            if result.state in ("ok", "degraded", "not_installed", "error"):
                self._last_good[engine.engine_id] = result
            if result.error:
                report.errors.append(f"{result.engine_name}: {result.error[:300]}")

    def sweep(self, full: bool = False, targets: list[Path] | None = None,
              auto_samples: bool = False) -> SweepReport:
        if not self._lock.acquire(blocking=False):
            # A sweep is already running; return the last report instead of stacking.
            return self.last_report or SweepReport(sweep_id="busy", started_at=utcnow())
        try:
            started_at = utcnow()
            t0 = time.time()
            report = SweepReport(sweep_id=started_at.strftime("%Y%m%dT%H%M%S"), started_at=started_at)

            extra: list[Path] = [p for p in (targets or []) if Path(p).exists() and Path(p).suffix.lower() in SUPPORTED_SUFFIXES]
            events, sources = self.ingest(full=full, extra_paths=extra)
            report.sources = sources
            report.events = len(events)
            if events:
                STORE.add_events(events)

            # Engines always see the freshest window of normalised telemetry.
            if events:
                self._last_window = events
                window = events
            else:
                # Nothing changed on disk: re-evaluate the same real window so
                # status/score stay live instead of freezing between file changes.
                window = self._last_window or STORE.all_events()[-8000:]
            ctx = ScanContext(
                events=window,
                targets=list(targets or []),
                full=full,
                host=host_metrics_real(),
                extra={"auto_sample_dir": str(PATHS.sample_files) if auto_samples else ""},
            )

            all_findings: list[Finding] = []
            # The eight telemetry engines always run.  Catalogue host engines share a
            # wall-clock budget so a slow filesystem can never stall the console; an
            # engine that runs out of budget is reported as ``deferred`` and picked up
            # on the next tick — never silently skipped and never faked.
            core_ids = {e.engine_id for e in REGISTRY.core()}
            budget = float(os.environ.get("BECETTI_SOC_HOST_BUDGET", "60"))
            self._run_host_engines(ctx, report, all_findings, core_ids, budget)

            fresh = STORE.upsert_findings(all_findings)

            # Phase 2: engines that measure the outcome of the sweep now see it.
            for engine in REGISTRY.all():
                if not getattr(engine, "post_sweep", False):
                    continue
                result, findings = engine.safe_run(ctx)
                report.engines.append(result.to_dict())
                all_findings.extend(findings)
                if result.state in ("ok", "degraded", "not_installed", "error"):
                    self._last_good[engine.engine_id] = result
                if result.error:
                    report.errors.append(f"{result.engine_name}: {result.error[:300]}")
            if any(getattr(e, "post_sweep", False) for e in REGISTRY.all()):
                STORE.upsert_findings(all_findings)
            report.findings = len(all_findings)
            report.new_findings = len(fresh)
            report.finished_at = utcnow()
            report.duration_ms = int((time.time() - t0) * 1000)

            executed = sum(1 for e in report.engines if e["state"] in ("ok", "degraded"))
            report.coverage = {
                "registered": len(report.engines),
                "executed": executed,
                "deferred": len(report.deferred),
                "not_installed": sum(1 for e in report.engines if e["state"] == "not_installed"),
                "errors": sum(1 for e in report.engines if e["state"] == "error"),
                "catalog_total": len(catalog.ITEMS),
                "catalog_host": catalog.summary()["host"],
            }

            risk = assess_risk(STORE.finding_list(), STORE.engine_list())
            posture = assess_posture(STORE.engine_list(), STORE.host_metrics)
            STORE.host_metrics = host_metrics_real()
            report.risk = risk.to_dict()
            report.posture = posture.to_dict()

            sample = MetricsSample(
                ts=iso(utcnow()) or "",
                events=len(events),
                findings=len(all_findings),
                critical=sum(1 for f in all_findings if f.severity == "critical"),
                high=sum(1 for f in all_findings if f.severity == "high"),
                medium=sum(1 for f in all_findings if f.severity == "medium"),
                low=sum(1 for f in all_findings if f.severity in ("low", "info")),
                risk=risk.score,
                health=engine_health(STORE.engine_list())["score"],
                cpu=STORE.host_metrics.get("cpu_percent") or 0.0,
                memory=(STORE.host_metrics.get("memory") or {}).get("used_percent") or 0.0,
            )
            STORE.push_metrics(sample)
            STORE.last_sweep = iso(report.finished_at)
            STORE.sweep_count += 1
            STORE.collectors = {
                r.engine_id: {"state": r.state, "detail": r.detail, "duration_ms": r.duration_ms}
                for r in STORE.engine_list()
            }
            self.last_report = report
            self.history.append({
                "sweep_id": report.sweep_id, "at": iso(report.finished_at),
                "duration_ms": report.duration_ms, "events": report.events,
                "findings": report.findings, "new": report.new_findings,
                "risk": risk.score, "engines": [e["state"] for e in report.engines],
                "deferred": len(report.deferred),
            })
            self.history = self.history[-120:]
            STORE.scan_history.append({
                "sweep_id": report.sweep_id, "at": iso(report.finished_at),
                "events": report.events, "findings": report.findings,
                "new": report.new_findings, "risk": risk.score,
                "posture": posture.score, "duration_ms": report.duration_ms,
            })
            return report
        finally:
            self._lock.release()

    # ------------------------------------------------------------ file scan
    def scan_targets(self, targets: list[Path], engines: list[str] | None = None) -> dict:
        """Run the content engines on real files and return a consensus verdict.

        This is the VirusTotal-style path: only engines that actually execute
        contribute a verdict, and the response lists the ones that did not.
        """
        wanted = engines or ["defender", "yara", "clamav"]
        findings: list[Finding] = []
        results: list[dict] = []
        ctx = ScanContext(events=STORE.all_events()[-2000:], targets=targets, full=True,
                          host=host_metrics_real())
        for engine_id in wanted:
            engine = REGISTRY.get(engine_id)
            if engine is None:
                continue
            result, engine_findings = engine.safe_run(ctx)
            results.append(result.to_dict())
            findings.extend(engine_findings)
        STORE.upsert_findings(findings)
        executed = [r for r in results if r["state"] in ("ok", "degraded")]
        flagged = [r for r in results if r["findings_out"] > 0]
        verdict = "malicious" if flagged else ("clean" if executed else "unknown")
        return {
            "targets": [str(t) for t in targets],
            "verdict": verdict,
            "engines_executed": len(executed),
            "engines_flagged": len(flagged),
            "engines_not_installed": [r["engine_id"] for r in results if r["state"] == "not_installed"],
            "results": results,
            "findings": [f.to_dict() for f in findings],
            "at": iso(utcnow()),
        }

    # --------------------------------------------------------------- schedule
    def start(self, interval: int | None = None) -> None:
        if self._sweep_thread and self._sweep_thread.is_alive():
            return
        interval = interval or SETTINGS.poll_seconds
        self._stop.clear()

        def loop() -> None:
            if not self._booted:
                self.boot()
            self.sweep(full=True, auto_samples=True)
            while not self._stop.wait(interval):
                try:
                    self.sweep(full=False)
                except Exception as exc:  # noqa: BLE001
                    STORE.collectors["scheduler"] = {"state": "error", "detail": str(exc)[:300]}

        self._sweep_thread = threading.Thread(target=loop, name="becetti-soc-sweeper", daemon=True)
        self._sweep_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sweep_thread:
            self._sweep_thread.join(timeout=5)

    @property
    def busy(self) -> bool:
        return self._lock.locked()


def host_metrics_real() -> dict:
    metrics = host_metrics()
    return metrics


ORCHESTRATOR = Orchestrator()
