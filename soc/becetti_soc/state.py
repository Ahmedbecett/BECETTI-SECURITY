"""In-memory, thread-safe state: events, findings, engine results, metrics.

The store is deliberately dependency free (stdlib only) so the host runs on a
bare Windows box with just Python + the engines installed — no pip bundle for
the control plane itself.
"""

from __future__ import annotations

import collections
import threading
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Iterable

from .config import SETTINGS
from .models import Event, Finding, EngineResult, iso, utcnow, SEVERITY_ORDER


@dataclass
class MetricsSample:
    ts: str
    events: int = 0
    findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    risk: int = 0
    health: int = 100
    cpu: float = 0.0
    memory: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts, "events": self.events, "findings": self.findings,
            "critical": self.critical, "high": self.high, "medium": self.medium,
            "low": self.low, "risk": self.risk, "health": self.health,
            "cpu": self.cpu, "memory": self.memory,
        }


class StateStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.events: collections.deque[Event] = collections.deque(maxlen=SETTINGS.max_events)
        self.findings: dict[str, Finding] = {}
        self.engine_results: dict[str, EngineResult] = {}
        self.metrics: collections.deque[MetricsSample] = collections.deque(maxlen=SETTINGS.metric_history)
        self.host_metrics: dict[str, Any] = {}
        self.collectors: dict[str, dict[str, Any]] = {}
        self.started_at = utcnow()
        self.last_sweep: str | None = None
        self.sweep_count = 0
        self.ingested_bytes = 0
        self.scan_history: collections.deque[dict[str, Any]] = collections.deque(maxlen=50)
        self._listeners: list[Any] = []

    # ------------------------------------------------------------------ events
    def add_events(self, events: Iterable[Event]) -> int:
        added = 0
        with self._lock:
            for ev in events:
                self.events.append(ev)
                added += 1
        return added

    def event_window(self, seconds: int) -> list[Event]:
        cutoff = utcnow() - timedelta(seconds=seconds)
        with self._lock:
            return [e for e in self.events if e.ts is None or e.ts >= cutoff]

    def all_events(self) -> list[Event]:
        with self._lock:
            return list(self.events)

    # ---------------------------------------------------------------- findings
    def upsert_findings(self, findings: Iterable[Finding]) -> list[Finding]:
        """Insert findings, collapsing repeats of the same dedupe key.

        Repeats keep their original id and refresh ``ts``/evidence so the console
        shows "last seen" behaviour instead of flooding the table.
        """
        fresh: list[Finding] = []
        with self._lock:
            existing = {f.dedupe_key: f for f in self.findings.values()}
            for f in findings:
                prev = existing.get(f.dedupe_key)
                if prev is not None:
                    prev.ts = f.ts if f.ts > prev.ts else prev.ts
                    if f.risk_score > prev.risk_score:
                        prev.severity = f.severity
                    continue
                self.findings[f.id] = f
                existing[f.dedupe_key] = f
                fresh.append(f)
            if len(self.findings) > SETTINGS.max_findings:
                ordered = sorted(self.findings.values(), key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.ts))
                for victim in ordered[: len(self.findings) - SETTINGS.max_findings]:
                    self.findings.pop(victim.id, None)
        if fresh:
            self._emit({"type": "findings", "items": [f.to_dict() for f in fresh]})
        return fresh

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._lock:
            return self.findings.get(finding_id)

    def set_finding_status(self, finding_id: str, status: str) -> Finding | None:
        with self._lock:
            f = self.findings.get(finding_id)
            if f:
                f.status = status
            return f

    def finding_list(self) -> list[Finding]:
        with self._lock:
            return list(self.findings.values())

    def prune_findings(self, keep_seconds: int = 7 * 24 * 3600) -> int:
        cutoff = utcnow() - timedelta(seconds=keep_seconds)
        removed = 0
        with self._lock:
            for fid, f in list(self.findings.items()):
                if f.ts < cutoff:
                    self.findings.pop(fid, None)
                    removed += 1
        return removed

    # ----------------------------------------------------------------- engines
    def set_engine_result(self, result: EngineResult) -> None:
        with self._lock:
            self.engine_results[result.engine_id] = result
        self._emit({"type": "engine", "item": result.to_dict()})

    def engine_result(self, engine_id: str) -> EngineResult | None:
        with self._lock:
            return self.engine_results.get(engine_id)

    def engine_list(self) -> list[EngineResult]:
        with self._lock:
            return list(self.engine_results.values())

    # ----------------------------------------------------------------- metrics
    def push_metrics(self, sample: MetricsSample) -> None:
        with self._lock:
            self.metrics.append(sample)
        self._emit({"type": "metrics", "item": sample.to_dict()})

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            findings = list(self.findings.values())
            events = len(self.events)
            started = iso(self.started_at)
            metrics = [m.to_dict() for m in self.metrics]
            results = [r.to_dict() for r in self.engine_results.values()]
            collectors = dict(self.collectors)
            host = dict(self.host_metrics)
            scan_history = list(self.scan_history)
        return {
            "started_at": started,
            "events": events,
            "findings": len(findings),
            "engines": results,
            "metrics": metrics,
            "collectors": collectors,
            "host": host,
            "scan_history": scan_history,
            "last_sweep": self.last_sweep,
            "sweep_count": self.sweep_count,
            "ingested_bytes": self.ingested_bytes,
        }

    # ------------------------------------------------------------ change feed
    def subscribe(self, queue: Any) -> None:
        with self._lock:
            self._listeners.append(queue)

    def unsubscribe(self, queue: Any) -> None:
        with self._lock:
            if queue in self._listeners:
                self._listeners.remove(queue)

    def _emit(self, payload: dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for q in listeners:
            try:
                q.put_nowait(payload)
            except Exception:  # noqa: BLE001 - a slow consumer must never break a scan
                pass


STORE = StateStore()
