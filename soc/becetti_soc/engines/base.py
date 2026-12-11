"""Engine contract shared by all eight analysers."""

from __future__ import annotations

import time
import traceback
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from ..config import PATHS, SETTINGS
from ..models import EngineResult, Event, Finding, utcnow
from ..state import STORE


@dataclass
class ScanContext:
    """Everything an engine is allowed to look at during one sweep."""

    events: list[Event] = field(default_factory=list)
    targets: list[Path] = field(default_factory=list)
    full: bool = False                  # full sweep vs. incremental tick
    host: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


class Engine(ABC):
    engine_id: str = ""
    name: str = ""
    category: str = ""                  # endpoint | log | network | content
    description: str = ""
    mitre_hint: str = ""

    def __init__(self) -> None:
        self._last_started: datetime | None = None
        self._last_finished: datetime | None = None
        self._last_result: EngineResult | None = None

    # ------------------------------------------------------------------ status
    @abstractmethod
    def probe(self) -> EngineResult:
        """Report the real state of the engine's underlying tooling."""

    @abstractmethod
    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        """Execute the engine against real data."""

    # ---------------------------------------------------------------- helpers
    def _blank_result(self, state: str = "ok") -> EngineResult:
        return EngineResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            state=state,
            started_at=utcnow(),
        )

    def _finish(self, result: EngineResult, started: float,
                findings: Iterable[Finding] = ()) -> EngineResult:
        items = list(findings)
        result.finished_at = utcnow()
        result.duration_ms = int((time.time() - started) * 1000)
        result.findings_out = len(items)
        self._last_started = result.started_at
        self._last_finished = result.finished_at
        self._last_result = result
        STORE.set_engine_result(result)
        return result

    def safe_run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        try:
            return self.run(ctx)
        except Exception as exc:  # noqa: BLE001 - an engine crash must never kill the sweep
            result = self._blank_result("error")
            result.error = f"{type(exc).__name__}: {exc}"
            result.detail = traceback.format_exc(limit=3)[-1200:]
            result.install_hint = ""
            self._finish(result, started)
            return result, []


class EngineRegistry:
    def __init__(self) -> None:
        self.engines: dict[str, Engine] = {}

    def register(self, engine: Engine) -> None:
        self.engines[engine.engine_id] = engine

    def get(self, engine_id: str) -> Engine | None:
        return self.engines.get(engine_id)

    def all(self) -> list[Engine]:
        core = ["defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek"]
        def key(e: "Engine"):
            if e.engine_id in core:
                return (0, core.index(e.engine_id), 0, e.engine_id)
            return (1, 0, getattr(e, "priority", 60), e.engine_id)
        return sorted(self.engines.values(), key=key)

    def core(self) -> list["Engine"]:
        """The original eight telemetry engines (used by posture scoring)."""
        core = {"defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek"}
        return [e for e in self.all() if e.engine_id in core]


REGISTRY = EngineRegistry()
