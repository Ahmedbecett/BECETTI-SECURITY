"""Host configuration: paths, limits and runtime tunables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


SOC_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Paths:
    root: Path = SOC_ROOT
    rules: Path = SOC_ROOT / "rules"
    sigma_rules: Path = SOC_ROOT / "rules" / "sigma"
    yara_rules: Path = SOC_ROOT / "rules" / "yara"
    osquery_packs: Path = SOC_ROOT / "rules" / "osquery"
    samples: Path = SOC_ROOT / "samples"
    telemetry: Path = SOC_ROOT / "samples" / "telemetry"
    sample_files: Path = SOC_ROOT / "samples" / "files"
    web: Path = SOC_ROOT / "web"
    state: Path = Path(os.environ.get("BECETTI_SOC_STATE", str(SOC_ROOT / ".state")))

    def ensure_state(self) -> Path:
        self.state.mkdir(parents=True, exist_ok=True)
        return self.state


@dataclass(frozen=True)
class Settings:
    paths: Paths = field(default_factory=Paths)
    host: str = os.environ.get("BECETTI_SOC_HOST", "0.0.0.0")
    port: int = _env_int("BECETTI_SOC_PORT", 8787)
    #: How many normalised telemetry events to retain in memory.
    max_events: int = _env_int("BECETTI_SOC_MAX_EVENTS", 40000)
    #: How many findings to retain in memory.
    max_findings: int = _env_int("BECETTI_SOC_MAX_FINDINGS", 5000)
    #: Rolling metric samples retained for the live charts (one per tick).
    metric_history: int = _env_int("BECETTI_SOC_METRIC_HISTORY", 180)
    #: Seconds between autonomous sweep ticks of the collection loop.
    poll_seconds: int = _env_int("BECETTI_SOC_POLL_SECONDS", 20)
    #: Skip the collection loop (useful for tests and --once runs).
    disable_scheduler: bool = _env_bool("BECETTI_SOC_DISABLE_SCHEDULER", False)
    #: Directory for Defender / ClamAV / OSQuery / Zeek executables discovered on PATH.
    extra_bin_dirs: tuple[str, ...] = tuple(
        p for p in os.environ.get("BECETTI_SOC_BIN_DIRS", "").split(os.pathsep) if p
    )
    #: Largest file the multi-engine scan will read (bytes).
    max_scan_bytes: int = _env_int("BECETTI_SOC_MAX_SCAN_BYTES", 256 * 1024 * 1024)
    #: Hard timeout for any single external engine process.
    engine_timeout: int = _env_int("BECETTI_SOC_ENGINE_TIMEOUT", 900)


SETTINGS = Settings()
PATHS = SETTINGS.paths
