"""Risk, posture and health scoring — computed from real engine output only."""

from __future__ import annotations

import math
import os
import platform
import shutil
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .models import EngineResult, Finding, SEVERITY_WEIGHT

#: Relative weight of each severity when aggregating the overall risk index.
RISK_FACTOR = {"critical": 0.95, "high": 0.35, "medium": 0.1, "low": 0.03, "info": 0.0}
#: Engines that must be healthy for a "hardened" posture.
CORE_ENGINES = ("defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek")


@dataclass
class RiskAssessment:
    score: int
    level: str
    drivers: list[dict]
    open_findings: int
    by_severity: dict[str, int]
    by_engine: dict[str, int]
    trend: str

    def to_dict(self) -> dict:
        return {
            "score": self.score, "level": self.level, "drivers": self.drivers,
            "open_findings": self.open_findings, "by_severity": self.by_severity,
            "by_engine": self.by_engine, "trend": self.trend,
        }


@dataclass
class PostureAssessment:
    score: int
    grade: str
    factors: list[dict]

    def to_dict(self) -> dict:
        return {"score": self.score, "grade": self.grade, "factors": self.factors}


def assess_risk(findings: Iterable[Finding], engine_results: Iterable[EngineResult]) -> RiskAssessment:
    """0-100 risk index. 0 = nothing open, 100 = active critical compromise."""
    items = [f for f in findings if f.status != "closed"]
    by_sev = Counter(f.severity for f in items)
    by_engine = Counter(f.engine for f in items)

    # Diminishing returns per severity so 200 medium findings don't drown a single critical.
    raw = 0.0
    for sev, weight in SEVERITY_WEIGHT.items():
        count = by_sev.get(sev, 0)
        if not count:
            continue
        factor = RISK_FACTOR.get(sev, 0.1)
        raw += factor * (weight / 100) * (1 - math.exp(-count / 4.0)) * 100
    # Compress into 0-100 so the index still discriminates at the top end
    # (an active ransomware campaign tops out, a noisy-but-clean estate sits low).
    score = int(round(100 * (1 - math.exp(-raw / 55.0))))
    score = max(0, min(100, score))

    results = list(engine_results)
    healthy = [r for r in results if r.state == "ok"]
    missing = [r for r in results if r.state in ("not_installed", "error")]
    # Blind spots raise risk: an engine that cannot run means unreviewed telemetry.
    if results and missing:
        score = min(100, score + min(8, len(missing) * 2))

    if score >= 85:
        level = "critical"
    elif score >= 65:
        level = "high"
    elif score >= 40:
        level = "elevated"
    elif score >= 18:
        level = "guarded"
    else:
        level = "baseline"

    drivers = []
    for finding in sorted(items, key=lambda f: -f.risk_score)[:5]:
        drivers.append({
            "id": finding.id, "title": finding.title, "severity": finding.severity,
            "engine": finding.engine, "risk": finding.risk_score,
        })
    for result in missing[:3]:
        drivers.append({
            "id": f"engine:{result.engine_id}", "title": f"{result.engine_name} cannot execute",
            "severity": "medium", "engine": result.engine_id, "risk": 40,
        })

    trend = "stable"
    if by_sev.get("critical"):
        trend = "worsening"
    elif score < 20 and healthy:
        trend = "improving"

    return RiskAssessment(score, level, drivers, len(items), dict(by_sev), dict(by_engine), trend)


def assess_posture(engine_results: list[EngineResult], host_metrics: dict) -> PostureAssessment:
    """Coverage health across the whole engine fleet.

    The eight telemetry sensors keep their explicit weights (they are what actually
    produces network/endpoint evidence). Catalogue host engines contribute a
    *coverage* component: of all engines that exist, how many really executed. An
    engine that is ``not_installed`` earns nothing, ``degraded`` earns 45%.
    """
    results = {r.engine_id: r for r in engine_results}
    factors: list[dict] = []
    earned = 0.0
    total = 0.0
    weights = {
        "defender": 16, "yara": 12, "clamav": 12, "eventlog": 14,
        "sysmon": 14, "sigma": 12, "osquery": 10, "zeek": 10,
    }
    for engine_id, weight in weights.items():
        total += weight
        result = results.get(engine_id)
        if result is None:
            state = "pending"
            got = 0.0
            note = "not executed yet in this session"
        else:
            state = result.state
            got = weight if state == "ok" else weight * 0.45 if state == "degraded" else 0.0
            note = result.detail or result.error
        earned += got
        factors.append({
            "engine": engine_id, "state": state, "weight": weight,
            "earned": round(got, 1), "note": note[:220],
        })

    if host_metrics:
        cushion = host_metrics.get("disk", {}).get("free_percent")
        if isinstance(cushion, (int, float)) and cushion < 10:
            factors.append({"engine": "host", "state": "degraded", "weight": 0,
                            "earned": 0, "note": f"Low disk headroom ({cushion:.1f}% free)"})
            earned -= 3

    # Fleet coverage: 25 points of the posture score, weighted by how much of the
    # contract actually ran.  This is computed from engine results only — a planned
    # engine has no result and is therefore *not* counted here (catalogue.plan()
    # reports contract coverage separately, with its own denominator).
    executed = [r for r in results.values() if r.state in ("ok", "degraded", "not_installed", "error")]
    if executed:
        ok = sum(1 for r in executed if r.state == "ok")
        part = sum(1 for r in executed if r.state == "degraded")
        coverage = (ok + 0.45 * part) / len(executed)
        factors.append({
            "engine": "fleet", "state": "ok" if coverage > 0.85 else "degraded",
            "weight": 25, "earned": round(25 * coverage, 1),
            "note": f"{ok}/{len(executed)} registered engines executed cleanly",
        })
        earned += 25 * coverage
        total += 25

    score = max(0, min(100, round((earned / total) * 100 if total else 0)))
    grade = "A" if score >= 90 else "B" if score >= 78 else "C" if score >= 62 else "D" if score >= 45 else "F"
    return PostureAssessment(score, grade, factors)


def host_metrics() -> dict:
    """Real host telemetry pulled from the OS (no simulation)."""
    metrics: dict = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "hostname": platform.node(),
        "cpu_count": os.cpu_count(),
        "timestamp": time.time(),
    }
    try:
        load1, _, _ = os.getloadavg()  # type: ignore[attr-defined]
        metrics["load1"] = round(load1, 2)
        metrics["cpu_percent"] = round(min(100.0, (load1 / max(1, os.cpu_count() or 1)) * 100), 1)
    except (AttributeError, OSError):
        metrics["cpu_percent"] = None
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            mem[key] = int(rest.strip().split()[0]) * 1024
        total_mem = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", 0)
        metrics["memory"] = {
            "total": total_mem,
            "available": avail,
            "used_percent": round(100 * (1 - avail / total_mem), 1) if total_mem else None,
        }
    except (OSError, ValueError, IndexError):
        metrics.setdefault("memory", {})
    try:
        usage = shutil.disk_usage(str(Path.home()))
        metrics["disk"] = {
            "total": usage.total, "used": usage.used, "free": usage.free,
            "free_percent": round(100 * usage.free / usage.total, 1) if usage.total else None,
        }
    except OSError:
        metrics.setdefault("disk", {})
    return metrics


def engine_health(engine_results: list[EngineResult] | Iterable[EngineResult]) -> dict:
    results = list(engine_results)
    states = Counter(r.state for r in results)
    ok = states.get("ok", 0)
    total = sum(states.values()) or 1
    #: Engines that are registered and *can* run on this host right now.
    executable = ok + states.get("degraded", 0)
    return {
        "score": round(100 * (ok + 0.5 * states.get("degraded", 0)) / total),
        "ok": ok,
        "degraded": states.get("degraded", 0),
        "not_installed": states.get("not_installed", 0),
        "error": states.get("error", 0),
        "total": total,
        "executable": executable,
        "core_ok": sum(1 for r in results
                       if r.engine_id in CORE_ENGINES and r.state in ("ok", "degraded")),
        "core_total": len([r for r in results if r.engine_id in CORE_ENGINES]) or len(CORE_ENGINES),
    }
