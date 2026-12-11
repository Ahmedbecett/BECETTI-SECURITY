"""Core data model shared by every engine, the API and the dashboard."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Iterable, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]

SEVERITY_ORDER: dict[str, int] = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}
SEVERITY_WEIGHT: dict[str, int] = {"critical": 95, "high": 72, "medium": 45, "low": 22, "info": 6}


#: SigmaHQ network rules derived from Zeek address fields with these canonical
#: names; the loader flattens "id.orig_h" to "id_orig_h", so map from the flat form.
_ZEEK_ALIASES = {
    "src_ip": "id_orig_h", "dst_ip": "id_resp_h", "src_port": "id_orig_p",
    "dst_port": "id_resp_p", "src_ip_bytes": "orig_bytes", "dest_ip_bytes": "resp_bytes",
    "c_name": "query", "host_name": "server_name", "sni": "server_name",
    "trans_id": "trans_id",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_ts(value: Any) -> datetime | None:
    """Best-effort parse of the timestamp formats real telemetry uses."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    # Numeric strings are epoch seconds (Zeek uses float epoch).
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    except ValueError:
        pass
    text = text.replace("Z", "+00:00")
    # Sysmon/Windows "2020-08-07 14:32:22.692" (space separated, UTC).
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@dataclass
class Event:
    """One normalised telemetry event (Sysmon, Windows security, Zeek, EVTX...)."""

    id: str
    source: str                      # sysmon | windows_security | zeek | evtx | file
    channel: str = ""                # e.g. Microsoft-Windows-Sysmon/Operational, zeek:conn
    event_id: str = ""               # 1, 4624, conn, dns ...
    provider: str = ""
    host: str = ""
    user: str = ""
    ts: datetime | None = None
    message: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    origin: str = ""                 # file path / artifact the event came from
    line: int = 0                    # 1-based line/record offset in origin

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ts"] = iso(self.ts)
        return d

    def flat(self) -> dict[str, Any]:
        """Sigma-style flat view: event fields at the top level, lowercase keys.

        Cached: Sigma evaluation asks for it once per (rule, event) pair.
        """
        cached = getattr(self, "_flat_cache", None)
        if cached is not None:
            return cached
        out: dict[str, Any] = {}
        for k, v in self.fields.items():
            if isinstance(v, (str, int, float, bool)):
                out[k.lower()] = v
            elif v is not None:
                out[k.lower()] = str(v)
        # Zeek JSON uses dots in field names ("id.orig_h"); also expose the
        # canonical Zeek aliases so SigmaHQ network rules address the same values.
        if any(_k.startswith("id_") for _k in self.fields):
            for alias, source in _ZEEK_ALIASES.items():
                if source in out and alias not in out:
                    out[alias] = out[source]
        out.setdefault("eventid", self.event_id)
        out.setdefault("channel", self.channel)
        out.setdefault("hostname", self.host)
        if self.user:
            out.setdefault("user", self.user)
        if self.ts:
            out.setdefault("utctime", self.ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3])
            out.setdefault("timestamp", iso(self.ts))
        object.__setattr__(self, "_flat_cache", out)
        return out

    def haystack(self) -> str:
        """Lowercased searchable text (message + scalar fields), cached."""
        cached = getattr(self, "_haystack_cache", None)
        if cached is not None:
            return cached
        scalars = " ".join(str(v) for v in self.flat().values() if isinstance(v, (str, int, float, bool)))
        text = f"{self.message} {scalars}".lower()
        object.__setattr__(self, "_haystack_cache", text)
        return text


@dataclass
class Finding:
    """A real detection produced by a real engine."""

    engine: str
    rule_id: str
    rule_name: str
    severity: Severity
    title: str
    description: str = ""
    technique_ids: list[str] = field(default_factory=list)
    tactic: str = ""
    host: str = ""
    subject: str = ""               # file path, process, domain, ip ...
    evidence: dict[str, Any] = field(default_factory=dict)
    source_ref: dict[str, Any] = field(default_factory=dict)  # origin + line/offset
    event_ids: list[str] = field(default_factory=list)
    confidence: int = 70
    ts: datetime = field(default_factory=utcnow)
    id: str = ""
    status: str = "open"            # open | acknowledged | closed
    dedupe_key: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = uuid.uuid4().hex[:12]
        if not self.dedupe_key:
            raw = f"{self.engine}|{self.rule_id}|{self.subject}|{self.host}"
            self.dedupe_key = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def risk_score(self) -> int:
        base = SEVERITY_WEIGHT.get(self.severity, 20)
        return max(1, min(100, round(base * (0.6 + 0.4 * (self.confidence / 100)))))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ts"] = iso(self.ts)
        d["risk_score"] = self.risk_score
        return d


@dataclass
class EngineResult:
    """Outcome of executing one engine — success *and* failure are both first-class."""

    engine_id: str
    engine_name: str
    state: str                       # ok | degraded | not_installed | error | disabled
    started_at: datetime
    finished_at: datetime | None = None
    duration_ms: int = 0
    version: str = ""
    executable: str = ""
    records_in: int = 0
    findings_out: int = 0
    detail: str = ""
    command: str = ""
    exit_code: int | None = None
    error: str = ""
    install_hint: str = ""
    artifacts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["started_at"] = iso(self.started_at)
        d["finished_at"] = iso(self.finished_at)
        return d


def severity_from_score(score: int) -> Severity:
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def sorted_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.risk_score, -f.ts.timestamp()),
    )
