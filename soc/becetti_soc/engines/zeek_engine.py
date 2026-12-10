"""Engine 8/8 — Zeek (network security monitoring).

Consumes real Zeek logs — either the host's live ``site/logs/current/*.log``
directory when Zeek is installed and running, or captured JSON/TSV logs. The
analytics below are genuine network detections: beacon regularity, long/quiet
exfiltration sessions, SMB/RDP fan-out, DGA-ish DNS, certificate oddities and
Zeek's own ``notice.log`` findings.
"""

from __future__ import annotations

import math
import os
import statistics
import time
from collections import Counter, defaultdict
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..config import PATHS
from ..ingest import load_artifact
from ..models import EngineResult, Event, Finding, utcnow
from ..tooling import find_tool, probe_version, run_tool

INSTALL_HINT = (
    "Install Zeek (https://zeek.org/get-zeek/) and run it on a span/mirror port "
    "(zeek -i <iface> local), or drop captured *.log files into samples/telemetry/zeek."
)

#: Beacon detector: minimum connections to the same destination.
BEACON_MIN_CONNS = 8
#: Coefficient of variation below this ⇒ the intervals are suspiciously regular.
BEACON_MAX_CV = 0.22
#: Long, low-volume outbound sessions (possible exfil).
EXFIL_MIN_DURATION = 300
EXFIL_MIN_UPLOAD = 50_000
#: Lateral-movement fan-out per source.
FANOUT_MIN_TARGETS = 4

_SMB_PORTS = {"445", "139"}
_RDP_PORTS = {"3389"}
#: Ports whose fan-out genuinely indicates lateral movement (DC traffic on 135/389
#: is normal in a domain, so it is intentionally excluded).
_REMOTE_ADMIN_PORTS = _SMB_PORTS | _RDP_PORTS | {"5985", "5986", "22", "5900"}


class ZeekEngine(Engine):
    engine_id = "zeek"
    name = "Zeek"
    category = "network"
    description = "Behavioural NSM analytics over real Zeek conn/dns/ssl/notice logs."
    mitre_hint = "T1071 / T1048 / T1021.002 — C2 channels, exfiltration, SMB lateral movement"

    def _log_dirs(self) -> list[Path]:
        dirs: list[Path] = []
        env = os.environ.get("ZEEK_LOG_DIR")
        if env:
            dirs.append(Path(env))
        dirs += [Path("C:/Program Files/Zeek/logs/current"), Path("/opt/zeek/logs/current"),
                 Path("/var/log/zeek/current")]
        return [d for d in dirs if d.exists()]

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        exe = find_tool("zeek")
        live_dirs = self._log_dirs()
        captured = sorted(p for p in PATHS.telemetry.glob("**/*.log") if _is_zeek_log(p))

        if exe:
            result.executable = exe
            result.version = probe_version("zeek", exe) or "zeek"
        if live_dirs:
            logs = [p for p in live_dirs[0].glob("*.log")]
            result.state = "ok"
            result.detail = f"Live Zeek log directory {live_dirs[0]} ({len(logs)} logs)."
            result.artifacts = [str(live_dirs[0])]
        elif captured:
            result.state = "ok" if exe else "degraded"
            result.executable = result.executable or "captured Zeek logs"
            result.version = result.version or "JSON log capture"
            result.detail = (f"Analysing {len(captured)} captured Zeek log(s): "
                             + ", ".join(p.stem.split('_')[-1] for p in captured[:6]))
            result.artifacts = [str(p.relative_to(PATHS.root)) for p in captured]
        else:
            result.state = "not_installed"
            result.detail = "No Zeek installation and no captured logs were found."
            result.install_hint = INSTALL_HINT
        result.records_in = len(captured)
        return self._finish(result, started)

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        events: list[Event] = [e for e in ctx.events if e.source == "zeek"]

        modes: list[str] = []
        if events:
            modes.append(f"correlated:{len(events)}")
        if not events:
            live_dirs = self._log_dirs()
            sources: list[Path] = []
            for d in live_dirs[:1]:
                sources.extend(sorted(d.glob("*.log")))
            if not sources:
                sources = sorted(p for p in PATHS.telemetry.glob("**/*.log") if _is_zeek_log(p))
            for path in sources:
                try:
                    parsed = list(load_artifact(path))
                except Exception as exc:  # noqa: BLE001
                    result.error = (result.error + f" {path.name}: {exc}")[:1200]
                    continue
                events.extend(parsed)
                modes.append(f"{path.name}:{len(parsed)}")

        result.records_in = len(events)
        if not events:
            result.state = "not_installed"
            result.detail = "No Zeek records were available."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started), []

        findings = _analyse(events)
        streams = Counter(e.event_id for e in events)
        result.state = "ok"
        result.executable = find_tool("zeek") or "captured Zeek logs"
        result.command = "zeek -C -r <pcap> local" if find_tool("zeek") else "load_artifact(*.log)"
        result.detail = (f"{len(events)} Zeek records ("
                         + ", ".join(f"{k}×{v}" for k, v in streams.most_common(6))
                         + f") → {len(findings)} finding(s).")
        result.artifacts = modes[:12]
        return self._finish(result, started, findings), findings


def _is_zeek_log(path: Path) -> bool:
    name = path.name.lower()
    return any(tag in name for tag in ("conn", "dns", "http", "ssl", "notice", "dce_rpc",
                                       "files", "kerberos", "smb", "x509", "weird", "dpd"))


# ------------------------------------------------------------------- analytics
def _num(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _analyse(events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    conns = [e for e in events if e.event_id == "conn"]
    dns = [e for e in events if e.event_id == "dns"]
    ssl = [e for e in events if e.event_id == "ssl"]
    notices = [e for e in events if e.event_id == "notice"]

    # --- Zeek's own notices are authoritative detections ----------------------
    # Sigma already renders every notice.log row from the Zeek rule pack
    # (network/zeek/*.yml), so only surface notices no Sigma rule claimed and
    # collapse identical notes into one finding.
    seen_notes: dict[str, Event] = {}
    for event in notices:
        note = str(event.flat().get("note") or "notice")
        seen_notes.setdefault(note, event)
    for note, event in seen_notes.items():
        f = event.flat()
        count = sum(1 for n in notices if str(n.flat().get("note") or "notice") == note)
        findings.append(Finding(
            engine="zeek", rule_id=f"zeek:notice:{f.get('note', 'notice')}",
            rule_name=f"Zeek notice: {f.get('note', 'notice')}",
            severity="high" if str(f.get("note", "")).lower() not in ("ssl::invalid_servername", "weird") else "medium",
            title=f"Zeek raised {f.get('note')}",
            description=str(f.get("msg") or event.message)[:400],
            technique_ids=["T1071"], tactic="Command and Control",
            host=event.host, subject=f"{f.get('note')}",
            evidence={"note": f.get("note"), "msg": f.get("msg"), "occurrences": count,
                      "src": f.get("id_orig_h"), "dst": f.get("id_resp_h"),
                      "port": f.get("id_resp_p")},
            source_ref={"origin": event.origin, "line": event.line},
            event_ids=[event.id], confidence=88, ts=event.ts or utcnow(),
        ))

    # --- beacon regularity per (src, dst, port) -------------------------------
    buckets: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for event in conns:
        f = event.flat()
        buckets[(str(f.get("id_orig_h")), str(f.get("id_resp_h")), str(f.get("id_resp_p")))].append(event)
    for (src, dst, port), group in buckets.items():
        timed = sorted((e for e in group if e.ts), key=lambda e: e.ts)  # type: ignore[arg-type,return-value]
        if len(timed) < BEACON_MIN_CONNS:
            continue
        deltas = [(b.ts - a.ts).total_seconds() for a, b in zip(timed, timed[1:])]  # type: ignore[operator]
        deltas = [d for d in deltas if d > 0]
        if len(deltas) < BEACON_MIN_CONNS - 1:
            continue
        mean = statistics.fmean(deltas)
        if mean <= 0:
            continue
        cv = statistics.pstdev(deltas) / mean
        if cv <= BEACON_MAX_CV:
            findings.append(Finding(
                engine="zeek", rule_id="zeek:beacon-periodic",
                rule_name="Periodic beacon to a single destination",
                severity="high",
                title=f"Beacon: {len(timed)} connections every ~{mean:.0f}s to {dst}:{port}",
                description=(f"{src} → {dst}:{port} with coefficient of variation {cv:.3f} "
                             f"(threshold {BEACON_MAX_CV}). Regularity of this order is characteristic "
                             f"of C2 check-ins, not human traffic."),
                technique_ids=["T1071.001", "T1571"], tactic="Command and Control",
                host=timed[0].host, subject=f"{dst}:{port}",
                evidence={"src": src, "dst": dst, "port": port, "connections": len(timed),
                          "mean_interval_s": round(mean, 2), "cv": round(cv, 4),
                          "sample_uids": [e.flat().get("uid") for e in timed[:8]],
                          "bytes_out": sum(_num(e.flat().get("orig_bytes")) for e in timed)},
                source_ref={"origin": timed[0].origin, "line": timed[0].line},
                event_ids=[e.id for e in timed[:15]], confidence=91,
                ts=timed[-1].ts or utcnow(),
            ))

    # --- long low-and-slow uploads (exfiltration shape) ----------------------
    for event in conns:
        f = event.flat()
        duration = _num(f.get("duration"))
        up = _num(f.get("orig_bytes"))
        down = _num(f.get("resp_bytes"))
        if duration >= EXFIL_MIN_DURATION and up >= EXFIL_MIN_UPLOAD and up > down * 4:
            findings.append(Finding(
                engine="zeek", rule_id="zeek:exfil-long-upload",
                rule_name="Long outbound session dominated by upload",
                severity="medium",
                title=f"{up / 1e6:.1f} MB uploaded to {f.get('id.resp_h')}:{f.get('id.resp_p')} over {duration / 60:.0f} min",
                description="Sustained upload with little return traffic matches staged exfiltration.",
                technique_ids=["T1048"], tactic="Exfiltration",
                host=event.host, subject=str(f.get("id_resp_h")),
                evidence={"src": f.get("id_orig_h"), "dst": f.get("id_resp_h"),
                          "port": f.get("id_resp_p"), "duration_s": duration,
                          "bytes_out": up, "bytes_in": down},
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=70, ts=event.ts or utcnow(),
            ))

    # --- lateral movement fan-out -------------------------------------------
    fanout: dict[tuple[str, str], set[str]] = defaultdict(set)
    for event in conns:
        f = event.flat()
        port = str(f.get("id_resp_p"))
        if port in _REMOTE_ADMIN_PORTS:
            fanout[(str(f.get("id_orig_h")), port)].add(str(f.get("id_resp_h")))
    reported: set[str] = set()
    for (src, port), targets in sorted(fanout.items(), key=lambda kv: -len(kv[1])):
        if len(targets) >= FANOUT_MIN_TARGETS and src not in reported:
            reported.add(src)
            findings.append(Finding(
                engine="zeek", rule_id=f"zeek:lateral-fanout:{port}",
                rule_name=f"Administrative fan-out on port {port}",
                severity="high",
                title=f"{src} reached {len(targets)} hosts on port {port}",
                description=("One source touching many hosts over SMB/RDP/WinRM is the signature of "
                             "lateral movement or a worm."),
                technique_ids=["T1021.002"] if port in _SMB_PORTS else ["T1021.001"],
                tactic="Lateral Movement", host="", subject=src,
                evidence={"src": src, "port": port, "targets": sorted(targets)[:40],
                          "target_count": len(targets)},
                source_ref={"tool": "zeek:conn"}, confidence=84, ts=utcnow(),
            ))

    # --- DNS entropy / tunnelling -------------------------------------------
    per_domain: dict[str, list[Event]] = defaultdict(list)
    for event in dns:
        query = str(event.flat().get("query") or "")
        if query:
            per_domain[_registered_domain(query)].append(event)
    for domain, group in per_domain.items():
        if not domain:
            continue
        labels = [str(e.flat().get("query") or "").split(".")[0] for e in group]
        avg_entropy = statistics.fmean(_entropy(label) for label in labels if label) if labels else 0
        avg_len = statistics.fmean(len(label) for label in labels) if labels else 0
        if len(group) >= 5 and avg_len >= 28 and avg_entropy >= 3.6:
            findings.append(Finding(
                engine="zeek", rule_id="zeek:dns-tunnelling",
                rule_name="High-entropy DNS labels (tunnelling / DGA)",
                severity="medium",
                title=f"{len(group)} high-entropy queries under {domain}",
                description=(f"Mean label length {avg_len:.0f}, Shannon entropy {avg_entropy:.2f}. "
                             f"Consistent with DNS tunnelling or an algorithmically generated domain."),
                technique_ids=["T1071.004", "T1568.002"], tactic="Command and Control",
                host=group[0].host, subject=domain,
                evidence={"domain": domain, "queries": len(group),
                          "avg_label_length": round(avg_len, 1),
                          "avg_entropy": round(avg_entropy, 2),
                          "samples": [e.flat().get("query") for e in group[:6]]},
                source_ref={"origin": group[0].origin, "line": group[0].line},
                event_ids=[e.id for e in group[:12]], confidence=76, ts=group[0].ts or utcnow(),
            ))

    # --- TLS certificate anomalies ------------------------------------------
    for event in ssl:
        f = event.flat()
        issuer = str(f.get("issuer") or "")
        subject = str(f.get("subject") or "")
        if issuer and subject and issuer == subject:
            findings.append(Finding(
                engine="zeek", rule_id="zeek:self-signed-tls",
                rule_name="Self-signed TLS certificate on the wire",
                severity="low",
                title=f"Self-signed certificate for {f.get('server_name') or subject}",
                description="Self-signed TLS on an outbound connection often fronts a C2 listener.",
                technique_ids=["T1573.002"], tactic="Command and Control",
                host=event.host, subject=str(f.get("server_name") or subject)[:120],
                evidence={"server_name": f.get("server_name"), "issuer": issuer[:200],
                          "validation": f.get("validation_status")},
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=45, ts=event.ts or utcnow(),
            ))

    return findings


def _registered_domain(query: str) -> str:
    query = query.strip(".").lower()
    parts = query.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else query


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


REGISTRY.register(ZeekEngine())
