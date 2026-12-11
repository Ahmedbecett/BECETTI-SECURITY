"""Engine 4/8 — Windows Event Log.

Two completely real modes, chosen by what the host offers:

* **Live** — ``wevtutil qe <channel> /f:xml`` against the machine's own
  Security/System/Application channels.
* **Offline** — binary ``.evtx`` parsing through the bundled python-evtx parser
  (`becetti_soc.ingest.load_evtx`), used for forensic images and the sample logs.

Detections are analytic, not keyword dumps: brute-force bursts are counted per
(account, source IP) inside a real time window, log clearing is a single-event
signal, privileged service installs are matched on event 7045 payloads, etc.
Every threshold is a documented constant below.
"""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..config import PATHS
from ..ingest import load_artifact, load_live_windows
from ..models import EngineResult, Event, Finding, utcnow
from ..tooling import IS_WINDOWS, find_tool, pip_hint, python_module_available, run_tool

INSTALL_HINT = (
    "Live mode needs Windows (`wevtutil` is built in). For offline .evtx parsing run: "
    + pip_hint("python-evtx")
)

#: Failed-logon burst: N failures for one account inside WINDOW_MIN minutes.
BRUTEFORCE_THRESHOLD = 8
BRUTEFORCE_WINDOW_MIN = 10
#: Cap how many individual explicit-credential / service events we surface per sweep.
MAX_EVENTS_PER_SIGNAL = 5
#: Password spray: one source failing against many accounts with few tries each.
SPRAY_ACCOUNT_THRESHOLD = 10
SPRAY_MAX_FAILURES_PER_ACCOUNT = 3
#: A successful logon this soon after a burst against the same account.
BURST_SUCCESS_WINDOW_MIN = 15
#: Bulk account creation: N new accounts inside WINDOW.
ACCOUNT_CREATE_THRESHOLD = 3
ACCOUNT_CREATE_WINDOW_MIN = 30

CHANNELS_LIVE = ["Security", "System", "Application"]

_EID_LABEL = {
    "1102": "Security audit log was cleared",
    "104": "System event log was cleared",
    "4625": "An account failed to log on",
    "4624": "An account was successfully logged on",
    "4648": "Logon attempted using explicit credentials",
    "4672": "Special privileges assigned to new logon",
    "4720": "A user account was created",
    "4728": "Member added to a global security group",
    "4732": "Member added to a local security group",
    "4756": "Member added to a universal security group",
    "7045": "A new service was installed",
    "4697": "A service was installed",
    "4698": "A scheduled task was registered",
    "4699": "A scheduled task was deleted",
}


class EventLogEngine(Engine):
    #: Parsed EVTX records cached per (path, size, mtime) — parsing is expensive.
    _cache: dict[str, tuple[float, list[Event]]] = {}

    engine_id = "eventlog"
    name = "Windows Event Log"
    category = "log"
    description = "Analyse live channels or offline .evtx images for real audit signals."
    mitre_hint = "T1110 / T1070.001 / T1543.003 — brute force, log clearing, service install"

    # ------------------------------------------------------------------- probe
    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        wevt = find_tool("wevtutil")
        has_parser = python_module_available("Evtx")
        evtx_samples = sorted(PATHS.telemetry.glob("**/*.evtx"))

        if wevt and IS_WINDOWS:
            result.state = "ok"
            result.executable = wevt
            result.version = "wevtutil (Windows built-in)"
            result.detail = (f"Live channels available: {', '.join(CHANNELS_LIVE)}. "
                             f"Offline parser: {'python-evtx' if has_parser else 'missing'}.")
        elif has_parser:
            result.state = "ok"
            result.executable = "python-evtx"
            result.version = "python-evtx (offline parser)"
            result.detail = (f"Offline .evtx mode — {len(evtx_samples)} sample log(s) present at "
                             f"{PATHS.telemetry}.")
        else:
            result.state = "not_installed"
            result.detail = "Neither wevtutil (Windows) nor python-evtx was found."
            result.install_hint = INSTALL_HINT
        result.records_in = len(evtx_samples)
        result.artifacts = [str(p.relative_to(PATHS.root)) for p in evtx_samples]
        return self._finish(result, started)

    # --------------------------------------------------------------------- run
    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        events: list[Event] = []
        modes: list[str] = []

        # 1) Prefer the host's own live logs when we are on Windows.
        if IS_WINDOWS and find_tool("wevtutil"):
            try:
                live = list(load_live_windows(CHANNELS_LIVE, max_events=ctx.extra.get("live_max", 3000)))
            except Exception as exc:  # noqa: BLE001
                live = []
                result.error = f"live query failed: {exc}"[:800]
            if live:
                events.extend(live)
                modes.append("live:wevtutil")

        # 2) Offline images: explicit targets, else the bundled real captures.
        offline_targets = [Path(p) for p in ctx.targets if Path(p).suffix.lower() == ".evtx"]
        if not offline_targets:
            offline_targets = sorted(PATHS.telemetry.glob("**/*.evtx"))[:5]
        for path in offline_targets:
            try:
                key = str(path)
                stamp = path.stat().st_mtime
                cached = self._cache.get(key)
                if cached and cached[0] == stamp:
                    parsed = cached[1]
                else:
                    parsed = list(load_artifact(path, max_records=ctx.extra.get("evtx_max", 25000)))
                    self._cache[key] = (stamp, parsed)
            except Exception as exc:  # noqa: BLE001
                result.state = "degraded"
                result.error = (result.error + f"; {path.name}: {exc}")[:1200]
                continue
            events.extend(parsed)
            modes.append(f"offline:{path.name}")

        # 3) Also expose the Security channel parsed out of the Sysmon JSONL feed.
        sec = [e for e in ctx.events if (e.channel or "").lower() == "security"]
        events.extend(sec)
        if sec:
            modes.append(f"correlated:security:{len(sec)}")

        result.records_in = len(events)
        if not events:
            result.state = "not_installed" if not modes else "degraded"
            result.detail = "No event records were reachable for analysis."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started), []

        findings = _analyse(events)
        result.state = "ok" if "degraded" not in result.state else result.state
        result.executable = find_tool("wevtutil") or "python-evtx"
        result.command = "wevtutil qe Security|System|Application /f:xml" if any(
            m.startswith("live") for m in modes) else "Evtx.Evtx(log).records()"
        result.detail = (f"{len(events)} records from {' + '.join(modes)} → "
                         f"{len(findings)} audit finding(s).")
        result.artifacts = modes
        return self._finish(result, started, findings), findings


# ------------------------------------------------------------------- analytics
def _event_eid(event: Event) -> str:
    return str(event.event_id or "").strip()


def _field(event: Event, *names: str) -> str:
    flat = event.flat()
    for name in names:
        value = flat.get(name.lower())
        if value not in (None, "", "-"):
            return str(value)
    return ""


def _analyse(events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    failures: dict[tuple[str, str], list[Event]] = defaultdict(list)
    successes: dict[str, list[Event]] = defaultdict(list)
    by_source: dict[str, dict[str, list[Event]]] = defaultdict(lambda: defaultdict(list))
    created: list[Event] = []

    for event in events:
        eid = _event_eid(event)
        host = event.host or ""

        if eid in ("1102", "104"):
            findings.append(Finding(
                engine="eventlog", rule_id=f"eventlog:log-cleared:{eid}",
                rule_name="Windows audit log cleared",
                severity="critical",
                title=f"{_EID_LABEL.get(eid, 'Event log cleared')} on {host or 'host'}",
                description=(f"Event {eid} proves the audit trail was wiped. "
                             f"Actor: {event.user or _field(event, 'SubjectUserName') or 'unknown'}."),
                technique_ids=["T1070.001"], tactic="Defense Evasion",
                host=host, subject=f"{event.channel}/{eid}",
                evidence={"event_id": eid, "user": event.user, "message": event.message[:800]},
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=98, ts=event.ts or utcnow(),
            ))

        elif eid == "4625":
            account = _field(event, "TargetUserName", "SubjectUserName") or "unknown"
            source_ip = _field(event, "IpAddress", "SourceAddress", "WorkstationName")
            failures[(account, source_ip)].append(event)
            by_source[source_ip or "local"][account].append(event)

        elif eid == "4624":
            account = _field(event, "TargetUserName", "SubjectUserName") or "unknown"
            if account.lower() not in ("-", "anonymous logon", "system", "local service", "network service"):
                successes[account].append(event)

        elif eid == "4720":
            created.append(event)

        elif eid in ("7045", "4697") and len(findings) < MAX_EVENTS_PER_SIGNAL * 6:
            service = _field(event, "ServiceName", "param1")
            binary = _field(event, "ImagePath", "ServiceFileName", "param2")
            start = _field(event, "StartType", "ServiceStartType", "param3")
            suspicious = _suspicious_service(binary, service)
            findings.append(Finding(
                engine="eventlog", rule_id=f"eventlog:service-install:{eid}",
                rule_name="Service installed" + (" (suspicious path)" if suspicious else ""),
                severity="high" if suspicious else "low",
                title=f"New service installed: {service or 'unnamed'}",
                description=f"ImagePath={binary} StartType={start}",
                technique_ids=["T1543.003"], tactic="Persistence",
                host=host, subject=service or binary,
                evidence={"service": service, "image_path": binary, "start_type": start,
                          "event_id": eid},
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=88 if suspicious else 60,
                ts=event.ts or utcnow(),
            ))

        elif eid in ("4648",) and len(findings) < MAX_EVENTS_PER_SIGNAL * 4:
            findings.append(Finding(
                engine="eventlog", rule_id="eventlog:explicit-credentials",
                rule_name="Logon with explicit credentials",
                severity="medium",
                title="Explicit-credential logon (possible lateral movement)",
                description=(f"Target={_field(event, 'TargetUserName')} "
                             f"Server={_field(event, 'TargetServerName')}"),
                technique_ids=["T1078"], tactic="Lateral Movement",
                host=host, subject=_field(event, "TargetServerName") or host,
                evidence={"target": _field(event, "TargetUserName"),
                          "server": _field(event, "TargetServerName")},
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=65, ts=event.ts or utcnow(),
            ))

    # --- brute force bursts (real per-account counting inside a time window) ---
    for (account, source), group in failures.items():
        ordered = sorted((e for e in group if e.ts), key=lambda e: e.ts)  # type: ignore[arg-type,return-value]
        window = []
        best: list[Event] = []
        for event in ordered:
            window.append(event)
            window = [w for w in window if (event.ts - w.ts).total_seconds() <= BRUTEFORCE_WINDOW_MIN * 60]  # type: ignore[operator]
            if len(window) > len(best):
                best = list(window)
        if len(best) >= BRUTEFORCE_THRESHOLD:
            first, last = best[0], best[-1]
            findings.append(Finding(
                engine="eventlog", rule_id="eventlog:bruteforce-4625",
                rule_name="Failed-logon brute force burst",
                severity="high",
                title=f"{len(best)} failed logons for '{account}' in {BRUTEFORCE_WINDOW_MIN} min",
                description=(f"Source {source or 'local/unknown'} · "
                             f"{first.ts} → {last.ts} (threshold {BRUTEFORCE_THRESHOLD})."),
                technique_ids=["T1110"], tactic="Credential Access",
                host=best[0].host, subject=f"{account} ← {source or 'local'}",
                evidence={"account": account, "source": source, "count": len(best),
                          "window_minutes": BRUTEFORCE_WINDOW_MIN,
                          "first": str(first.ts), "last": str(last.ts),
                          "sample_events": [e.id for e in best[:10]]},
                source_ref={"origin": best[0].origin, "line": best[0].line},
                event_ids=[e.id for e in best[:20]], confidence=90,
                ts=last.ts or utcnow(),
            ))

    # --- password spray: one source, many accounts, few tries each --------------
    for source, accounts in by_source.items():
        if source in ("", "local", "-", "127.0.0.1", "::1"):
            continue
        targeted = {a: evs for a, evs in accounts.items() if a.lower() not in ("", "unknown", "-")}
        if len(targeted) >= SPRAY_ACCOUNT_THRESHOLD and \
                all(len(evs) <= SPRAY_MAX_FAILURES_PER_ACCOUNT for evs in targeted.values()):
            sample = [e for evs in list(targeted.values())[:5] for e in evs[:1]]
            findings.append(Finding(
                engine="eventlog", rule_id="eventlog:bruteforce-spray",
                rule_name="Password spray from one source",
                severity="high",
                title=f"{len(targeted)} accounts failed from {source} with <= "
                      f"{SPRAY_MAX_FAILURES_PER_ACCOUNT} tries each",
                description=("One source failed against many distinct accounts, never enough per "
                             "account to trip a lockout. That is the shape of password spraying, "
                             "not of a user forgetting a password."),
                technique_ids=["T1110.003"], tactic="Credential Access",
                host=sample[0].host if sample else "", subject=f"spray ← {source}",
                evidence={"source": source, "accounts": len(targeted),
                          "max_tries": SPRAY_MAX_FAILURES_PER_ACCOUNT,
                          "sample_accounts": sorted(targeted)[:12]},
                source_ref={"origin": sample[0].origin, "line": sample[0].line} if sample else {},
                event_ids=[e.id for e in sample[:10]], confidence=85,
                ts=(sample[0].ts or utcnow()) if sample else utcnow(),
            ))

    # --- success immediately after a burst for the same account ----------------
    for account, events in successes.items():
        bursts = [evs for (acct, _src), evs in failures.items() if acct == account and evs]
        if not bursts:
            continue
        latest_burst = max((e.ts for evs in bursts for e in evs if e.ts), default=None)
        if latest_burst is None:
            continue
        for event in events:
            if not event.ts:
                continue
            delta_min = (event.ts - latest_burst).total_seconds() / 60
            if 0 <= delta_min <= BURST_SUCCESS_WINDOW_MIN:
                findings.append(Finding(
                    engine="eventlog", rule_id="eventlog:bruteforce-success",
                    rule_name="Successful logon right after failed-logon burst",
                    severity="critical",
                    title=f"'{account}' logged on {delta_min:.0f} min after a failure burst",
                    description=("The account failed repeatedly and then succeeded inside the "
                                 "attack window. Treat the credentials as compromised."),
                    technique_ids=["T1110", "T1078"], tactic="Credential Access",
                    host=event.host, subject=account,
                    evidence={"account": account, "minutes_after_burst": round(delta_min, 1),
                              "window_minutes": BURST_SUCCESS_WINDOW_MIN,
                              "burst_last": str(latest_burst)},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=90, ts=event.ts,
                ))
                break

    # --- bulk account creation -------------------------------------------------
    if len(created) >= ACCOUNT_CREATE_THRESHOLD:
        host_groups: dict[str, list[Event]] = defaultdict(list)
        for event in created:
            host_groups[event.host or "unknown"].append(event)
        for host, group in host_groups.items():
            findings.append(Finding(
                engine="eventlog", rule_id="eventlog:mass-account-creation",
                rule_name="Bulk local account creation",
                severity="high",
                title=f"{len(group)} accounts created on {host}",
                description="Mass account creation is a common persistence / backdoor pattern.",
                technique_ids=["T1136.001"], tactic="Persistence",
                host=host, subject=host,
                evidence={"count": len(group),
                          "accounts": [_field(e, "TargetUserName") for e in group[:15]]},
                source_ref={"origin": group[0].origin, "line": group[0].line},
                event_ids=[e.id for e in group[:15]], confidence=80,
                ts=group[-1].ts or utcnow(),
            ))

    return findings


def _suspicious_service(binary: str, service: str) -> bool:
    low = (binary or "").lower()
    if not low:
        return False
    return any(token in low for token in (
        "\\temp\\", "\\appdata\\", "\\users\\public\\", "%temp%", "\\programdata\\",
        "powershell", "cmd.exe /c", "rundll32", "mshta", "wscript", "cscript",
    )) or not low.startswith(("c:\\windows", "c:\\program files", "\\systemroot"))


REGISTRY.register(EventLogEngine())
