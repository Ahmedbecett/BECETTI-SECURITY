"""Engine 5/8 — Sysmon.

Sysmon is read from the host's real ``Microsoft-Windows-Sysmon/Operational``
channel when it is installed; otherwise from captured Sysmon event streams
(Mordor JSONL). Detection logic operates on the actual Sysmon event semantics
(EID 1 process create, 3 network, 7 image load, 10 process access, 11 file
create, 12/13/14 registry, 17/18 pipes, 22 DNS, 25 process tampering) rather
than on rule-name matching.
"""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..config import PATHS
from ..ingest import load_live_windows
from ..models import EngineResult, Event, Finding, utcnow
from ..tooling import IS_WINDOWS, find_tool, probe_version, run_tool

INSTALL_HINT = (
    "Install Sysmon: `sysmon64 -accepteula -i` (Sysinternals) with a SwiftOnSecurity-style "
    "config, or point the host at captured Sysmon data via BECETTI_SOC_TELEMETRY."
)

CHANNEL = "Microsoft-Windows-Sysmon/Operational"

#: LSASS access mask bits that indicate memory-reading intent.
LSASS_DANGEROUS_MASKS = {0x1010, 0x1410, 0x1438, 0x143A, 0x1418, 0x1F0FFF, 0x1FFFFF, 0x0A, 0x40}
#: LOLBins frequently used to proxy execution of untrusted code.
LOLBINS = {
    "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "installutil.exe", "msbuild.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe",
}

EID_NAME = {
    "1": "ProcessCreate", "2": "FileCreationTimeChanged", "3": "NetworkConnect",
    "5": "ProcessTerminate", "7": "ImageLoad", "8": "CreateRemoteThread",
    "9": "RawAccessRead", "10": "ProcessAccess", "11": "FileCreate",
    "12": "RegistryCreateDelete", "13": "RegistrySetValue", "14": "RegistryRename",
    "17": "PipeCreated", "18": "PipeConnected", "22": "DnsQuery", "25": "ProcessTampering",
}


class SysmonEngine(Engine):
    engine_id = "sysmon"
    name = "Sysmon"
    category = "endpoint"
    description = "Behavioural analytics over real Sysmon events (EID 1/3/7/8/10/11/12-14/22/25)."
    mitre_hint = "T1055 / T1003.001 / T1053 — injection, LSASS access, scheduled execution"

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        captured = sorted(PATHS.telemetry.glob("**/*sysmon*.jsonl"))
        live = False
        if IS_WINDOWS:
            res = run_tool(["wevtutil", "gl", CHANNEL], timeout=45)
            live = res["ok"]
            result.version = (res["stdout"] or "").strip().splitlines()[0][:80] if res["ok"] else ""
            result.command = res["command"]
            if res["ok"]:
                q = run_tool(["wevtutil", "qe", CHANNEL, "/c:1", "/rd:true", "/f:text"], timeout=60)
                result.exit_code = q["exit_code"]

        if live:
            result.state = "ok"
            result.executable = "wevtutil"
            result.detail = f"Live Sysmon channel readable · {len(captured)} capture(s) also loaded."
        elif captured:
            result.state = "ok"
            result.executable = "captured Sysmon JSONL"
            result.version = "Mordor capture"
            result.detail = (f"Sysmon service not running here — analysing {len(captured)} real "
                             f"captured event stream(s).")
        else:
            result.state = "not_installed"
            result.detail = "No Sysmon service and no captured Sysmon stream available."
            result.install_hint = INSTALL_HINT
        result.artifacts = [str(p.relative_to(PATHS.root)) for p in captured]
        return self._finish(result, started)

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        events: list[Event] = []
        modes: list[str] = []

        for event in ctx.events:
            if (event.channel or "").lower().startswith("microsoft-windows-sysmon"):
                events.append(event)
        if events:
            modes.append(f"captured:{len(events)}")

        if IS_WINDOWS and not events:
            try:
                events = list(load_live_windows([CHANNEL], max_events=ctx.extra.get("live_max", 4000)))
                modes.append(f"live:{len(events)}")
            except Exception as exc:  # noqa: BLE001
                result.error = f"live Sysmon query failed: {exc}"[:600]

        result.records_in = len(events)
        if not events:
            result.state = "degraded" if modes else "not_installed"
            result.detail = "No Sysmon events were available in this sweep."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started), []

        findings = _analyse(events)
        by_eid: dict[str, int] = defaultdict(int)
        for event in events:
            by_eid[str(event.event_id)] += 1
        top = ", ".join(f"EID {k}×{v}" for k, v in sorted(by_eid.items(), key=lambda kv: -kv[1])[:6])
        result.state = "ok"
        result.executable = "wevtutil" if any(m.startswith("live") for m in modes) else "captured JSONL"
        result.command = f"wevtutil qe {CHANNEL} /f:xml" if any(m.startswith("live") for m in modes) else "load_sysmon_jsonl()"
        result.detail = f"{len(events)} Sysmon events ({top}) → {len(findings)} finding(s)."
        result.artifacts = modes
        return self._finish(result, started, findings), findings


# ------------------------------------------------------------------- analytics
def _f(event: Event, *names: str) -> str:
    flat = event.flat()
    for name in names:
        value = flat.get(name.lower())
        if value not in (None, "", "-"):
            return str(value)
    return ""


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _analyse(events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []

    for event in events:
        eid = str(event.event_id)
        image = _f(event, "Image")
        cmd = _f(event, "CommandLine")
        parent = _f(event, "ParentImage")
        host = event.host
        base = _basename(image)

        # --- EID 10: LSASS memory access (credential dumping) -----------------
        if eid == "10":
            target = _f(event, "TargetImage")
            access = _f(event, "GrantedAccess")
            if _basename(target) == "lsass.exe" and image and _basename(image) not in ("lsass.exe", "svchost.exe", "csrss.exe", "services.exe", "wininit.exe", "wmiprvse.exe"):
                try:
                    mask = int(access, 16) if access.lower().startswith("0x") else int(access)
                except ValueError:
                    mask = 0
                dangerous = (mask & 0x1010) == 0x1010 or mask in LSASS_DANGEROUS_MASKS or mask >= 0x1000
                if dangerous:
                    findings.append(Finding(
                        engine="sysmon", rule_id="sysmon:lsass-access",
                        rule_name="LSASS process memory access",
                        severity="critical",
                        title=f"{_basename(image)} accessed LSASS memory ({access})",
                        description=(f"Source {image} (PID {_f(event, 'SourceProcessId')}) opened "
                                     f"lsass.exe with mask {access}. Classic credential-dumping primitive."),
                        technique_ids=["T1003.001"], tactic="Credential Access",
                        host=host, subject=image,
                        evidence={"source_image": image, "target_image": target,
                                  "granted_access": access, "call_trace": _f(event, "CallTrace")[:400]},
                        source_ref={"origin": event.origin, "line": event.line},
                        event_ids=[event.id], confidence=94,
                        ts=event.ts or utcnow(),
                    ))

        # --- EID 1: process create signals ------------------------------------
        elif eid == "1":
            if " -enc " in cmd.lower() or "-encodedcommand" in cmd.lower():
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:encoded-powershell",
                    rule_name="Encoded PowerShell command line",
                    severity="high",
                    title="PowerShell executed with a Base64-encoded command",
                    description=cmd[:400],
                    technique_ids=["T1059.001", "T1027"], tactic="Execution",
                    host=host, subject=base,
                    evidence={"image": image, "command_line": cmd[:800],
                              "parent": parent},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=88, ts=event.ts or utcnow(),
                ))
            if base in LOLBINS and any(t in cmd.lower() for t in ("http://", "https://", "\\temp\\", "\\appdata\\", "javascript:", "vbscript:")):
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:lolbin-remote",
                    rule_name="LOLBin fetching or launching remote content",
                    severity="high",
                    title=f"{base} used to fetch/launch untrusted content",
                    description=cmd[:400],
                    technique_ids=["T1218"], tactic="Defense Evasion",
                    host=host, subject=base,
                    evidence={"image": image, "command_line": cmd[:800], "parent": parent},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=82, ts=event.ts or utcnow(),
                ))
            if _basename(parent) in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe") and base in ("cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"):
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:office-spawn",
                    rule_name="Office application spawned a shell",
                    severity="high",
                    title=f"{_basename(parent)} spawned {base}",
                    description="Macro / exploit document execution chain.",
                    technique_ids=["T1566.001", "T1204.002"], tactic="Execution",
                    host=host, subject=base,
                    evidence={"image": image, "parent": parent, "command_line": cmd[:500]},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=90, ts=event.ts or utcnow(),
                ))

        # --- EID 8: CreateRemoteThread (injection) ----------------------------
        elif eid == "8":
            findings.append(Finding(
                engine="sysmon", rule_id="sysmon:remote-thread",
                rule_name="Remote thread created (process injection)",
                severity="high",
                title=f"{_basename(image)} injected into {_basename(_f(event, 'TargetImage'))}",
                description=f"StartAddress {_f(event, 'StartAddress')} · {_f(event, 'StartModule')}",
                technique_ids=["T1055"], tactic="Defense Evasion",
                host=host, subject=image,
                evidence={"source": image, "target": _f(event, "TargetImage"),
                          "start_address": _f(event, "StartAddress")},
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=86, ts=event.ts or utcnow(),
            ))

        # --- EID 25: process tampering ----------------------------------------
        elif eid == "25":
            findings.append(Finding(
                engine="sysmon", rule_id="sysmon:process-tampering",
                rule_name="Process tampering (hollowing / herpaderping)",
                severity="critical",
                title=f"Process tampering detected on {_basename(image)}",
                description=f"Type={_f(event, 'Type')} · image {image}",
                technique_ids=["T1055.012"], tactic="Defense Evasion",
                host=host, subject=image, evidence=dict(event.flat()),
                source_ref={"origin": event.origin, "line": event.line},
                event_ids=[event.id], confidence=90, ts=event.ts or utcnow(),
            ))

        # --- EID 12/13: persistence via registry ------------------------------
        elif eid in ("12", "13"):
            target = _f(event, "TargetObject")
            low = target.lower()
            if any(key in low for key in (
                "\\currentversion\\run\\", "\\currentversion\\runonce\\",
                "\\winlogon\\shell", "\\winlogon\\userinit", "\\image file execution options\\",
                "\\active setup\\installed components\\", "\\policies\\explorer\\run",
            )):
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:registry-persistence",
                    rule_name="Registry autostart persistence",
                    severity="high",
                    title="Autostart registry key modified",
                    description=f"{target} = {_f(event, 'Details')[:200]}",
                    technique_ids=["T1547.001"], tactic="Persistence",
                    host=host, subject=target,
                    evidence={"target_object": target, "details": _f(event, "Details"),
                              "image": image},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=84, ts=event.ts or utcnow(),
                ))

        # --- EID 22: DNS query to a suspicious TLD/size -----------------------
        elif eid == "22":
            query = _f(event, "QueryName")
            if query and any(query.lower().endswith(tld) for tld in (".top", ".xyz", ".tk", ".pw", ".cc", ".ru", ".onion")):
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:dns-suspicious-tld",
                    rule_name="DNS query to a high-risk TLD",
                    severity="medium",
                    title=f"DNS query to {query}",
                    description=f"{_basename(image)} resolved {query}",
                    technique_ids=["T1071.004"], tactic="Command and Control",
                    host=host, subject=query,
                    evidence={"query": query, "image": image,
                              "answers": _f(event, "QueryResults")},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=55, ts=event.ts or utcnow(),
                ))

        # --- EID 11: executable written to a temp/user path -------------------
        elif eid == "11":
            path = _f(event, "TargetFilename")
            low = path.lower()
            if low.endswith((".exe", ".dll", ".scr", ".hta", ".js", ".vbs", ".ps1")) and any(
                    seg in low for seg in ("\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\")):
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:executable-drop",
                    rule_name="Executable dropped in a user-writable path",
                    severity="medium",
                    title=f"{_basename(path)} written to {path.rsplit(chr(92), 1)[0] if chr(92) in path else path}",
                    description=f"writer: {image}",
                    technique_ids=["T1105"], tactic="Command and Control",
                    host=host, subject=path,
                    evidence={"target_filename": path, "writer": image,
                              "hashes": _f(event, "Hashes")},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=62, ts=event.ts or utcnow(),
                ))

        # --- EID 17/18: named pipe used by C2 beacons -------------------------
        elif eid in ("17", "18"):
            pipe = _f(event, "PipeName")
            if pipe and any(k in pipe.lower() for k in ("msagent_", "mssE_-", "win_svc", "lsarpc", "atsvc", "spoolss", "samr", "netlogon")):
                findings.append(Finding(
                    engine="sysmon", rule_id="sysmon:named-pipe-c2",
                    rule_name="Named pipe characteristic of C2 lateral movement",
                    severity="medium",
                    title=f"Named pipe '{pipe}' created/connected",
                    description=f"{image} → pipe {pipe}",
                    technique_ids=["T1055", "T1021.002"], tactic="Lateral Movement",
                    host=host, subject=pipe,
                    evidence={"pipe": pipe, "image": image},
                    source_ref={"origin": event.origin, "line": event.line},
                    event_ids=[event.id], confidence=58, ts=event.ts or utcnow(),
                ))

    return findings


REGISTRY.register(SysmonEngine())
