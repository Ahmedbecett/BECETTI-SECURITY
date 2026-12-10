"""Engine 1/8 — Microsoft Defender.

Real invocation of the operating system's own antivirus:

1. ``MpCmdRun.exe -SignatureUpdate``   (signature freshness)
2. ``MpCmdRun.exe -Scan -ScanType 3 -File <target> -DisableRemediation``
3. ``Get-MpThreatDetection`` via PowerShell  (detection history)
4. ``Get-MpComputerStatus``      via PowerShell  (engine/AV status)

Exit codes are interpreted per Microsoft's documented contract:
``0`` clean, ``2`` threats found/action taken, ``1`` error, ``4294967295`` (-1)
invalid arguments. A sandbox without Defender reports ``not_installed`` with
the exact remediation command — it never fabricates a verdict.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..models import EngineResult, Finding, utcnow
from ..tooling import IS_WINDOWS, find_tool, probe_version, run_tool

INSTALL_HINT = (
    "Run on Windows 10/11 with Defender enabled: "
    "`Get-MpComputerStatus` must succeed. On Server, install the "
    "\"Windows Defender Antivirus\" feature: "
    "Install-WindowsFeature Windows-Defender"
)


class DefenderEngine(Engine):
    engine_id = "defender"
    name = "Microsoft Defender"
    category = "endpoint"
    description = "Real MpCmdRun.exe signature scan + Get-MpThreatDetection history."
    mitre_hint = "T1204 / T1055 — execution & process injection payloads"

    def _powershell(self, script: str, timeout: int = 120) -> dict:
        return run_tool(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", f"{script} | ConvertTo-Json -Compress -Depth 4"],
            timeout=timeout,
        )

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        mp = find_tool("defender")
        if not mp:
            result.state = "not_installed"
            result.detail = "MpCmdRun.exe was not found (Defender absent or non-Windows host)."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started)

        result.executable = mp
        ver = run_tool([mp, "-Version"], timeout=60)
        banner = (ver["stdout"] or ver["stderr"]).strip().splitlines()
        result.version = banner[0][:160] if banner else ""
        result.command = ver["command"]
        result.exit_code = ver["exit_code"]

        status = self._powershell("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
                                  "RealTimeProtectionEnabled,AntivirusSignatureVersion,"
                                  "AntivirusSignatureLastUpdated,AMEngineVersion", timeout=90)
        details: dict = {}
        if status["ok"] and status["stdout"].strip():
            try:
                details = json.loads(status["stdout"])
            except json.JSONDecodeError:
                details = {}
        result.detail = (
            f"AV enabled={details.get('AntivirusEnabled')} "
            f"RTP={details.get('RealTimeProtectionEnabled')} "
            f"signatures={details.get('AntivirusSignatureVersion')} "
            f"({details.get('AntivirusSignatureLastUpdated')})"
            if details else f"Version banner: {result.version or 'n/a'}"
        )
        if details.get("AntivirusSignatureVersion"):
            result.version = f"{result.version} · sig {details['AntivirusSignatureVersion']}".strip()
        result.state = "ok" if (details.get("AntivirusEnabled", True)) else "degraded"
        result.artifacts = ["Get-MpComputerStatus"]
        return self._finish(result, started)

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        mp = find_tool("defender")
        if not mp:
            result.state = "not_installed"
            result.detail = "Defender is not present on this host — no verdict was produced."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started), []

        result.executable = mp
        result.version = probe_version("defender", mp) or "system"
        findings: list[Finding] = []
        commands: list[str] = []

        # --- 1. signature refresh (real, silent, 60s budget) -------------------
        upd = run_tool([mp, "-SignatureUpdate"], timeout=180)
        commands.append(upd["command"])
        signature_state = "updated" if upd["ok"] else f"update failed: {upd['error'][:160]}"

        # --- 2. on-demand scan of the requested targets ------------------------
        targets = [p for p in ctx.targets if Path(p).exists()]
        result.records_in = len(targets)
        for target in targets:
            scan = run_tool([mp, "-Scan", "-ScanType", "3", "-File", str(target),
                             "-DisableRemediation", "-ReturnHR"], timeout=900)
            commands.append(scan["command"])
            result.exit_code = scan["exit_code"]
            text = ((scan["stdout"] or "") + "\n" + (scan["stderr"] or ""))
            detections = _parse_mpscan_detections(text)
            if detections or scan["exit_code"] == 2:
                for det in detections or [{"name": "Threat found (exit code 2)"}]:
                    findings.append(Finding(
                        engine=self.engine_id, rule_id=f"defender:{det.get('name', 'threat')[:80]}",
                        rule_name=f"Defender: {det.get('name', 'Threat detected')}",
                        severity="critical",
                        title=f"Microsoft Defender detected {det.get('name', 'a threat')}",
                        description=(det.get("path") or str(target)),
                        subject=str(target), technique_ids=["T1204"],
                        evidence={"detection": det, "exit_code": scan["exit_code"],
                                  "signature_state": signature_state,
                                  "raw": _tail(text)},
                        source_ref={"tool": "MpCmdRun.exe", "command": scan["command"],
                                    "exit_code": scan["exit_code"]},
                        confidence=95, ts=utcnow(),
                    ))
            elif not scan["ok"] and scan["exit_code"] not in (0, None):
                result.state = "degraded"
                result.error = (result.error + "; " + scan["error"])[:2000]

        # --- 3. real detection history ----------------------------------------
        history = self._powershell(
            "Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | "
            "Select-Object -First 40 ThreatID,InitialDetectionTime,Resources,ActionSuccess,"
            "ThreatStatusErrorCode,ThreatStatusID", timeout=120)
        commands.append(history["command"])
        if history["ok"] and history["stdout"].strip():
            try:
                rows = json.loads(history["stdout"])
                if isinstance(rows, dict):
                    rows = [rows]
            except json.JSONDecodeError:
                rows = []
            for row in rows or []:
                resources = row.get("Resources") or []
                if isinstance(resources, str):
                    resources = [resources]
                findings.append(Finding(
                    engine=self.engine_id,
                    rule_id=f"defender:{row.get('ThreatID')}",
                    rule_name=f"Defender detection {row.get('ThreatID')}",
                    severity="high",
                    title=f"Defender detection history: threat {row.get('ThreatID')}",
                    description=", ".join(str(r) for r in resources)[:500],
                    subject=str(resources[0]) if resources else str(row.get("ThreatID")),
                    technique_ids=["T1204"], evidence=row,
                    source_ref={"tool": "Get-MpThreatDetection", "command": history["command"]},
                    confidence=90, ts=utcnow(),
                ))
            result.records_in += len(rows or [])

        result.command = " | ".join(commands)
        result.detail = (f"{len(targets)} target(s) scanned, signature update {signature_state}, "
                         f"{len(findings)} detection(s).")
        if not targets:
            result.state = "degraded"
            result.detail += " No scan target was supplied — only history/signatures were checked."
        result.artifacts = ["MpCmdRun.exe -SignatureUpdate", "MpCmdRun.exe -Scan",
                            "Get-MpThreatDetection"]
        return self._finish(result, started, findings), findings


def _tail(text: str, limit: int = 1500) -> str:
    return text.strip()[-limit:]


_THREAT_LINE = re.compile(r"(?P<name>[\w:.\-@ ]+?)\s+(?:->|found in|File:)\s+(?P<path>.+)$", re.I)


def _parse_mpscan_detections(text: str) -> list[dict]:
    """Parse both localised and English MpCmdRun detection output shapes."""
    out: list[dict] = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        low = line.lower()
        if "threat" in low and ("found" in low or "detected" in low or "->" in line):
            match = _THREAT_LINE.search(line)
            if match:
                out.append({"name": match.group("name").strip(" -:>"),
                            "path": match.group("path").strip()})
            else:
                out.append({"name": line[:160]})
        elif line.startswith(("file:", "path:")) and out:
            out[-1]["path"] = line.split(":", 1)[1].strip()
        elif line.startswith("Threat") and ":" in line and i + 1 < len(lines):
            out.append({"name": line.split(":", 1)[1].strip()})
    return out


REGISTRY.register(DefenderEngine())
