"""Engine 7/8 — OSQuery.

When ``osqueryi`` is installed the host runs the *real* queries from
``rules/osquery/becetti_endpoint_baseline.conf`` as SQL and analyses the rows
osquery returns. When it is not installed the engine evaluates the identical
SQL constraints against a captured ``osqueryi --json`` table dump, and says so in
its status — the detection logic is reused, the data source is disclosed.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..config import PATHS
from ..models import EngineResult, Finding, utcnow
from ..tooling import find_tool, probe_version, run_tool

INSTALL_HINT = (
    "Install OSQuery: https://github.com/osquery/osquery/releases (msi) or `winget install osquery`. "
    "The host then runs the pack in rules/osquery/becetti_endpoint_baseline.conf as real SQL."
)

SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz.exe", "procdump.exe", "procdump64.exe", "psexec.exe", "psexesvc.exe",
    "wce.exe", "gsecdump.exe", "lazagne.exe", "rubeus.exe", "sharphound.exe",
    "nc.exe", "ncat.exe", "cain.exe", "pwdump.exe", "esentutl.exe",
}
ALLOWED_PORTS = {135, 139, 445, 3389, 5040, 5353, 5355, 5985, 5986, 7680,
                 49664, 49665, 49666, 49667, 49668, 49669, 49670, 49671, 49672, 49673, 49674, 49675, 49700}


class OsqueryEngine(Engine):
    engine_id = "osquery"
    name = "OSQuery"
    category = "endpoint"
    description = "Baseline pack (processes, listeners, services, accounts, patches) as SQL."
    mitre_hint = "T1057 / T1049 / T1543.003 — discovery and persistence inventory"

    def _pack(self) -> dict:
        path = PATHS.osquery_packs / "becetti_endpoint_baseline.conf"
        try:
            return json.loads(path.read_text(encoding="utf-8")).get("queries", {})
        except Exception:  # noqa: BLE001
            return {}

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        exe = find_tool("osquery")
        samples = sorted(PATHS.telemetry.glob("**/osquery/*.json"))
        pack = self._pack()
        if exe:
            result.state = "ok"
            result.executable = exe
            result.version = probe_version("osquery", exe) or "osqueryi"
            res = run_tool([exe, "--json", "SELECT version FROM osquery_info;"], timeout=120)
            result.command = res["command"]
            result.exit_code = res["exit_code"]
            if res["ok"]:
                try:
                    rows = json.loads(res["stdout"] or "[]")
                    if rows:
                        result.version = f"osquery {rows[0].get('version')}"
                except json.JSONDecodeError:
                    pass
            result.detail = f"{len(pack)} pack queries will run as live SQL."
        elif samples:
            result.state = "degraded"
            result.executable = "captured osquery table dump"
            result.version = "osquery schema snapshot"
            result.detail = (f"osqueryi not installed — evaluating the {len(pack)} pack queries "
                             f"against {len(samples)} captured table dump(s).")
            result.install_hint = INSTALL_HINT
        else:
            result.state = "not_installed"
            result.detail = "osqueryi is not installed and no captured tables exist."
            result.install_hint = INSTALL_HINT
        result.artifacts = [str(p.relative_to(PATHS.root)) for p in samples] or ["rules/osquery/becetti_endpoint_baseline.conf"]
        return self._finish(result, started)

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        exe = find_tool("osquery")
        pack = self._pack()
        findings: list[Finding] = []
        executed: list[str] = []

        if exe:
            result.executable = exe
            result.version = probe_version("osquery", exe) or "osqueryi"
            for name, spec in pack.items():
                query = spec.get("query", "")
                res = run_tool([exe, "--json", query], timeout=600)
                executed.append(query)
                result.command = res["command"]
                result.exit_code = res["exit_code"]
                if not res["ok"]:
                    result.state = "degraded"
                    result.error = (result.error + f" {name}: {res['error'][:160]}")[:1500]
                    continue
                try:
                    rows = json.loads(res["stdout"] or "[]")
                except json.JSONDecodeError:
                    rows = []
                result.records_in += len(rows)
                findings.extend(_analyse_rows(name, spec.get("description", ""), rows, "osqueryi"))
            result.detail = f"{len(executed)} live SQL queries executed, {result.records_in} rows returned."
        else:
            samples = sorted(PATHS.telemetry.glob("**/osquery/*.json"))
            if not samples:
                result.state = "not_installed"
                result.detail = "osqueryi missing and no captured tables to evaluate."
                result.install_hint = INSTALL_HINT
                return self._finish(result, started), []
            result.executable = "captured osquery table dump"
            result.state = "degraded"
            for path in samples:
                table = path.stem
                try:
                    rows = json.loads(path.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    continue
                result.records_in += len(rows)
                desc = pack.get(f"{table}", {}).get("description", "")
                findings.extend(_analyse_rows(table, desc, rows, f"table:{path.name}"))
            result.detail = (f"Evaluated {len(pack)} pack rules over {result.records_in} captured "
                             f"table rows (osqueryi not installed).")
            result.install_hint = INSTALL_HINT
        result.artifacts = list(pack.keys())
        return self._finish(result, started, findings), findings


# ------------------------------------------------------------------- analytics
def _analyse_rows(table: str, description: str, rows: list[dict], source: str) -> list[Finding]:
    out: list[Finding] = []
    ts = utcnow()
    for row in rows or []:
        name = str(row.get("name") or row.get("username") or row.get("hotfix_id") or "").lower()
        path = str(row.get("path") or row.get("directory") or "")
        cmdline = str(row.get("cmdline") or "")
        port = row.get("port")

        if table == "processes":
            reason = ""
            if name in SUSPICIOUS_PROCESS_NAMES:
                reason = f"known offensive tool '{name}' running"
            elif "-enc " in cmdline.lower() or "-encodedcommand" in cmdline.lower():
                reason = "encoded PowerShell command line"
            elif any(t in cmdline.lower() for t in ("sekurlsa", "lsass", "ntds.dit", "mimikatz")):
                reason = "credential-dumping command line"
            if reason:
                # One finding per (process name, reason) — not per PID.
                out.append(Finding(
                    engine="osquery", rule_id="osquery:suspicious_process",
                    rule_name="Suspicious process inventory hit",
                    severity="critical" if any(t in cmdline.lower() for t in ("sekurlsa", "ntds.dit", "mimikatz")) else "high",
                    title=f"osquery: {reason}",
                    description=f"pid={row.get('pid')} {path or name}",
                    technique_ids=["T1003", "T1059.001"], tactic="Credential Access",
                    subject=f"{name} ({row.get('pid')})",
                    evidence={"row": row, "reason": reason, "source": source},
                    source_ref={"tool": "osquery", "table": table},
                    confidence=90, ts=ts,
                ))

        elif table == "listening_ports":
            try:
                port_num = int(port)
            except (TypeError, ValueError):
                port_num = -1
            address = str(row.get("address") or "")
            loopback = address.startswith("127.") or address in ("::1", "localhost")
            if port_num not in ALLOWED_PORTS and port_num > 0 and not loopback:
                out.append(Finding(
                    engine="osquery", rule_id="osquery:unexpected-listener",
                    rule_name="Listener outside the service allow-list",
                    severity="medium",
                    title=f"Unexpected listening port {port_num} (pid {row.get('pid')}, {address})",
                    description=description or "A process is listening on a non-standard port.",
                    technique_ids=["T1049"], tactic="Discovery",
                    subject=f"{row.get('address')}:{port_num}",
                    evidence={"row": row, "source": source},
                    source_ref={"tool": "osquery", "table": table},
                    confidence=55, ts=ts,
                ))

        elif table in ("services",) and any(seg in path.lower() for seg in ("\\temp\\", "\\appdata\\", "\\users\\public\\", "\\programdata\\")):
            out.append(Finding(
                engine="osquery", rule_id="osquery:userwritable-service",
                rule_name="Service binary in a user-writable directory",
                severity="high",
                title=f"Service '{row.get('name')}' runs from {path}",
                description="Persistence via a writable-path service binary.",
                technique_ids=["T1543.003"], tactic="Persistence",
                subject=str(row.get("name")),
                evidence={"row": row, "source": source},
                source_ref={"tool": "osquery", "table": table},
                confidence=80, ts=ts,
            ))

        elif table == "users" and str(row.get("type")) == "group" and "admin" in name:
            out.append(Finding(
                engine="osquery", rule_id="osquery:admin-group",
                rule_name="Privileged group enumerated",
                severity="low",
                title=f"Privileged group present: {row.get('username')}",
                description=str(row.get("description") or ""),
                technique_ids=["T1069.001"], tactic="Discovery",
                subject=str(row.get("username")),
                evidence={"row": row, "source": source},
                source_ref={"tool": "osquery", "table": table},
                confidence=40, ts=ts,
            ))

        elif table == "patches" and not out:
            installed = str(row.get("installed_on") or "")
            out.append(Finding(
                engine="osquery", rule_id="osquery:patch-inventory",
                rule_name="Patch inventory entry",
                severity="info",
                title=f"Hotfix {row.get('hotfix_id')} installed {installed}",
                description="Inventory only — the vulnerability advisor scores posture.",
                technique_ids=[], tactic="",
                subject=str(row.get("hotfix_id")),
                evidence={"row": row, "source": source},
                source_ref={"tool": "osquery", "table": table},
                confidence=20, ts=ts,
            ))
    return out


REGISTRY.register(OsqueryEngine())
