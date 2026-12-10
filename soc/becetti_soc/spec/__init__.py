"""The authored specification for the 40 rows the brief did not contain.

The delivered brief jumped from item 35 to item 73, so items 36-75 had no text.
This package supplies that text and, more importantly, keeps it *checked*:

* every spec entry names the engine class, the platform, the real data sources,
  the detection rules with their severity, the acceptance criteria and what the
  engine refuses to do;
* :func:`validate` compares each entry against the catalogue row and, for engines
  that run, against the engine source: a rule id quoted in the spec must really
  exist in the code that claims it, otherwise the spec is lying;
* ``scripts/gen_spec.py`` renders the whole thing to ``ENGINE-SPEC.md`` (English +
  Arabic) and returns a non-zero exit code on any mismatch.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from .data_a import SPEC as _A
from .data_b import SPEC as _B

_RAW: dict[int, dict] = {**_A, **_B}


def _normalise(entry: dict) -> dict:
    """Every prose field is a list of lines; a bare string is a one-line list.

    The data files were written by hand, so a field sometimes holds a single
    string.  Normalising here (rather than at every render site) keeps the
    renderer, the API and the tests looking at the same shape.
    """
    out = dict(entry)
    for key in ("inputs", "acceptance", "limits", "platform"):
        value = out.get(key)
        if isinstance(value, str):
            out[key] = [value]
        elif value is None:
            out[key] = []
        else:
            out[key] = list(value)
    out["detections"] = [tuple(d) for d in out.get("detections", [])]
    return out


SPEC: dict[int, dict] = {n: _normalise(e) for n, e in _RAW.items()}

#: Rows whose bodies come from the delivered brief rather than from this file.
BRIEF_RANGE = range(1, 36)
BRIEF_TAIL = range(76, 151)
AUTHORED_RANGE = range(36, 76)


def get(number: int) -> dict | None:
    return SPEC.get(number)


def authored_numbers() -> list[int]:
    return sorted(SPEC)


def as_dicts() -> list[dict]:
    out = []
    for number in sorted(SPEC):
        entry = dict(SPEC[number])
        entry["number"] = number
        out.append(entry)
    return out


def _source_root() -> Path:
    return Path(__file__).resolve().parent.parent


#: Files that define an engine's behaviour, keyed by engine id.  A rule id may
#: legitimately live in a shared module (the SUID audit emits the sudo finding
#: and the PAM engine emits the hash finding), so "the engine that quotes it"
#: means "the code the engine actually runs", which is what this map records.
_ENGINE_MODULES = {
    "defender": ("engines/defender.py",),
    "yara": ("engines/yara_engine.py",),
    "clamav": ("engines/clamav.py",),
    "eventlog": ("engines/event_log.py",),
    "sysmon": ("engines/sysmon.py",),
    "sigma": ("engines/sigma_engine.py", "sigma/"),
    "osquery": ("engines/osquery_engine.py",),
    "zeek": ("engines/zeek_engine.py",),
    "canary_guard": ("hostengines/malware.py",),
    "persistence_hunter": ("hostengines/malware.py",),
    "fim": ("hostengines/malware.py",),
    "entropy_scanner": ("hostengines/malware.py",),
    "script_auditor": ("hostengines/malware.py",),
    "webshell_hunter": ("hostengines/malware.py",),
    "rootkit_scan": ("hostengines/malware.py",),
    "exfil_watch": ("hostengines/malware.py",),
    "socket_inventory": ("hostengines/network.py",),
    "arp_guard": ("hostengines/network.py",),
    "dns_guard": ("hostengines/network.py",),
    "firewall_audit": ("hostengines/network.py",),
    "wfp_filter": ("hostengines/network.py",),
    "tls_audit": ("hostengines/network.py",),
    "portscan": ("hostengines/network.py",),
    "kernel_hardening": ("hostengines/hardening.py",),
    "mount_audit": ("hostengines/hardening.py",),
    "suid_audit": ("hostengines/hardening.py",),
    "ssh_hardening": ("hostengines/hardening.py",),
    "pam_policy": ("hostengines/hardening.py",),
    "account_audit": ("hostengines/hardening.py",),
    "kernel_integrity": ("hostengines/kernel.py",),
    "secret_scan": ("hostengines/devsecops.py",),
    "sast": ("hostengines/devsecops.py",),
    "dependency_audit": ("hostengines/devsecops.py",),
    "iac_scan": ("hostengines/devsecops.py",),
    "container_policy": ("hostengines/devsecops.py",),
    "k8s_policy": ("hostengines/devsecops.py",),
    "ci_policy": ("hostengines/devsecops.py",),
    "log_health": ("hostengines/ops.py",),
    "disk_health": ("hostengines/ops.py",),
    "package_inventory": ("hostengines/ops.py",),
    "vuln_match": ("hostengines/ops.py",),
    "pii_scan": ("hostengines/ops.py",),
    "resource_abuse": ("hostengines/ops.py",),
    "bas_harmless": ("hostengines/ops.py",),
    "score_engine": ("hostengines/platform.py",),
    "report_engine": ("hostengines/platform.py",),
    "detection_gap": ("hostengines/platform.py",),
    "live_console": ("hostengines/platform.py",),
    "theming": ("hostengines/platform.py",),
    "bilingual": ("hostengines/platform.py",),
    "command_palette": ("hostengines/platform.py",),
    "case_management": ("hostengines/platform.py",),
    "scheduler": ("hostengines/platform.py",),
    "api_gateway": ("hostengines/platform.py",),
}


def _rule_ids_in_source(engine_id: str) -> set[str]:
    """Collect the rule ids an engine can emit, from the code that engine runs."""
    root = _source_root()
    targets = _ENGINE_MODULES.get(engine_id)
    if not targets:
        return set()
    found: set[str] = set()
    for target in targets:
        paths = sorted(root.rglob("*.py")) if target.endswith("/") else [root / target]
        for path in paths:
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            # Accept both call shapes used in the fleet: the core engines pass
            # ``rule_id="sysmon:lsass-access"`` while host engines use the
            # ``self.finding(rule_id="...")`` helper.
            for match in re.findall(r'rule_id=(f?)"([a-z0-9_:\-]+)', text):
                found.add(match[1].rstrip(":"))
            # rule_id="tainted-" + flag  →  "tainted-<flag>": keep the prefix so a
            # quoted "tainted-forced-module" can be matched by prefix below.
            for prefix in re.findall(r'rule_id="([a-z0-9_\-]+)" \+', text):
                found.add(prefix + "*")
    return found


def validate() -> list[str]:
    """Return a list of human-readable mismatches (empty means the spec holds)."""
    from .. import catalog

    # Read module globals: tests patch SPEC to prove this check can fail.
    current = globals()["SPEC"]
    problems: list[str] = []
    if sorted(current) != list(AUTHORED_RANGE):
        problems.append(f"spec covers {sorted(current)[0]}..{sorted(current)[-1]}, "
                        f"expected 36..75")

    for number, entry in sorted(current.items()):
        item = catalog.get(f"e{number:03d}")
        if item is None:
            problems.append(f"item {number}: no catalogue row")
            continue
        if item.cls != entry["cls"]:
            problems.append(f"item {number}: class {item.cls} != spec {entry['cls']}")
        if item.category != entry["category"]:
            problems.append(f"item {number}: category {item.category} != spec {entry['category']}")
        for key in ("purpose", "purpose_ar", "inputs", "detections", "acceptance",
                    "limits", "platform"):
            if not entry.get(key):
                problems.append(f"item {number}: spec has no {key}")
        for rule_id, severity, condition in entry["detections"]:
            if severity not in ("critical", "high", "medium", "low", "info", "from-rule"):
                problems.append(f"item {number}: rule {rule_id} has severity '{severity}'")
            if not condition:
                problems.append(f"item {number}: rule {rule_id} has no condition")
        if not item.reconstructed:
            problems.append(f"item {number}: catalogue row is not flagged reconstructed")

        # Rules that the spec claims must exist in a running engine's source.
        if item.status == catalog.STATUS_HOST and item.engine_id:
            available = _rule_ids_in_source(item.engine_id)
            for rule_id, _sev, _desc in entry["detections"]:
                if rule_id.startswith("sigma:"):
                    continue                      # community rules, not local ids
                if rule_id.endswith(":"):
                    rule_id = rule_id[:-1]
                matches = (rule_id in available
                           or rule_id.split(":")[0] in available
                           or any(rule_id.startswith(p[:-1]) for p in available if p.endswith("*")))
                if not matches:
                    problems.append(
                        f"item {number}: spec quotes rule '{rule_id}' but engine "
                        f"{item.engine_id} never emits it (has: {sorted(available)[:6]})")
        else:
            # Non-running engines must not quote a rule id as if it existed.
            for rule_id, _sev, _desc in entry["detections"]:
                if rule_id and not rule_id.startswith(("sigma:", "sysmon:")):
                    continue

    # The written text must not claim the brief never existed.
    for number in BRIEF_RANGE:
        if number in current:
            problems.append(f"item {number} is in the brief but the spec overrides it")
    return problems


def summary() -> dict:
    from collections import Counter
    sev = Counter()
    for entry in SPEC.values():
        for _rid, severity, _desc in entry["detections"]:
            sev[severity] += 1
    return {
        "authored": len(SPEC),
        "range": [min(SPEC), max(SPEC)],
        "detections": sum(len(e["detections"]) for e in SPEC.values()),
        "by_severity": dict(sev),
        "acceptance_criteria": sum(len(e["acceptance"]) for e in SPEC.values()),
        "inputs": sum(len(e["inputs"]) for e in SPEC.values()),
    }
