"""Engine 2/8 — YARA (real compilation + matching of BECETTI + community rules)."""

from __future__ import annotations

import time
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..config import PATHS
from ..models import EngineResult, Finding, utcnow
from ..tooling import find_tool, pip_hint, python_module_available, probe_version, run_tool

try:  # real libyara bindings
    import yara  # type: ignore
except Exception:  # noqa: BLE001
    yara = None

INSTALL_HINT = (
    f"Install the real YARA library: {pip_hint('yara-python')} "
    "(or place yara64.exe on PATH; it is used as a fallback)."
)

SEVERITY_BY_TAG = {
    "ransom": "critical", "ransomware": "critical", "credential": "critical",
    "stealer": "critical", "backdoor": "high", "rat": "high", "botnet": "high",
    "miner": "medium", "exploit": "high", "cve": "high", "maldoc": "high",
    "packer": "low", "antidebug": "low", "capability": "info", "test": "info",
}


class YaraEngine(Engine):
    engine_id = "yara"
    name = "YARA"
    category = "content"
    description = "Compiles every .yar under rules/yara and matches real files."
    mitre_hint = "T1027 / T1055 — obfuscation, packed and injected payloads"

    def __init__(self) -> None:
        super().__init__()
        self._compiled = None
        self._compile_stats: dict = {}
        self._compiled_at: float = 0.0

    # ------------------------------------------------------------------ compile
    def _rule_files(self) -> list[Path]:
        roots = [PATHS.yara_rules]
        files: list[Path] = []
        for root in roots:
            if root.exists():
                files.extend(sorted(root.rglob("*.yar")))
                files.extend(sorted(root.rglob("*.yara")))
        return files

    def _compile(self, force: bool = False):
        if yara is None:
            raise RuntimeError(INSTALL_HINT)
        if self._compiled is not None and not force and (time.time() - self._compiled_at) < 600:
            return self._compiled

        files = self._rule_files()
        if not files:
            raise RuntimeError(f"No .yar rules found under {PATHS.yara_rules}")

        # Compile per-file so one broken community rule cannot poison the set.
        good: dict[str, str] = {}
        failed: list[dict[str, str]] = []
        for path in files:
            key = str(path)
            try:
                yara.compile(filepath=key)
                good[key] = key
            except yara.SyntaxError as exc:  # type: ignore[attr-defined]
                failed.append({"file": str(path.relative_to(PATHS.rules)), "error": str(exc)[:240]})
            except Exception as exc:  # noqa: BLE001
                failed.append({"file": str(path.relative_to(PATHS.rules)), "error": str(exc)[:240]})

        compiled = yara.compile(filepaths=good) if good else None
        self._compiled = compiled
        self._compiled_at = time.time()
        self._compile_stats = {
            "files_total": len(files),
            "files_compiled": len(good),
            "files_failed": len(failed),
            "failures": failed[:25],
            "rules": sum(1 for _ in compiled) if compiled is not None else 0,
        }
        return compiled

    # ------------------------------------------------------------------- probe
    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        bin_path = find_tool("yara")
        if yara is not None:
            result.executable = "yara-python"
            result.version = f"libyara {yara.__version__}"
            try:
                compiled = self._compile(force=True)
                stats = self._compile_stats
                result.state = "ok" if compiled is not None else "degraded"
                result.detail = (f"libyara {yara.__version__} · {stats.get('rules', 0)} rules compiled "
                                 f"from {stats.get('files_compiled', 0)}/{stats.get('files_total', 0)} files "
                                 f"({stats.get('files_failed', 0)} failed)")
                result.artifacts = [str(p.relative_to(PATHS.root)) for p in self._rule_files()[:12]]
                if stats.get("failures"):
                    result.error = "; ".join(f"{f['file']}: {f['error']}" for f in stats["failures"][:5])
            except Exception as exc:  # noqa: BLE001
                result.state = "error"
                result.error = str(exc)[:1000]
                result.install_hint = INSTALL_HINT
        elif bin_path:
            result.executable = bin_path
            result.version = probe_version("yara", bin_path) or ""
            result.state = "degraded"
            result.detail = "yara-python missing — falling back to the yara64.exe CLI."
            result.install_hint = INSTALL_HINT
        else:
            result.state = "not_installed"
            result.detail = "Neither yara-python nor the YARA CLI is available on this host."
            result.install_hint = INSTALL_HINT
        result.records_in = len(self._rule_files())
        return self._finish(result, started)

    # --------------------------------------------------------------------- run
    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        findings: list[Finding] = []

        targets = [Path(p) for p in ctx.targets if Path(p).exists()]
        if not targets and PATHS.sample_files.exists():
            targets = [p for p in sorted(PATHS.sample_files.iterdir()) if p.is_file()]
        result.records_in = len(targets)

        if yara is not None:
            compiled = self._compile()
            stats = self._compile_stats
            compiled_obj = compiled
            result.executable = "yara-python"
            result.version = f"libyara {yara.__version__}"
            result.detail = (f"{stats.get('rules', 0)} rules compiled from "
                             f"{stats.get('files_compiled', 0)} files; scanned {len(targets)} target(s).")
            for target in targets:
                for path in _expand(target):
                    try:
                        matches = compiled_obj.match(str(path), timeout=60)  # type: ignore[union-attr]
                    except Exception as exc:  # noqa: BLE001
                        result.state = "degraded"
                        result.error = (result.error + f"; {path.name}: {exc}")[:1500]
                        continue
                    for match in matches:
                        findings.append(self._finding(match, path))
        else:
            cli = find_tool("yara")
            if not cli:
                result.state = "not_installed"
                result.detail = "YARA unavailable — no match was attempted."
                result.install_hint = INSTALL_HINT
                return self._finish(result, started), []
            result.executable = cli
            rule_dirs = sorted({str(p) for p in PATHS.yara_rules.rglob('*.yar')})
            result.state = "degraded"
            result.detail = f"CLI fallback across {len(rule_dirs)} rule files."
            for target in targets:
                for rule_file in rule_dirs:
                    res = run_tool([cli, "-s", rule_file, str(target)], timeout=300)
                    if res["ok"] and res["stdout"].strip():
                        for line in res["stdout"].splitlines():
                            if " " not in line:
                                continue
                            rule_name, _, file_path = line.partition(" ")
                            findings.append(Finding(
                                engine=self.engine_id, rule_id=f"yara:{rule_name}",
                                rule_name=rule_name, severity="high",
                                title=f"YARA rule {rule_name} matched",
                                subject=str(target), technique_ids=["T1027"],
                                evidence={"rule_file": rule_file, "raw": res["stdout"][:4000]},
                                source_ref={"tool": cli, "command": res["command"]},
                                confidence=85, ts=utcnow(),
                            ))

        # A clean scan must still be visible in the console.
        result.command = "yara.compile(rules) + rules.match(targets)"
        return self._finish(result, started, findings), findings

    # ----------------------------------------------------------------- finding
    def _finding(self, match, path: Path) -> Finding:
        tags = [str(t) for t in (getattr(match, "tags", []) or [])]
        meta = dict(getattr(match, "meta", {}) or {})
        severity = "medium"
        for tag in tags:
            for key, value in SEVERITY_BY_TAG.items():
                if key in tag.lower():
                    severity = value
                    break
        if severity == "medium" and str(meta.get("severity", "")).lower() in SEVERITY_BY_TAG:
            severity = SEVERITY_BY_TAG[str(meta["severity"]).lower()]
        techniques = sorted({
            str(t).upper() for t in tags if str(t).upper().startswith("T") and str(t)[1:].isdigit()
        } | {
            str(v).upper() for k, v in meta.items()
            if k.lower() in ("technique", "technique_id") and str(v).upper().startswith("T")
        })
        strings = []
        for s in (getattr(match, "strings", []) or [])[:8]:
            try:
                offset, identifier, data = s
                preview = data.decode("utf-8", "replace")[:120]
                strings.append({"offset": offset, "id": identifier, "data": preview})
            except Exception:  # noqa: BLE001
                continue
        namespace = getattr(match, "namespace", "") or ""
        return Finding(
            engine=self.engine_id,
            rule_id=f"yara:{match.rule}",
            rule_name=match.rule,
            severity=severity,  # type: ignore[arg-type]
            title=f"YARA: {match.rule}",
            description=str(meta.get("description") or match.rule),
            technique_ids=techniques,
            tactic="",
            subject=str(path),
            evidence={
                "rule": match.rule, "namespace": namespace, "tags": tags,
                "meta": meta, "matched_strings": strings,
                "author": meta.get("author", ""), "reference": meta.get("reference", ""),
            },
            source_ref={"tool": "libyara", "path": str(path),
                        "rule_file": namespace or ""},
            confidence=92,
            ts=utcnow(),
        )


def _expand(target: Path):
    if target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file():
                yield p
    else:
        yield target


REGISTRY.register(YaraEngine())
