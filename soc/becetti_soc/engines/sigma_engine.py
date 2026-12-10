"""Engine 6/8 — Sigma (SigmaHQ rules executed by the real matcher)."""

from __future__ import annotations

import time
from pathlib import Path

from .base import Engine, ScanContext, REGISTRY
from ..config import PATHS
from ..models import EngineResult, Finding
from ..sigma.engine import build_index, evaluate, load_rules
from ..tooling import pip_hint, python_module_available

INSTALL_HINT = f"Sigma needs PyYAML to parse the rule pack: {pip_hint('pyyaml')}"


class SigmaEngine(Engine):
    engine_id = "sigma"
    name = "Sigma"
    category = "log"
    description = "SigmaHQ community rules evaluated against normalised telemetry."
    mitre_hint = "ATT&CK technique coverage contributed by SigmaHQ tags"

    def __init__(self) -> None:
        super().__init__()
        self._rules = []
        self._index = {}
        self._skipped: list[dict[str, str]] = []
        self._loaded_at = 0.0

    def _load(self, force: bool = False):
        if self._rules and not force and (time.time() - self._loaded_at) < 900:
            return self._rules, self._skipped
        rules, skipped = load_rules(PATHS.sigma_rules)
        self._rules, self._skipped, self._loaded_at = rules, skipped, time.time()
        self._index = build_index(rules)
        return rules, skipped

    def probe(self) -> EngineResult:
        started = time.time()
        result = self._blank_result()
        if not python_module_available("yaml"):
            result.state = "not_installed"
            result.detail = "PyYAML is missing, so the Sigma rule pack cannot be parsed."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started)
        rules, skipped = self._load(force=True)
        result.executable = str(PATHS.sigma_rules)
        result.version = f"{len(rules)} SigmaHQ rules"
        result.state = "ok" if rules else "not_installed"
        by_product: dict[str, int] = {}
        for rule in rules:
            key = str(rule.logsource.get("product") or rule.logsource.get("service") or "other")
            by_product[key] = by_product.get(key, 0) + 1
        result.records_in = len(rules)
        result.detail = (f"{len(rules)} rules parsed, {len(skipped)} skipped · "
                         + ", ".join(f"{k}={v}" for k, v in sorted(by_product.items(), key=lambda kv: -kv[1])[:5]))
        if skipped:
            result.error = "; ".join(f"{s['path']}: {s['reason']}" for s in skipped[:6])
        result.artifacts = [str(PATHS.sigma_rules.relative_to(PATHS.root))]
        return self._finish(result, started)

    def run(self, ctx: ScanContext) -> tuple[EngineResult, list[Finding]]:
        started = time.time()
        result = self._blank_result()
        rules, skipped = self._load()
        if not rules:
            result.state = "not_installed"
            result.detail = "No Sigma rules could be loaded."
            result.install_hint = INSTALL_HINT
            return self._finish(result, started), []

        findings = list(evaluate(rules, ctx.events, host_label=ctx.host, index=self._index))
        result.records_in = len(ctx.events)
        result.executable = str(PATHS.sigma_rules)
        result.version = f"{len(rules)} rules"
        result.command = f"sigma.evaluate({len(rules)} rules × {len(ctx.events)} events)"
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        result.detail = (f"{len(rules)} rules over {len(ctx.events)} events → {len(findings)} match(es)"
                         + (f" ({', '.join(f'{k}={v}' for k, v in by_sev.items())})" if by_sev else "")
                         + (f" · {len(skipped)} rule(s) skipped" if skipped else ""))
        result.state = "ok"
        result.artifacts = ["rules/sigma"]
        return self._finish(result, started, findings), findings


REGISTRY.register(SigmaEngine())
