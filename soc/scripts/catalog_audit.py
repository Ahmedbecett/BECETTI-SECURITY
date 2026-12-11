#!/usr/bin/env python3
"""Catalogue audit — regenerate the 150-engine status matrix from real results.

Usage::

    python soc/scripts/catalog_audit.py                 # run a real sweep, print the matrix
    python soc/scripts/catalog_audit.py --no-sweep      # audit the shipped contract only
    python soc/scripts/catalog_audit.py --json out.json # machine-readable output
    python soc/scripts/catalog_audit.py --markdown CATALOG.md  # regenerate the doc table

Exit codes
    0  every contractual invariant holds
    1  an invariant is violated (details on stderr)

Invariants
    * exactly 150 rows, 10 categories × 15, unique ids and class names
    * every row has a status in {host, in-app, planned}
    * every ``host`` row with an engine id resolves to a registered engine
    * no ``planned`` row claims an engine id (planned engines cannot fire)
    * a row whose engine is ``not_installed``/``error`` reported zero findings
    * rows flagged ``reconstructed`` are exactly the ones from the missing brief range,
      and each of those rows has an authored spec entry (see ``becetti_soc.spec``)
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

SOC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC))

from becetti_soc import catalog                      # noqa: E402
from becetti_soc.engines import REGISTRY             # noqa: E402
from becetti_soc.engines.base import ScanContext     # noqa: E402
from becetti_soc.state import STORE                  # noqa: E402

CORE = {"defender", "yara", "clamav", "eventlog", "sysmon", "sigma", "osquery", "zeek"}


def audit(failures: list[str]) -> None:
    ids = [i.id for i in catalog.ITEMS]
    if len(ids) != 150:
        failures.append(f"catalogue has {len(ids)} rows, expected 150")
    if len(set(ids)) != len(ids):
        failures.append("duplicate catalogue ids")
    if len({i.cls for i in catalog.ITEMS}) != 150:
        failures.append("duplicate engine class names")
    per_cat = Counter(i.category for i in catalog.ITEMS)
    if set(per_cat) != set(range(1, 11)) or any(v != 15 for v in per_cat.values()):
        failures.append(f"category layout is not 10×15: {dict(per_cat)}")
    for item in catalog.ITEMS:
        if item.status not in (catalog.STATUS_HOST, catalog.STATUS_APP, catalog.STATUS_PLANNED):
            failures.append(f"{item.id}: unknown status {item.status}")
        if item.status == catalog.STATUS_PLANNED and item.engine_id:
            failures.append(f"{item.id}: planned row claims engine {item.engine_id}")
        if item.status == catalog.STATUS_HOST and item.engine_id and item.engine_id not in CORE:
            if REGISTRY.get(item.engine_id) is None:
                failures.append(f"{item.id}: no registered engine {item.engine_id}")
        if item.status == catalog.STATUS_HOST and item.engine_id in CORE:
            if REGISTRY.get(item.engine_id) is None:
                failures.append(f"{item.id}: core engine {item.engine_id} missing")
    # Provenance flags must match the truncated range of the brief, and every such
    # row must carry a real authored spec (no placeholder rows left).
    from becetti_soc import spec
    for item in catalog.ITEMS:
        expected = 36 <= item.number <= 75
        if item.reconstructed != expected:
            failures.append(f"{item.id}: reconstructed flag is {item.reconstructed}, expected {expected}")
        if expected:
            entry = spec.get(item.number)
            if entry is None:
                failures.append(f"{item.id}: no authored spec for this row")
            elif len(entry.get("detections", [])) < 1:
                failures.append(f"{item.id}: authored spec has no detection rules")
    for problem in spec.validate():
        failures.append(f"spec: {problem}")


def runtime_states(no_sweep: bool) -> None:
    if no_sweep:
        return
    from becetti_soc.orchestrator import ORCHESTRATOR
    ORCHESTRATOR.boot()
    ORCHESTRATOR.sweep(full=True, auto_samples=True)


def rows() -> list[dict]:
    results = {r.engine_id: r for r in STORE.engine_list()}
    findings = Counter(f.engine for f in STORE.finding_list())
    out = []
    for item in catalog.ITEMS:
        result = results.get(item.engine_id) if item.engine_id else None
        if item.status == catalog.STATUS_HOST:
            effective = result.state if result else "not_registered"
        else:
            effective = item.status
        out.append({
            "number": item.number, "id": item.id, "cls": item.cls,
            "name_en": item.name_en, "name_ar": item.name_ar,
            "category": item.category, "category_en": catalog.CATEGORIES[item.category]["en"],
            "deps": list(item.deps), "status": item.status, "effective": effective,
            "engine_id": item.engine_id, "service": item.service,
            "runtime_ms": getattr(result, "duration_ms", None),
            "observations": getattr(result, "records_in", None),
            "findings": findings.get(item.engine_id, 0) if item.engine_id else 0,
            "detail": getattr(result, "detail", "") or "",
            "install_hint": getattr(result, "install_hint", "") or "",
            "reconstructed": item.reconstructed, "note": item.note,
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-sweep", action="store_true", help="audit the contract without executing engines")
    ap.add_argument("--json", type=Path, help="write the full matrix as JSON")
    ap.add_argument("--markdown", type=Path, help="regenerate a markdown status table")
    args = ap.parse_args()

    failures: list[str] = []
    audit(failures)
    runtime_states(args.no_sweep)

    table = rows()
    # A blocked engine must not have produced findings.
    for row in table:
        if row["effective"] in ("not_installed", "error", "planned", "in-app") and row["findings"]:
            failures.append(f"{row['id']}: {row['effective']} row produced {row['findings']} findings")

    summary = catalog.summary()
    executed = sum(1 for r in table if r["effective"] in ("ok", "degraded"))
    print(f"catalogue: {summary['total']} rows "
          f"({summary['host']} host · {summary['in_app']} in-app · {summary['planned']} planned)")
    print(f"runtime  : {executed} rows executed  "
          f"(host coverage {executed}/{summary['host']} = "
          f"{round(100 * executed / max(1, summary['host']), 1)}%)")
    print(f"blocked  : {summary['host'] - executed} host rows could not run "
          f"(see install hints below)")
    for row in table:
        if row["status"] == "host" and row["effective"] not in ("ok", "degraded"):
            print(f"  {row['id']} {row['cls']:32s} {row['effective']:14s} {row['detail'][:90]}")

    if args.json:
        args.json.write_text(json.dumps({"summary": summary, "items": table}, indent=1), encoding="utf-8")
        print(f"wrote {args.json}")

    if args.markdown:
        lines = [
            "# The 150-engine contract — live status matrix",
            "",
            "Generated by `python soc/scripts/catalog_audit.py --markdown soc/CATALOG.md`.",
            "**Do not edit by hand**: rerun the generator, it measures the engine suite.",
            "",
            f"- rows: **{summary['total']}** · host engines: **{summary['host']}** · "
            f"in-app: **{summary['in_app']}** · planned: **{summary['planned']}**",
            f"- executed on the host that generated this file: **{executed}** "
            f"({round(100 * executed / max(1, summary['host']), 1)}% of host rows)",
            "",
            "| # | Engine class | Category | Status | Runtime | Observations | Findings | Dependencies |",
            "|---|--------------|----------|--------|---------|--------------|----------|--------------|",
        ]
        for row in table:
            tag = row["effective"]
            if row["reconstructed"]:
                tag += " †"
            lines.append(
                f"| {row['number']:03d} | `{row['cls']}` | {row['category_en']} | {tag} | "
                f"{row['runtime_ms'] if row['runtime_ms'] is not None else '—'} | "
                f"{row['observations'] if row['observations'] is not None else '—'} | "
                f"{row['findings']} | {', '.join(row['deps'])} |"
            )
        lines += [
            "",
            "† Items 36-75 were truncated in the delivered brief (the text jumps from item 35",
            "  to item 73). Those 40 rows now carry an **authored** specification — purpose in",
            "  English and Arabic, real data sources, detection rule ids with severity,",
            "  acceptance tests and stated limits — written in `becetti_soc/spec` and rendered",
            "  to `ENGINE-SPEC.md`. The `†` is provenance, not a placeholder: it marks text that",
            "  was written here rather than quoted from the brief. `scripts/gen_spec.py --check`",
            "  fails if the spec quotes a rule id that the named engine does not implement.",
            "",
            "`not_installed` rows state the platform or tooling they need and produce **zero**",
            "findings. `planned` rows have no engine at all, by design.",
        ]
        args.markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"wrote {args.markdown}")

    if failures:
        print("\nINVARIANT FAILURES:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print("\nall catalogue invariants hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
