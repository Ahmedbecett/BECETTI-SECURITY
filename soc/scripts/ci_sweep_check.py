#!/usr/bin/env python3
"""Run one real sweep and assert the honesty contract, for CI.

Why this is a script and not inline YAML: the same contract is needed by the
test suite, and a check that only exists inside a workflow file is a check
nobody can run locally when it fails.

The contract
------------
* the sweep ingested more than 10 000 real events and produced real detections;
* the five engines whose absence would make the sweep meaningless (yara, sigma,
  sysmon, eventlog, zeek) are ``ok``;
* every registered engine either produced a measured state
  (``ok``/``degraded``/``not_installed``/``error``) or is listed as ``deferred``;
* those two sets are disjoint, and the deferred count matches ``coverage``;
* at least 45 engines produced a measured state, and no engine errored.

Note what is *not* asserted: that nothing was deferred. Host engines share a
wall-clock budget so a live console can never stall; a shared CI runner may
legitimately cross it. The honest requirement is that a deferral is *reported*,
not that it never happens.

Failure output
--------------
Every violated condition is printed, the whole report is written next to the
JSON, and when running on GitHub the failures are emitted as a check annotation
(``::error file=...``) so the reason survives even if the runner's blob-hosted
log is unreachable.

Usage::

    python soc/scripts/ci_sweep_check.py                 # run and check
    python soc/scripts/ci_sweep_check.py --report r.json # check an existing report
    python soc/scripts/ci_sweep_check.py --json out.json # also save the report
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SOC = Path(__file__).resolve().parent.parent
CORE_REQUIRED = {"yara", "sigma", "sysmon", "eventlog", "zeek"}
MEASURED = ("ok", "degraded", "not_installed", "error")


def emit(message: str, title: str = "SOC sweep") -> None:
    """Write a check annotation (readable via api.github.com) and to stderr."""
    sys.stderr.write(message + "\n")
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error file=soc/scripts/ci_sweep_check.py,line=1,title={title}::{escaped}",
          flush=True)


def run_sweep() -> dict:
    """Sweep into a temp file rather than through the console.

    Reading the report from stdout depended on the runner's console encoding (a
    cp1252 Windows console cannot encode the Arabic and typographic characters in
    real finding text, and the process died mid-print). ``--out`` writes UTF-8
    straight to disk; stdout is only a human-readable line.
    """
    handle, path = tempfile.mkstemp(suffix=".json", prefix="sweep-")
    os.close(handle)
    Path(path).unlink(missing_ok=True)
    try:
        out = subprocess.run([sys.executable, str(SOC / "serve.py"), "--out", path],
                             capture_output=True, text=True, cwd=str(SOC.parent))
        if out.returncode != 0 or not Path(path).exists():
            tail = (out.stderr or out.stdout or "(no output)").strip()[-1500:]
            emit(f"serve.py --out exited {out.returncode} without a report: {tail}",
                 title="SOC sweep: sweep did not complete")
            raise SystemExit(1)
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    finally:
        Path(path).unlink(missing_ok=True)


def check(report: dict) -> list[str]:
    engines = report.get("engines", [])
    states = {e["engine_id"]: e["state"] for e in engines}
    deferred = list(report.get("deferred", []))
    accounted = {k for k, v in states.items() if v in MEASURED}
    coverage = report.get("coverage", {})
    failures: list[str] = []

    def require(ok: bool, message: str) -> None:
        if not ok:
            failures.append(message)

    require(report.get("events", 0) > 10000,
            f"ingest produced too few events ({report.get('events')})")
    require(report.get("findings", 0) > 0, "no real detections produced")

    not_ok = {eid: states.get(eid) for eid in CORE_REQUIRED if states.get(eid) != "ok"}
    require(not not_ok, f"core engines not ok: {not_ok}")

    require(coverage.get("registered", 0) >= 45,
            f"registered engines: {coverage.get('registered')}")
    require(coverage.get("executed", 0) >= 35, f"executed engines: {coverage.get('executed')}")
    require(coverage.get("errors", 1) == 0,
            f"engine errors: {coverage.get('errors')} - "
            + str([e for e in engines if e["state"] == "error"][:3]))

    unaccounted = sorted(set(states) - accounted - set(deferred))
    require(not unaccounted, f"an engine neither ran nor was declared deferred: {unaccounted}")
    both = sorted(accounted & set(deferred))
    require(not both, f"an engine is both executed and deferred: {both}")
    require(len(deferred) == coverage.get("deferred"),
            f"deferred list ({len(deferred)}) != coverage.deferred ({coverage.get('deferred')})")
    require(len(accounted) >= 45, f"only {len(accounted)} engines produced a measured state")
    return failures


def annotate(failures: list[str]) -> None:
    """Emit GitHub check annotations: readable even when job logs are not."""
    if not os.environ.get("GITHUB_ACTIONS"):
        return
    for failure in failures[:5]:
        message = failure.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error file=soc/scripts/ci_sweep_check.py,line=1,title=SOC sweep::"
              f"{message}", flush=True)


def write_summary(report: dict, failures: list[str]) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    engines = report.get("engines", [])
    coverage = report.get("coverage", {})
    lines = [
        "## SOC sweep", "",
        f"- events: **{report.get('events')}** · findings: **{report.get('findings')}** "
        f"· risk: **{(report.get('risk') or {}).get('score')}**",
        f"- coverage: `{coverage}`",
        f"- deferred this tick: `{sorted(report.get('deferred', []))}`", "",
        "| engine | state | records | findings | ms |", "|---|---|---|---|---|",
    ]
    for e in engines:
        lines.append(f"| {e['engine_id']} | {e['state']} | {e['records_in']} "
                     f"| {e['findings_out']} | {e['duration_ms']} |")
    if failures:
        lines += ["", "### Failures", ""] + [f"- {f}" for f in failures]
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="check this report instead of sweeping")
    parser.add_argument("--json", type=Path, help="write the report here")
    args = parser.parse_args(argv)

    if args.report:
        try:
            report = json.loads(args.report.read_text("utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            emit(f"could not read the report at {args.report}: {exc}",
                 title="SOC sweep: report unreadable")
            return 1
    else:
        report = run_sweep()
    if args.json:
        args.json.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")

    for engine in report.get("engines", []):
        print(f"  {engine['engine_id']:<18} {engine['state']:<14} "
              f"records={engine['records_in']:<6} findings={engine['findings_out']} "
              f"{engine['duration_ms']}ms")
    print("coverage:", report.get("coverage"))

    failures = check(report)
    write_summary(report, failures)
    if failures:
        print("SWEEP CHECK FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        annotate(failures)
        return 1
    if report.get("deferred"):
        print("deferred this tick (budget):", sorted(report["deferred"]))
    print("sweep check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
