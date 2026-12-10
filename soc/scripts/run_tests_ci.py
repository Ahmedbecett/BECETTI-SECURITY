#!/usr/bin/env python3
"""Run the SOC test suite in CI and make every failure readable from the API.

The bash pipeline this replaces (``pytest | tee`` + heredoc) silently produced no
annotations on the Windows runner, which left the only evidence of a red run as
"Process completed with exit code 1" - useless, because the full log is served
from a blob host that is not always reachable.

Running pytest in-process removes every shell dependency (tee, pipefail,
PIPESTATUS, heredoc indentation, path separators):

* the same command works on Windows and Linux;
* a JUnit XML report is always written;
* each failing test is emitted as one ``::error`` check annotation;
* the tail of the output goes to the job summary;
* the exit code is pytest's, so the step still fails when a test fails.

Usage::

    python soc/scripts/run_tests_ci.py                 # full suite
    python soc/scripts/run_tests_ci.py -k spec         # extra pytest args
"""

from __future__ import annotations

import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SOC = Path(__file__).resolve().parent.parent
REPORT = Path("pytest-report.xml")
OUTPUT = Path("pytest-output.txt")


def _escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotate(report: Path, tests_root: Path) -> int:
    if not report.exists():
        print(f"::warning::no JUnit report at {report}; cannot annotate")
        return 0
    try:
        root = ET.parse(report).getroot()
    except ET.ParseError as exc:
        print(f"::warning::could not parse {report}: {exc}")
        return 0
    emitted = 0
    for case in root.iter("testcase"):
        problems = list(case.findall("failure")) + list(case.findall("error"))
        if not problems:
            continue
        name = f"{case.get('classname', '')}.{case.get('name', '')}"
        for problem in problems:
            raw = (problem.get("message") or problem.text or "failed").strip()
            headline = " | ".join(line for line in raw.splitlines() if line.strip())[:700]
            print(f"::error file={tests_root.as_posix()},title={_escape(name)}::"
                  f"{_escape(headline)}", flush=True)
            emitted += 1
    return emitted


def main(argv: list[str]) -> int:
    tests_root = SOC / "tests"
    args = [str(tests_root), "-q", "--durations=8", "-rf", f"--junitxml={REPORT}"] + argv[1:]
    try:
        import pytest
    except ImportError:
        print("::error::pytest is not installed in this interpreter")
        return 2

    # Write the run to a file as well: the runner's log stream may be unreachable.
    import io
    import contextlib

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        status = pytest.main(args)
    text = buffer.getvalue()
    OUTPUT.write_text(text, encoding="utf-8")
    # The console may be a legacy code page; the report must still print.
    try:
        print(text[-20000:])
    except UnicodeEncodeError:
        sys.stdout.write(text[-20000:].encode("ascii", "replace").decode("ascii"))

    code = int(status) if isinstance(status, int) else int(getattr(status, "value", 1))
    if code != 0:
        emitted = annotate(REPORT, tests_root)
        print(f"\n{emitted} failing test case(s) annotated", file=sys.stderr)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write("## pytest failures\n\n```\n")
                fh.write("\n".join(text.strip().splitlines()[-40:]))
                fh.write("\n```\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
