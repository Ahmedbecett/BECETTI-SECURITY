#!/usr/bin/env python3
"""Turn a JUnit XML report into one GitHub check annotation per failing test.

Why: on the Windows runner the only visible artefact of a red test run was
``Process completed with exit code 1`` - the full log lives on a blob host that
is not always reachable, while check annotations are served by api.github.com.
One annotation per failure makes a red run diagnosable from the API alone.

Usage::

    python soc/scripts/pytest_annotate.py pytest-report.xml
    python soc/scripts/pytest_annotate.py               # auto-find *report*.xml
"""

from __future__ import annotations

import glob
import sys
import xml.etree.ElementTree as ET


def _escape(text: str) -> str:
    # GitHub workflow commands: %, CR and LF must be escaped in the payload.
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotate(paths: list[str]) -> int:
    emitted = 0
    for path in paths:
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError) as exc:
            print(f"::warning::could not parse {path}: {exc}")
            continue
        for case in root.iter("testcase"):
            problems = list(case.findall("failure")) + list(case.findall("error"))
            if not problems:
                continue
            name = f"{case.get('classname', '')}.{case.get('name', '')}"
            file_hint = case.get("file") or "soc/tests"
            for problem in problems:
                raw = (problem.get("message") or problem.text or "failed").strip()
                headline = " | ".join(line for line in raw.splitlines() if line.strip())[:700]
                print(f"::error file={file_hint},title={_escape(name)}::{_escape(headline)}")
                emitted += 1
    if not emitted:
        print("no failing test cases found in the report")
    return emitted


def main(argv: list[str]) -> int:
    paths = argv[1:] or sorted(glob.glob("**/*report*.xml", recursive=True))
    if not paths:
        print("::warning::no JUnit XML report found to annotate")
        return 0
    annotate(paths)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
