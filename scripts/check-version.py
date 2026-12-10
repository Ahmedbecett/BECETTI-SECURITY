#!/usr/bin/env python3
"""Fail if the product version has drifted anywhere it is published.

Version 1.3.0.0 lives in thirteen places: the .NET props, both MSIX manifests,
two API DTOs, the WinUI surfaces, the SOC host, the packaging scripts and the CI
stamping step. A partial bump ships a package whose About box, updater and
manifest disagree, and Windows then treats two builds as the same package or as
an impossible upgrade. This script is the guard.

Usage::

    python scripts/check-version.py            # verify (exit 1 on drift)
    python scripts/check-version.py --show     # also print what it compared
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

V3 = "1.3.0"
V4 = "1.3.0.0"

#: (path, regex that must match, what the match means)
CHECKS: list[tuple[str, str, str]] = [
    ("Directory.Build.props", rf"<Version>{re.escape(V3)}</Version>",
     "assembly version"),
    ("src/Becetti.Security.App/Package.appxmanifest", rf'Version="{re.escape(V4)}"',
     "sideload package identity"),
    ("packaging/store/Package.store.appxmanifest", rf'Version="{re.escape(V4)}"',
     "store package identity"),
    (".github/workflows/ci.yml", rf'\$version = "{re.escape(V3)}\.\$build"',
     "CI stamp keeps major.minor.build"),
    (".github/workflows/ci.yml", r"Version=\"1\\\.3\\.0\\.0\"", "CI stamp replaces the manifest version"),
    (".github/workflows/store-package.yml", rf'package-store-upload\.ps1 -Version {re.escape(V4)}',
     "store workflow builds the released version"),
    ("src/Becetti.Security.Api/Controllers/HealthController.cs", rf'Version = "{re.escape(V3)}"',
     "API health reports the version"),
    ("src/Becetti.Security.Api/Models/ApiDtos.cs", rf'Version {{ get; set; }} = "{re.escape(V3)}"',
     "API DTO default"),
    ("src/Becetti.Security.Core/Models/GlobalSecurityModels.cs",
     rf'CurrentVersion {{ get; init; }} = "{re.escape(V3)}"', "updater model"),
    ("src/Becetti.Security.Core/Services/AppUpdaterService.cs",
     rf'return v is null \? "{re.escape(V4)}"', "updater fallback"),
    ("src/Becetti.Security.App/MainWindow.xaml", rf"v{re.escape(V4)}", "WinUI footer"),
    ("src/Becetti.Security.App/Views/AboutPage.xaml", rf"v{re.escape(V3)}", "About page"),
    ("soc/becetti_soc/__init__.py", rf'__version__ = "{re.escape(V3)}"', "SOC package"),
    ("soc/becetti_soc/server.py", rf'"version": "{re.escape(V3)}"', "SOC API health"),
    ("scripts/package-store.ps1", rf'\[string\]\$Version = "{re.escape(V4)}"', "store script default"),
    ("scripts/package-store-upload.ps1", rf'\[string\]\$Version = "{re.escape(V4)}"',
     "store upload script default"),
    ("CHANGELOG.md", rf"^## {re.escape(V4)}", "changelog entry"),
    ("soc/web/app.js", rf'"1\.3\.0"', "SOC console footer fallback"),
]

#: Values that are fixtures or historical records and must NOT be bumped.
#: The recovered control plane (`services/control-plane/`) and the cloud platform
#: (`platform/`) carry their OWN product version (1.0.0) and their own release
#: cadence; they are separate deliverables, not coordinates of this desktop
#: product, so the desktop bump must not rewrite them.
ALLOWED = (
    "tests/Becetti.Security.Api.Tests/ApiTests.cs",
    "tests/Becetti.Security.Core.Tests/GlobalWaveFeaturesTests.cs",
    "tests/Becetti.Security.Core.Tests/CloudServiceTests.cs",
    "docs/STORE-SUBMISSION.md",
    "docs/IMPLEMENTATION-REPORT.md",
    "docs/IMPLEMENTATION-REPORT.ar.md",
    "docs/STORE-READINESS-REPORT.md",
    "docs/YARA-WINDOWS-X64-TEST-REPORT.md",
    "store/download.md",
    "packaging/winget/Becetti.Security.yaml",
    "CHANGELOG.md",
    "scripts/check-version.py",
    "services/control-plane/",
    "platform/",
    "docs/RESTORED-MODULES.md",
    "docs/CHANGELOG.md",   # historical log: quotes the versions it released
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--show", action="store_true", help="print every comparison")
    args = parser.parse_args(argv)

    failures: list[str] = []
    for rel, pattern, what in CHECKS:
        path = ROOT / rel
        if not path.exists():
            failures.append(f"{rel}: missing file ({what})")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if not re.search(pattern, text, re.MULTILINE):
            failures.append(f"{rel}: does not contain the {V3}/{V4} {what}")
        elif args.show:
            print(f"ok  {rel:62s} {what}")

    # A stale 1.0.0 that is not a test fixture or a historical document means a
    # coordinate was missed.
    stale: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in {
                ".cs", ".xaml", ".csproj", ".props", ".json", ".yml", ".yaml",
                ".ps1", ".appxmanifest", ".py", ".md"}:
            continue
        rel = path.relative_to(ROOT).as_posix()
        if any(rel.startswith(a) or rel == a for a in ALLOWED):
            continue
        if (rel.startswith("soc/rules/") or "/soc/rules/" in rel or "/.git/" in rel
                or "/.state/" in rel or "node_modules" in rel):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # Only the product version, not OS build numbers, IPs or fixture names.
        lines = text.splitlines()
        for number, line in enumerate(lines, start=1):
            stripped = line.strip()
            # A comment describing the history of the number is documentation,
            # not a coordinate that must be bumped.
            if stripped.startswith(("#", "//", "*", "/*", "<!--")):
                continue
            for match in re.finditer(r'(?<![\d.])(1\.0\.0(?:\.0)?)(?![\d.])', line):
                stale.append(f"{rel}:{number}: stale {match.group(1)}")

    if stale:
        print("stale product versions found in build/packaging sources:", file=sys.stderr)
        for item in stale[:25]:
            print(f"  {item}", file=sys.stderr)
        print(f"  ({len(stale)} total)", file=sys.stderr)

    if failures:
        print(f"version check failed ({len(failures)} problem(s)):", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    if stale:
        return 1
    print(f"version {V4} is consistent across {len(CHECKS)} published coordinates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
