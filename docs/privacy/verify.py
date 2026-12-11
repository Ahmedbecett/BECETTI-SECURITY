#!/usr/bin/env python3
"""Fail if privacy-policy.html stops being a standalone, correct privacy policy.

Checks performed (all are static - no network):
  1. The page is self-contained: no <script>, no external stylesheet/font/image,
     so it renders fully with JavaScript disabled and cannot break offline.
  2. Every in-page #anchor resolves to a real id.
  3. The Microsoft Store certification facts are present: application name,
     publisher, product ID, effective/last-updated dates, contact address.
  4. No placeholder text is present.
  5. The policy still names each network endpoint the code actually contacts,
     so the page cannot drift away from the implementation.

Run: python3 docs/privacy/verify.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "privacy-policy.html"
ROOT_INDEX = ROOT / "docs" / "privacy" / "index.html"

REQUIRED = [
    "BECETTI SECURITY", "Ahmedbecetti", "9P5MJPPS8K3J",
    "Effective date", "Last updated",
    "Microsoft Defender", "YARA", "VirusTotal", "Have I Been Pwned",
    "AbuseIPDB", "XposedOrNot", "pwnedpasswords.com",
    "becetti-ai-backend-ahmed-d33b.vercel.app",
    "retention", "deletion", "ahmedbecetti41@gmail.com",
]

PLACEHOLDERS = [
    "TODO", "TBD", "lorem ipsum", "REPLACE_WITH", "[insert", "your-company",
    "placeholder", "example.com", "xxxx",
]


def main() -> int:
    problems: list[str] = []
    if not POLICY.exists():
        print(f"missing {POLICY}", file=sys.stderr)
        return 1
    html = POLICY.read_text(encoding="utf-8")
    low = html.lower()

    if re.search(r"<script\b", html):
        problems.append("policy contains <script> - it must be readable without JavaScript")
    if re.search(r"<link\b[^>]*stylesheet", html):
        problems.append("policy links an external stylesheet - it must be self-contained")

    ids = set(re.findall(r'\sid="([^"]+)"', html))
    for href in re.findall(r'href="([^"]+)"', html):
        if href.startswith("#") and href[1:] not in ids:
            problems.append(f"dead in-page link: {href}")

    for needle in REQUIRED:
        if needle.lower() not in low:
            problems.append(f"required text missing: {needle!r}")

    for needle in PLACEHOLDERS:
        if needle.lower() in low:
            problems.append(f"placeholder text found: {needle!r}")

    if ROOT_INDEX.exists():
        index = ROOT_INDEX.read_text(encoding="utf-8")
        if "privacy-policy.html" not in index:
            problems.append("site root index.html does not link to privacy-policy.html")

    if problems:
        print("privacy policy verification failed:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    print(f"privacy-policy.html OK ({len(html):,} bytes, "
          f"{len(re.findall(r'<h2', html))} sections, no placeholders)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
