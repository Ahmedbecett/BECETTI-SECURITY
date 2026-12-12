#!/usr/bin/env python3
"""XAML x:Uid <-> resw resource validator (startup-crash prevention).

Root cause this guards against (real incident): x:Uid="HeaderSearch" on a
TextBlock with a resw key "HeaderSearch.PlaceholderText". WinUI's x:Uid
processor resolves `Uid.Property` as a REAL property of the element type and
throws at window construction:

    Unable to resolve property 'PlaceholderText' while processing properties
    for Uid HeaderSearch

The app then dies during startup. Two more variants of the same class were
found alongside it (ComboBoxItem.Text, and one uid reused on two different
element types with cross-incompatible keys).

Checks performed:
  1. For every resw key `<uid>.<prop>` where `<uid>` is used as a standard
     x:Uid in any XAML file: `prop` must be a settable property of EVERY
     element type carrying that x:Uid. Violations crash at XAML load.
  2. Every element type carrying an x:Uid must be a known control (unknown
     types fail the run so their property whitelist is added deliberately).
  3. All supported languages must define EXACTLY the same resw key set
     (missing localization resources fail the run).

Exit code 0 = safe; 1 = crash risks / gaps found.

Note: `helpers:Loc.Uid` (the custom live-localization attached property) maps
keys by element family (Text->TextBlock, Content->ContentControl,
PlaceholderText->TextBox/PasswordBox, ToolTip->any) and never throws, so it is
not a crash source. Only the standard x:Uid is checked for property existence.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path
from xml.etree import ElementTree as ET

REPO = Path(__file__).resolve().parent.parent
XAML_ROOT = REPO / "src"
RESW_GLOB = "src/Becetti.Security.App/Strings/*/Resources.resw"
XAML_NS = "{http://schemas.microsoft.com/winfx/2006/xaml}"

# Settable properties each control type accepts through standard x:Uid.
# Extend this map when a new control type appears (the validator fails loudly
# on unknown types precisely so this is a deliberate decision, never silent).
ALLOWED: dict[str, set[str]] = {
    "TextBlock": {"Text"},
    "Button": {"Content"},
    "ToggleButton": {"Content"},
    "RepeatButton": {"Content"},
    "HyperlinkButton": {"Content"},
    "RadioButton": {"Content"},
    "CheckBox": {"Content"},
    "TextBox": {"Text", "PlaceholderText", "Header"},
    "PasswordBox": {"PlaceholderText", "Header"},
    "AutoSuggestBox": {"Text", "PlaceholderText", "Header"},
    "ComboBox": {"PlaceholderText", "Header"},
    "ComboBoxItem": {"Content"},
    "NumberBox": {"Header", "PlaceholderText"},
    "ToggleSwitch": {"Header", "OnContent", "OffContent"},
    "InfoBar": {"Title", "Message"},
    "NavigationViewItem": {"Content"},
    "NavigationViewItemHeader": {"Content"},
    "ListViewItem": {"Content"},
    "ListBoxItem": {"Content"},
    "GridViewItem": {"Content"},
    "TreeViewItem": {"Content"},
    "MenuFlyoutItem": {"Text"},
    "TabViewItem": {"Header"},
    "Expander": {"Header"},
    "BreadcrumbBarItem": {"Content"},
    "AppBarButton": {"Label"},
    "PivotItem": {"Header"},
    "Slider": set(),
    "ProgressBar": set(),
    "ProgressRing": set(),
    "Border": set(),
    "Grid": set(),
    "StackPanel": set(),
    "Canvas": set(),
    "RelativePanel": set(),
    "ScrollViewer": set(),
    "SplitView": set(),
    "Frame": set(),
    "FontIcon": set(),
    "SymbolIcon": set(),
    "Image": set(),
    "ImageIcon": set(),
    "PathIcon": set(),
    "AnimatedIcon": set(),
}


def collect_uids() -> dict[str, set[str]]:
    """uid -> set of element tag names carrying standard x:Uid."""
    uid_tags: dict[str, set[str]] = defaultdict(set)
    for path in sorted(XAML_ROOT.rglob("*.xaml")):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError as exc:  # pragma: no cover - build gate
            print(f"FAIL: XML parse error in {path.relative_to(REPO)}: {exc}")
            sys.exit(1)
        for el in root.iter():
            uid = el.get(XAML_NS + "Uid")
            if uid:
                uid_tags[uid].add(el.tag.split("}")[-1])
    return uid_tags


def collect_resw() -> tuple[dict[str, dict[str, dict[str, str]]], set[str]]:
    """uid -> prop -> lang -> value, plus the language set seen."""
    keys: dict[str, dict[str, dict[str, str]]] = defaultdict(lambda: defaultdict(dict))
    langs: set[str] = set()
    for path in sorted(REPO.glob(RESW_GLOB)):
        lang = path.parent.name
        langs.add(lang)
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(
            r'<data name="([^"]+)"[^>]*>\s*<value>(.*?)</value>\s*</data>', text, re.S
        ):
            name, value = m.group(1), m.group(2)
            if "." not in name:
                continue
            uid, prop = name.split(".", 1)
            keys[uid][prop][lang] = value
    return keys, langs


def main() -> int:
    uid_tags = collect_uids()
    resw, langs = collect_resw()
    problems = 0

    print(f"XAML files scanned: {len(list(XAML_ROOT.rglob('*.xaml')))}")
    print(f"resw languages    : {len(langs)} ({', '.join(sorted(langs))})")
    print(f"x:Uid values      : {len(uid_tags)}")
    print()

    # 1) property-vs-type crash risks
    for uid, props in sorted(resw.items()):
        if uid not in uid_tags:
            continue  # custom Loc-only key: never processed by standard x:Uid
        for prop in sorted(props):
            for tag in sorted(uid_tags[uid]):
                if tag not in ALLOWED:
                    print(
                        f"FAIL: unknown control <{tag}> carries x:Uid=\"{uid}\" "
                        f'with resw key "{uid}.{prop}" - add the type to the '
                        f"ALLOWED map in this script with its real properties."
                    )
                    problems += 1
                    continue
                root_prop = prop.split(".")[0]
                if prop not in ALLOWED[tag] and root_prop not in ALLOWED[tag]:
                    print(
                        f'FAIL: x:Uid="{uid}" on <{tag}> + resw "{uid}.{prop}": '
                        f"<{tag}> has no '{prop}' property - WinUI will throw "
                        f"'Unable to resolve property while processing properties "
                        f"for Uid' at startup."
                    )
                    problems += 1

    # 2) cross-language key parity (same key set in every language)
    all_pairs = {(uid, prop) for uid, props in resw.items() for prop in props}
    for uid, prop in sorted(all_pairs):
        present = set(resw[uid][prop])
        missing = langs - present
        if missing:
            print(
                f'FAIL: "{uid}.{prop}" is missing in: {", ".join(sorted(missing))}'
            )
            problems += 1

    # 3) per-key: values must be non-empty
    for uid, props in sorted(resw.items()):
        for prop, per_lang in sorted(props.items()):
            for lang, value in sorted(per_lang.items()):
                if not value.strip():
                    print(f'FAIL: "{uid}.{prop}" ({lang}) has an empty value')
                    problems += 1

    print()
    if problems:
        print(f"RESULT: {problems} problem(s) found - fix before shipping.")
        return 1
    print("RESULT: all x:Uid/resw pairs resolve; every language complete. OK.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
