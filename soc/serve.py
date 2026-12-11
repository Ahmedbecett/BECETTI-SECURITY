#!/usr/bin/env python3
"""Entry point for the BECETTI SOC engine host.

    python soc/serve.py                 # boot engines, sweep once, serve on 0.0.0.0:8787
    python soc/serve.py --once          # single sweep, print a summary, exit
    python soc/serve.py --scan <path>   # multi-engine scan of a real file/folder
    python soc/serve.py --port 9000
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from becetti_soc.engines import REGISTRY  # noqa: E402

# Windows consoles default to a legacy code page (cp1252), and this host prints
# real finding text - Arabic titles, en dashes, arrows, hashes. Writing that to a
# cp1252 console raised UnicodeEncodeError and killed `--once` mid-report on a
# Windows runner, which took the CI sweep down with an unrelated-looking error.
# UTF-8 is the encoding the rest of the pipeline already assumes.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):        # very old interpreter / redirected
        pass
from becetti_soc.orchestrator import ORCHESTRATOR  # noqa: E402
from becetti_soc.server import serve  # noqa: E402
from becetti_soc.state import STORE  # noqa: E402


def _print_engines() -> None:
    print(f"{'ENGINE':<12} {'STATE':<14} {'VERSION':<38} DETAIL")
    for result in [e.probe() for e in REGISTRY.all()]:
        print(f"{result.engine_id:<12} {result.state:<14} {(result.version or '—')[:38]:<38} "
              f"{(result.detail or result.error)[:80]}")


def main() -> int:
    parser = argparse.ArgumentParser(description="BECETTI SOC — real engine host")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--once", action="store_true", help="one sweep, print report, exit")
    parser.add_argument("--probe", action="store_true", help="probe engines and exit")
    parser.add_argument("--scan", nargs="+", default=None, help="multi-engine scan of real paths")
    parser.add_argument("--out", default=None,
                        help="one sweep, write the JSON report to this file, exit")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if args.probe:
        _print_engines()
        return 0

    if args.scan:
        targets = [Path(p) for p in args.scan]
        missing = [str(t) for t in targets if not t.exists()]
        if missing:
            print(f"target not found: {', '.join(missing)}", file=sys.stderr)
            return 2
        ORCHESTRATOR.boot()
        report = ORCHESTRATOR.scan_targets(targets)
        print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
        return 0 if report["verdict"] != "unknown" else 3

    if args.once:
        ORCHESTRATOR.boot()
        report = ORCHESTRATOR.sweep(full=True, auto_samples=True)
        print(json.dumps(report.to_dict(), indent=2, default=str, ensure_ascii=False))
        return 0

    if args.out:
        # Same sweep, but the machine-readable report goes to a file instead of the
        # console, so no terminal encoding can corrupt or truncate it.
        ORCHESTRATOR.boot()
        report = ORCHESTRATOR.sweep(full=True, auto_samples=True)
        Path(args.out).write_text(
            json.dumps(report.to_dict(), indent=2, default=str, ensure_ascii=False),
            encoding="utf-8")
        print(f"wrote {args.out} ({report.events} events, {report.findings} findings)")
        return 0

    serve(args.host, args.port, verbose=args.verbose)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
