"""Dependency-free HTTP + Server-Sent-Events API for the SOC console.

Routes (prefix ``/api``):
  GET  /api/health                  liveness + build info
  GET  /api/overview                KPIs, risk, posture, metrics history, coverage
  GET  /api/engines                 real state of all eight engines
  POST /api/engines/{id}/probe      re-probe one engine (runs its real version check)
  GET  /api/findings                filtered finding list (+ facets)
  GET  /api/findings/{id}           one finding with full evidence
  POST /api/findings/{id}/status    acknowledge / close
  GET  /api/events                  normalised telemetry (filter by source/channel/eid)
  GET  /api/attack                  ATT&CK coverage from real detections
  GET  /api/graph                   hosts / engines / destinations relationship graph
  GET  /api/geo                     real coordinates for endpoint IPs in telemetry
  GET  /api/timeline                per-minute telemetry volume by source
  GET  /api/rules                   Sigma + YARA inventory
  GET  /api/catalog                 all 150 contracted engines with honest status
  GET  /api/catalog/{id}            one catalogue item: spec, status, dependencies
  GET  /api/catalog/{id}/run        execute that item's backing host engine now
  GET  /api/stream                  Server-Sent Events feed (metrics, findings, engines)
  POST /api/sweep                   force a sweep (?full=1, ?auto=1)
  POST /api/scan                    multi-engine scan of a real path
  GET  /api/report?format=json|csv|html|zip   evidence report / forensic bundle
"""

from __future__ import annotations

import csv
import io
import json
import queue
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .config import PATHS, SETTINGS
from . import catalog
from .geoip import GeoResolver, classify
from .spec import SPEC
from .engines import REGISTRY
from .models import Finding, iso, utcnow
from .orchestrator import ORCHESTRATOR
from .reporting import build_html_report, build_csv, build_zip, report_payload
from .scoring import assess_posture, assess_risk, engine_health
from .state import STORE

#: Endpoint addresses harvested from real telemetry, with how each was seen.
_IP_TOKEN = __import__("re").compile(r"(?<!\d)((?:\d{1,3}\.){3}\d{1,3})(?!\d)")
_GEO = GeoResolver(PATHS.state / "geoip-cache.json",
                   enabled=__import__("os").environ.get("BECETTI_SOC_GEOIP", "1").strip().lower()
                   not in ("0", "false", "no", "off"))


def _endpoint_addresses() -> dict[str, dict]:
    """Collect real endpoint addresses from events and findings.

    Zeek zone fields are ``id.orig_h`` / ``id.resp_h`` (index mode keeps the
    dot); anything else is regex-harvested from the finding text. Only the
    address, the direction and the engines that reported it are kept - never a
    payload.
    """
    seen: dict[str, dict] = {}

    def note(ip: str, direction: str, engine: str, host: str) -> None:
        ip = (ip or "").strip()
        if not ip:
            return
        slot = seen.setdefault(ip, {"ip": ip, "directions": set(), "engines": set(), "hosts": set()})
        slot["directions"].add(direction)
        if engine:
            slot["engines"].add(engine)
        if host:
            slot["hosts"].add(host)

    for ev in STORE.all_events():
        if ev.source != "zeek":
            continue
        fields = ev.fields or {}
        note(str(fields.get("id_orig_h") or fields.get("id.orig_h") or ""), "outbound", "zeek", ev.host)
        note(str(fields.get("id_resp_h") or fields.get("id.resp_h") or ""), "inbound", "zeek", ev.host)

    for f in STORE.finding_list():
        blob = " ".join([str(f.subject or ""), str(f.title or ""),
                         json.dumps(f.evidence, default=str, ensure_ascii=False)])
        for ip in _IP_TOKEN.findall(blob):
            note(ip, "finding", f.engine, f.host)
    return seen


def _geo_payload(refresh: bool = False) -> dict:
    """Real coordinates for the real endpoint addresses in this deployment."""
    seen = _endpoint_addresses()
    if refresh:
        resolved = _GEO.resolve(sorted(seen), budget=40)
    else:
        resolved = _GEO.resolve(sorted(seen), budget=0)   # cache + local classes only
    points = []
    for ip, meta in seen.items():
        rec = resolved.get(ip)
        if rec is None:
            continue
        item = rec.to_dict()
        item.update({"directions": sorted(meta["directions"]),
                     "engines": sorted(meta["engines"]),
                     "hosts": sorted(meta["hosts"])[:4]})
        points.append(item)
    located = [p for p in points if p["located"]]
    by_country: dict[str, dict] = {}
    for p in located:
        key = p["country_code"] or "??"
        slot = by_country.setdefault(key, {"country_code": key, "country": p["country"] or "Unknown",
                                           "count": 0, "ips": []})
        slot["count"] += 1
        slot["ips"].append(p["ip"])
    unresolved = [{"ip": p["ip"], "kind": p["kind"], "reason": p["error"] or p["kind"]}
                  for p in points if not p["located"]]
    kinds = Counter(p["kind"] for p in points)
    return {
        "generated_at": iso(utcnow()),
        "points": points,
        "countries": sorted(by_country.values(), key=lambda c: -c["count"]),
        "unresolved": unresolved,
        "kinds": dict(kinds),
        "located": len(located),
        "total_addresses": len(points),
        "resolver": _GEO.snapshot(),
        "limits": [
            "Only globally routable addresses are sent to the provider; private, "
            "loopback, link-local, CGNAT, multicast and reserved ranges are "
            "classified locally and drawn with no coordinates.",
            "A failed or refused lookup is reported in 'unresolved' - it is never "
            "given a guessed location.",
            f"At most 40 provider lookups per sweep; cached for 7 days in {PATHS.state / 'geoip-cache.json'}.",
        ],
    }


STATIC_TYPES = {
    ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8", ".json": "application/json",
    ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2",
    ".ico": "image/x-icon",
}


def _spec_payload(number: int) -> dict | None:
    """The authored specification for one row, or None when the brief supplied it."""
    entry = SPEC.get(number)
    if entry is None:
        return None
    return {
        **entry,
        "source": "authored",
        "detections": [
            {"rule_id": rid, "severity": sev, "condition": cond}
            for rid, sev, cond in entry.get("detections", [])
        ],
    }


class SocHandler(BaseHTTPRequestHandler):
    server_version = "BecettiSOC/1.0"
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ helpers
    def log_message(self, fmt: str, *args: Any) -> None:  # quieter access log
        if SETTINGS.port and getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Alt-Svc", "clear")

    def _json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _text(self, body: str, content_type: str = "text/plain; charset=utf-8", status: int = 200) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self._cors()
        self.end_headers()
        self.wfile.write(raw)

    def _file(self, path: Path) -> None:
        if not path.exists() or not path.is_file():
            self._json({"error": "not found", "path": str(path)}, 404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", STATIC_TYPES.get(path.suffix.lower(), "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    # -------------------------------------------------------------------- verbs
    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        route = url.path
        q = {k: v[-1] for k, v in parse_qs(url.query).items()}

        if route.startswith("/api"):
            try:
                self._api_get(route, q)
            except Exception as exc:  # noqa: BLE001
                self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
            return

        # Static dashboard
        if route in ("/", "/index.html", "/dashboard"):
            self._file(PATHS.web / "index.html")
            return
        rel = route.lstrip("/")
        candidate = (PATHS.web / rel).resolve()
        if not str(candidate).startswith(str(PATHS.web.resolve())):
            self._json({"error": "forbidden"}, 403)
            return
        self._file(candidate)

    def do_POST(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        route = url.path
        q = {k: v[-1] for k, v in parse_qs(url.query).items()}
        length = int(self.headers.get("Content-Length") or 0)
        body: dict = {}
        if length:
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                body = {}
        try:
            self._api_post(route, q, body)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    # --------------------------------------------------------------------- API
    def _api_get(self, route: str, q: dict) -> None:
        if route == "/api/health":
            self._json({
                "ok": True, "service": "becetti-soc", "version": "1.3.0",
                "uptime_s": int((utcnow() - STORE.started_at).total_seconds()),
                "sweeps": STORE.sweep_count, "busy": ORCHESTRATOR.busy,
                "engines": engine_health(STORE.engine_list()),
                "host": STORE.host_metrics.get("platform", ""),
            })
            return

        if route == "/api/engines":
            items = [r.to_dict() for r in STORE.engine_list()]
            if not items:
                items = [e.probe().to_dict() for e in REGISTRY.all()]
            self._json({"items": items, "health": engine_health(STORE.engine_list())})
            return

        if route == "/api/overview":
            self._json(self._overview())
            return

        if route == "/api/findings":
            self._json(self._findings(q))
            return

        if route.startswith("/api/findings/"):
            fid = route.rsplit("/", 1)[-1]
            finding = STORE.get_finding(fid)
            if not finding:
                self._json({"error": "finding not found"}, 404)
                return
            self._json(finding.to_dict())
            return

        if route == "/api/events":
            self._json(self._events(q))
            return

        if route == "/api/attack":
            self._json(self._attack())
            return

        if route == "/api/graph":
            self._json(self._graph())
            return

        if route == "/api/rules":
            self._json(self._rules())
            return

        if route == "/api/catalog":
            self._json(self._catalog())
            return

        if route.startswith("/api/catalog/"):
            item_id = route.split("/")[3]
            payload = self._catalog_item(item_id)
            if payload is None:
                self._json({"error": "unknown catalogue item"}, 404)
                return
            self._json(payload)
            return

        if route == "/api/report":
            fmt = (q.get("format") or "json").lower()
            payload = report_payload(STORE)
            if fmt == "csv":
                self._text(build_csv(STORE), "text/csv; charset=utf-8")
            elif fmt == "html":
                self._text(build_html_report(STORE), "text/html; charset=utf-8")
            elif fmt == "zip":
                blob = build_zip(STORE)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition",
                                 'attachment; filename="becetti-evidence.zip"')
                self.send_header("Content-Length", str(len(blob)))
                self.end_headers()
                self.wfile.write(blob)
            else:
                self._json(payload)
            return

        if route == "/api/geo":
            payload = _geo_payload(refresh=q.get("refresh", ["0"])[0] in ("1", "true", "yes"))
            self._json(payload)
            return

        if route == "/api/timeline":
            self._json(self._timeline(q))
            return

        if route == "/api/stream":
            self._stream()
            return

        self._json({"error": "unknown route", "route": route}, 404)

    def _api_post(self, route: str, q: dict, body: dict) -> None:
        if route == "/api/sweep":
            full = q.get("full", "1") not in ("0", "false")
            auto = q.get("auto", "1") not in ("0", "false")
            targets = body.get("targets") or ([q["target"]] if q.get("target") else [])
            report = ORCHESTRATOR.sweep(full=full, targets=[Path(t) for t in targets], auto_samples=auto)
            self._json(report.to_dict())
            return

        if route == "/api/scan":
            targets = body.get("targets") or ([q["target"]] if q.get("target") else [])
            runtimes = body.get("engines")
            report = ORCHESTRATOR.scan_targets([Path(t) for t in targets],
                                              engines=runtimes)
            self._json(report)
            return

        if route.startswith("/api/catalog/") and route.endswith("/run"):
            item_id = route.split("/")[3]
            item = catalog.get(item_id)
            if item is None:
                self._json({"error": "unknown catalogue item"}, 404)
                return
            engine = REGISTRY.get(item.engine_id)
            if engine is None:
                self._json({"error": "this catalogue item is not backed by a host engine",
                            "item": item.to_dict()}, 409)
                return
            from .engines.base import ScanContext
            ctx = ScanContext(events=STORE.all_events()[-8000:], targets=[], full=True,
                              host=STORE.host_metrics)
            result, findings = engine.safe_run(ctx)
            STORE.upsert_findings(findings)
            self._json({"item": item.to_dict(), "result": result.to_dict(),
                        "findings": [f.to_dict() for f in findings[:50]],
                        "at": iso(utcnow())})
            return

        if route.startswith("/api/engines/") and route.endswith("/probe"):
            engine_id = route.split("/")[3]
            engine = REGISTRY.get(engine_id)
            if not engine:
                self._json({"error": "unknown engine"}, 404)
                return
            result = engine.probe()
            self._json(result.to_dict())
            return

        if route.startswith("/api/findings/") and route.endswith("/status"):
            fid = route.split("/")[3]
            status = (body.get("status") or q.get("status") or "acknowledged").lower()
            if status not in ("open", "acknowledged", "closed"):
                self._json({"error": "status must be open|acknowledged|closed"}, 400)
                return
            finding = STORE.set_finding_status(fid, status)
            if not finding:
                self._json({"error": "finding not found"}, 404)
                return
            self._json(finding.to_dict())
            return

        self._json({"error": "unknown route", "route": route}, 404)

    # ----------------------------------------------------------------- payloads
    def _overview(self) -> dict:
        findings = STORE.finding_list()
        engines = STORE.engine_list()
        if not engines:
            engines = [e.probe() for e in REGISTRY.all()]
        risk = assess_risk(findings, engines)
        posture = assess_posture(engines, STORE.host_metrics)
        metrics = [m.to_dict() for m in STORE.metrics]
        open_findings = [f for f in findings if f.status != "closed"]
        by_sev = Counter(f.severity for f in open_findings)
        by_engine = Counter(f.engine for f in open_findings)

        # 24h hourly detection histogram (real timestamps).
        now = utcnow()
        hours = [0] * 24
        for f in open_findings:
            delta = (now - f.ts).total_seconds()
            if 0 <= delta < 86400:
                hours[23 - int(delta // 3600)] += 1

        # Per-engine series from the metrics history so charts are real.
        health = engine_health(engines)
        collectors = Counter(s.get("state") for s in STORE.collectors.values())
        top_hosts = Counter((f.host or "local") for f in open_findings).most_common(8)
        top_techniques = Counter(t for f in open_findings for t in f.technique_ids).most_common(10)
        top_destinations = Counter(
            str(f.subject) for f in open_findings if f.engine == "zeek"
        ).most_common(8)

        return {
            "generated_at": iso(utcnow()),
            "kpis": {
                "open_findings": len(open_findings),
                "critical": by_sev.get("critical", 0),
                "high": by_sev.get("high", 0),
                "medium": by_sev.get("medium", 0),
                "low": by_sev.get("low", 0) + by_sev.get("info", 0),
                "events": len(STORE.all_events()),
                "ingested_mb": round(STORE.ingested_bytes / 1e6, 1),
                "sweeps": STORE.sweep_count,
                "engines_ok": health["ok"],
                "engines_total": health["total"],
                "risk": risk.score,
                "risk_level": risk.level,
                "posture": posture.score,
                "grade": posture.grade,
            },
            "risk": risk.to_dict(),
            "posture": posture.to_dict(),
            "metrics": metrics,
            "histogram": hours,
            "by_severity": dict(by_sev),
            "by_engine": dict(by_engine),
            "engine_health": health,
            "engines": [r.to_dict() for r in engines],
            "host": STORE.host_metrics,
            "top_hosts": [{"host": h, "count": c} for h, c in top_hosts],
            "top_techniques": [{"technique": t, "count": c} for t, c in top_techniques],
            "top_destinations": [{"destination": d, "count": c} for d, c in top_destinations],
            "collectors": STORE.collectors,
            "last_sweep": STORE.last_sweep,
            "scan_history": list(STORE.scan_history)[-12:],
            "started_at": iso(STORE.started_at),
        }

    def _findings(self, q: dict) -> dict:
        findings = STORE.finding_list()
        severity = q.get("severity")
        engine = q.get("engine")
        status = q.get("status")
        search = (q.get("q") or "").lower()
        technique = q.get("technique")
        if severity:
            wanted = {s.strip() for s in severity.split(",")}
            findings = [f for f in findings if f.severity in wanted]
        if engine:
            wanted = {s.strip() for s in engine.split(",")}
            findings = [f for f in findings if f.engine in wanted]
        if status:
            wanted = {s.strip() for s in status.split(",")}
            findings = [f for f in findings if f.status in wanted]
        if technique:
            findings = [f for f in findings if technique.upper() in f.technique_ids]
        if search:
            findings = [f for f in findings if search in (f.title + f.rule_name + f.subject + f.description).lower()]
        findings.sort(key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f.severity, 9),
                                     -f.risk_score))
        limit = int(q.get("limit") or 300)
        offset = int(q.get("offset") or 0)
        page = findings[offset: offset + limit]
        all_findings = STORE.finding_list()
        return {
            "total": len(findings),
            "returned": len(page),
            "facets": {
                "severity": dict(Counter(f.severity for f in all_findings)),
                "engine": dict(Counter(f.engine for f in all_findings)),
                "status": dict(Counter(f.status for f in all_findings)),
            },
            "items": [f.to_dict() for f in page],
        }

    def _events(self, q: dict) -> dict:
        events = STORE.all_events()
        source = q.get("source")
        channel = q.get("channel")
        eid = q.get("event_id")
        search = (q.get("q") or "").lower()
        if source:
            events = [e for e in events if e.source == source]
        if channel:
            events = [e for e in events if channel.lower() in (e.channel or "").lower()]
        if eid:
            events = [e for e in events if e.event_id == eid]
        if search:
            events = [e for e in events if search in (e.message or "").lower()]
        events = sorted(events, key=lambda e: e.ts or datetime.min, reverse=True)
        limit = int(q.get("limit") or 200)
        return {
            "total": len(events),
            "facets": {
                "source": dict(Counter(e.source for e in STORE.all_events())),
                "channel": dict(Counter(e.channel for e in STORE.all_events()).most_common(15)),
                "event_id": dict(Counter(e.event_id for e in STORE.all_events()).most_common(20)),
            },
            "items": [e.to_dict() for e in events[:limit]],
        }

    def _attack(self) -> dict:
        findings = [f for f in STORE.finding_list() if f.status != "closed"]
        by_technique: dict[str, dict] = {}
        for f in findings:
            for t in f.technique_ids:
                slot = by_technique.setdefault(t, {"technique": t, "count": 0, "engines": set(), "severity": "info"})
                slot["count"] += 1
                slot["engines"].add(f.engine)
                if {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[f.severity] < \
                        {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[slot["severity"]]:
                    slot["severity"] = f.severity
        items = []
        for slot in by_technique.values():
            items.append({**slot, "engines": sorted(slot["engines"])})
        items.sort(key=lambda s: -s["count"])
        tactics = Counter(f.tactic for f in findings if f.tactic)
        return {"techniques": items, "tactics": dict(tactics), "total": len(items)}

    def _graph(self) -> dict:
        nodes: dict[str, dict] = {}
        edges: list[dict] = []
        for f in STORE.finding_list():
            if f.status == "closed":
                continue
            host = f.host or "local"
            nodes.setdefault(f"host:{host}", {"id": f"host:{host}", "type": "host", "label": host})
            nodes.setdefault(f"engine:{f.engine}", {"id": f"engine:{f.engine}", "type": "engine", "label": f.engine})
            edges.append({"source": f"host:{host}", "target": f"engine:{f.engine}", "finding": f.id})
            if f.subject and len(f.subject) < 120:
                sid = f"subject:{f.subject}"
                nodes.setdefault(sid, {"id": sid, "type": "subject", "label": f.subject})
                edges.append({"source": f"engine:{f.engine}", "target": sid, "finding": f.id})
        return {"nodes": list(nodes.values()), "edges": edges}

    def _rules(self) -> dict:
        sigma = REGISTRY.get("sigma")
        yara = REGISTRY.get("yara")
        sigma_rules = []
        skipped = []
        if sigma is not None and hasattr(sigma, "_load"):
            rules, skipped = sigma._load()  # type: ignore[attr-defined]
            sigma_rules = [r.to_dict() for r in rules]
        yara_files = sorted(str(p.relative_to(PATHS.root)) for p in PATHS.yara_rules.rglob("*.yar"))
        return {
            "sigma": {"count": len(sigma_rules), "skipped": skipped, "items": sigma_rules},
            "yara": {"files": yara_files, "count": len(yara_files),
                     "compiled": getattr(yara, "_compile_stats", {}) if yara else {}},
        }

    # --------------------------------------------------------------- catalogue
    def _catalog(self) -> dict:
        """The 150-engine contract, joined to what actually ran on this host."""
        results = {r.engine_id: r for r in STORE.engine_list()}
        findings = STORE.finding_list()
        per_engine = Counter(f.engine for f in findings)
        sev_by_engine: dict[str, Counter] = defaultdict(Counter)
        for f in findings:
            sev_by_engine[f.engine][f.severity] += 1
        rows = []
        for item in catalog.iter_items():
            row = item.to_dict()
            result = results.get(item.engine_id) if item.engine_id else None
            row["runtime"] = None if result is None else {
                "state": result.state, "detail": result.detail, "version": result.version,
                "duration_ms": result.duration_ms, "records_in": result.records_in,
                "findings": result.findings_out, "install_hint": result.install_hint,
                "command": result.command, "error": result.error,
                "finished_at": iso(result.finished_at),
            }
            row["spec"] = _spec_payload(item.number)
            row["findings"] = per_engine.get(item.engine_id, 0) if item.engine_id else 0
            row["by_severity"] = dict(sev_by_engine.get(item.engine_id, {})) if item.engine_id else {}
            # Effective status: the contract status, narrowed by what the host proved.
            if item.status == catalog.STATUS_HOST:
                if result is None:
                    row["effective"] = "not_registered"
                elif result.state in ("ok", "degraded", "error", "not_installed"):
                    row["effective"] = result.state
                else:
                    row["effective"] = result.state
            else:
                row["effective"] = item.status
            rows.append(row)
        summary = catalog.summary()
        summary["executed"] = sum(1 for r in rows if r["effective"] in ("ok", "degraded"))
        summary["blocked"] = sum(1 for r in rows if r["effective"] in ("not_installed", "error"))
        summary["contract_coverage"] = round(
            100 * summary["executed"] / max(1, summary["total"]), 1)
        summary["host_coverage"] = round(
            100 * summary["executed"] / max(1, summary["host"]), 1)
        summary["authored_spec"] = {
            "items": len(SPEC),
            "range": [min(SPEC), max(SPEC)],
            "detections": sum(len(v.get("detections", [])) for v in SPEC.values()),
        }
        return {
            "summary": summary,
            "categories": catalog.CATEGORIES,
            "items": rows,
            "generated_at": iso(utcnow()),
        }

    def _catalog_item(self, item_id: str) -> dict | None:
        item = catalog.get(item_id)
        if item is None:
            return None
        payload = self._catalog()
        for row in payload["items"]:
            if row["id"] == item_id:
                row["sibling_engines"] = [i.id for i in catalog.BY_ENGINE.get(item.engine_id, [])]
                row["spec"] = _spec_payload(item.number)
                result = next((r for r in STORE.engine_list() if r.engine_id == item.engine_id), None)
                row["probe"] = result.to_dict() if result else None
                return row
        return None

    def _timeline(self, q: dict) -> dict:
        minutes = int(q.get("minutes") or 120)
        cutoff = utcnow() - timedelta(minutes=minutes)
        events = [e for e in STORE.all_events() if e.ts and e.ts >= cutoff]
        buckets: dict[str, Counter] = defaultdict(Counter)
        for e in events:
            key = e.ts.strftime("%H:%M")  # type: ignore[union-attr]
            buckets[key][e.source] += 1
        ordered = sorted(buckets.items())
        return {"minutes": minutes, "buckets": [{"t": k, **dict(v)} for k, v in ordered]}

    # -------------------------------------------------------------------- SSE
    def _stream(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self._cors()
        self.end_headers()

        q: queue.Queue = queue.Queue(maxsize=500)
        STORE.subscribe(q)
        try:
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            boot = {"type": "hello", "ris": self._overview()["kpis"],
                    "at": iso(utcnow())}
            self.wfile.write(f"event: hello\ndata: {json.dumps(boot, default=str)}\n\n".encode())
            self.wfile.flush()
            last_ping = time.time()
            while True:
                try:
                    item = q.get(timeout=15)
                    payload = json.dumps(item, default=str, ensure_ascii=False)
                    self.wfile.write(f"event: {item.get('type', 'message')}\ndata: {payload}\n\n".encode())
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    if time.time() - last_ping > 300:
                        break
                    last_ping = time.time()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            STORE.unsubscribe(q)


def serve(host: str | None = None, port: int | None = None, verbose: bool = False) -> None:
    host = host or SETTINGS.host
    port = port or SETTINGS.port
    httpd = ThreadingHTTPServer((host, port), SocHandler)
    httpd.daemon_threads = True
    httpd.verbose = verbose  # type: ignore[attr-defined]
    print(f"BECETTI SOC host → http://{host}:{port}  (engines: {', '.join(e.engine_id for e in REGISTRY.all())})")
    if not SETTINGS.disable_scheduler:
        ORCHESTRATOR.boot()
        ORCHESTRATOR.start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ORCHESTRATOR.stop()
        httpd.server_close()
