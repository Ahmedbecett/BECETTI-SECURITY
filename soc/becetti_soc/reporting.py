"""Evidence reporting: JSON payload, CSV export and a self-contained HTML report."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import zipfile
from collections import Counter
from datetime import datetime

from .models import iso, utcnow
from .scoring import assess_posture, assess_risk, engine_health

SEVERITY_COLORS = {
    "critical": "#FF5C7C", "high": "#FF9F45", "medium": "#FFD166",
    "low": "#4CC9F0", "info": "#8B93B5",
}


def report_payload(store) -> dict:
    findings = store.finding_list()
    engines = store.engine_list()
    risk = assess_risk(findings, engines)
    posture = assess_posture(engines, store.host_metrics)
    return {
        "generated_at": iso(utcnow()),
        "host": store.host_metrics,
        "risk": risk.to_dict(),
        "posture": posture.to_dict(),
        "engine_health": engine_health(engines),
        "engines": [r.to_dict() for r in engines],
        "findings": [f.to_dict() for f in findings],
        "event_count": len(store.all_events()),
        "sweeps": store.sweep_count,
    }


def build_csv(store) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "time_utc", "severity", "risk", "engine", "rule", "title",
                     "technique_ids", "host", "subject", "status", "confidence",
                     "evidence_origin", "evidence_line"])
    for f in store.finding_list():
        writer.writerow([
            f.id, iso(f.ts), f.severity, f.risk_score, f.engine, f.rule_name, f.title,
            ";".join(f.technique_ids), f.host, f.subject, f.status, f.confidence,
            f.source_ref.get("origin", ""), f.source_ref.get("line", ""),
        ])
    return buf.getvalue()


def build_html_report(store) -> str:
    findings = store.finding_list()
    engines = store.engine_list()
    risk = assess_risk(findings, engines)
    posture = assess_posture(engines, store.host_metrics)
    by_sev = Counter(f.severity for f in findings)
    rows = []
    for f in findings[:400]:
        color = SEVERITY_COLORS.get(f.severity, "#8B93B5")
        rows.append(f"""
        <tr>
          <td><span class="sev" style="background:{color}1f;color:{color};border:1px solid {color}55">{f.severity}</span></td>
          <td><b>{html.escape(f.title)}</b><div class="muted">{html.escape(f.rule_name)}</div></td>
          <td>{html.escape(f.engine)}</td>
          <td class="mono">{html.escape(", ".join(f.technique_ids) or "—")}</td>
          <td class="mono">{html.escape(f.host or "local")}</td>
          <td class="mono small">{html.escape(str(f.subject)[:90])}</td>
          <td class="mono small">{html.escape(str(f.source_ref.get("origin", "")))}:{f.source_ref.get("line", "")}</td>
          <td class="mono">{f.risk_score}</td>
        </tr>""")
    engine_rows = "".join(
        f"""<tr><td><b>{html.escape(r.engine_name)}</b></td>
        <td><span class="state {r.state}">{r.state}</span></td>
        <td class="mono small">{html.escape(r.version or "—")}</td>
        <td class="mono small">{html.escape(r.executable or "—")}</td>
        <td class="mono">{r.records_in}</td><td class="mono">{r.findings_out}</td>
        <td class="mono">{r.duration_ms} ms</td>
        <td class="small">{html.escape((r.detail or r.error)[:220])}</td></tr>"""
        for r in engines
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>BECETTI SOC — Evidence Report {iso(utcnow())}</title>
<style>
 :root{{color-scheme:dark}}
 body{{margin:0;background:#070b16;color:#e6ecff;font:14px/1.5 "Segoe UI",system-ui,sans-serif}}
 .wrap{{max-width:1240px;margin:0 auto;padding:32px 24px 64px}}
 h1{{font-size:24px;margin:0 0 6px}} h2{{font-size:16px;margin:34px 0 12px;color:#9fb2ff}}
 .muted{{color:#8b93b5;font-size:12px}} .mono{{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:12px}}
 .small{{font-size:11.5px}} .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:18px}}
 .card{{background:linear-gradient(160deg,#0d1526,#0a1020);border:1px solid #1d2a45;border-radius:14px;padding:16px}}
 .card b{{display:block;font-size:26px;margin-top:4px}}
 table{{width:100%;border-collapse:collapse;margin-top:8px;font-size:12.5px}}
 th{{text-align:left;color:#8b93b5;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.06em;padding:8px 10px;border-bottom:1px solid #1d2a45}}
 td{{padding:9px 10px;border-bottom:1px solid #131c2f;vertical-align:top}}
 .sev{{padding:2px 8px;border-radius:99px;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em}}
 .state{{padding:2px 8px;border-radius:99px;font-size:11px;background:#1b2440}}
 .state.ok{{background:#0f3b2e;color:#57e0a8}} .state.degraded{{background:#3b2f0f;color:#ffd166}}
 .state.not_installed{{background:#2a2233;color:#b39ddb}} .state.error{{background:#3d1420;color:#ff7a90}}
 .bar{{height:8px;border-radius:99px;background:#131c2f;overflow:hidden;margin-top:8px}}
 .bar i{{display:block;height:100%;background:linear-gradient(90deg,#2EE6FF,#7B61FF,#C13BFF)}}
 footer{{margin-top:40px;color:#5d6785;font-size:11.5px}}
</style></head><body><div class="wrap">
<h1>BECETTI SECURITY — SOC Evidence Report</h1>
<div class="muted">Generated {iso(utcnow())} · host {html.escape(store.host_metrics.get("platform", ""))} · {store.sweep_count} sweeps · {len(store.all_events())} telemetry events</div>
<div class="grid">
  <div class="card"><span class="muted">Risk index</span><b>{risk.score}/100</b><div class="bar"><i style="width:{risk.score}%"></i></div></div>
  <div class="card"><span class="muted">Posture grade</span><b>{posture.grade} · {posture.score}</b></div>
  <div class="card"><span class="muted">Open findings</span><b>{len(findings)}</b></div>
  <div class="card"><span class="muted">Critical / High</span><b>{by_sev.get("critical",0)} / {by_sev.get("high",0)}</b></div>
  <div class="card"><span class="muted">Engines healthy</span><b>{engine_health(engines)["ok"]}/{engine_health(engines)["total"]}</b></div>
</div>

<h2>Engine execution record</h2>
<table><thead><tr><th>Engine</th><th>State</th><th>Version</th><th>Executable</th><th>Records</th><th>Findings</th><th>Duration</th><th>Detail</th></tr></thead>
<tbody>{engine_rows}</tbody></table>

<h2>Findings (highest risk first)</h2>
<table><thead><tr><th>Severity</th><th>Detection</th><th>Engine</th><th>ATT&amp;CK</th><th>Host</th><th>Subject</th><th>Evidence</th><th>Risk</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="8" class="muted">No findings recorded.</td></tr>'}</tbody></table>

<footer>Every row above is traceable to the engine, executable and telemetry offset shown.
Engines that could not execute are reported as such rather than omitted.</footer>
</div></body></html>"""


def build_zip(store) -> bytes:
    """Forensic bundle: the same evidence in JSON, CSV and HTML, plus a manifest.

    A bundle is only useful if a third party can tell it is intact, so the
    manifest records the SHA-256 and byte length of every member and the exact
    time the bundle was assembled. Nothing outside the store is read, and no
    clock or path from the caller influences the contents.
    """
    payload = report_payload(store)
    members = {
        "report.json": json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8"),
        "findings.csv": build_csv(store).encode("utf-8"),
        "report.html": build_html_report(store).encode("utf-8"),
    }
    manifest = {
        "generated_at": iso(utcnow()),
        "tool": "BECETTI SECURITY SOC console",
        "risk": payload["risk"],
        "posture": payload["posture"],
        "finding_count": len(payload["findings"]),
        "event_count": payload["event_count"],
        "engine_health": payload["engine_health"],
        "members": {name: {"sha256": hashlib.sha256(blob).hexdigest(), "bytes": len(blob)}
                    for name, blob in members.items()},
        "note": ("Evidence bundle assembled from the live SOC store at the time "
                 "above. Every member hash is over the bytes in this archive."),
    }
    members["MANIFEST.json"] = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, blob in members.items():
            zf.writestr(name, blob)
    return buf.getvalue()
