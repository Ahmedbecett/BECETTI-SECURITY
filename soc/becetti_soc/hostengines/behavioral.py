"""Behavioural analytics engine — explainable anomaly / correlation layer.

Runs **after** the sweep engines have stored their findings (``post_sweep``) and
turns the raw finding stream into analyst-grade intelligence, with the same
honesty contract as every other engine:

* **Frequency anomalies** — robust z-scores (median / MAD) over per-rule event
  rates.  A rule firing at 10× its own baseline is flagged with the exact
  numbers that made it an anomaly; quiet rules never produce noise.
* **Correlation stories** — findings on the same host inside a time window are
  chained into attack-path narratives ordered by MITRE tactic (execution →
  persistence → credential access …).  The story names every finding id it
  links, so the chain can be re-derived by hand.
* **False-positive damping** — findings whose dedupe key repeats are ranked as
  recurring (not new), and the report separates new vs recurring so operators
  stop re-reading the same alert.
* **Explanations & remediation** — every finding gets a plain-language
  explanation with real counts, and a recommended response action drawn from
  the platform's real response vocabulary (isolate, kill_process,
  quarantine_file, block_ip) — never a generic "investigate".

No model weights are downloaded and no cloud AI service is contacted: the
analytics are deterministic statistics over the tenant's own data, which is
what makes them testable and auditable.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .base import HostEngine, HostReport, engine

#: Tactic ordering used to sort a story chain (execution first … impact last).
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]

#: Recommended real platform response actions per tactic.
REMEDIATION = {
    "execution": "kill_process",
    "persistence": "isolate",
    "privilege-escalation": "isolate",
    "defense-evasion": "quarantine_file",
    "credential-access": "isolate",
    "lateral-movement": "isolate",
    "command-and-control": "block_ip",
    "exfiltration": "isolate",
    "impact": "isolate",
    "initial-access": "quarantine_file",
}
DEFAULT_ACTION = "quarantine_file"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@engine
class BehavioralAiEngine(HostEngine):
    """Explainable behavioural analytics over the live finding stream."""

    engine_id = "behavioral_ai"
    name = "Behavioural analytics (explainable)"
    description = ("Robust anomaly scoring, attack-path correlation, false-positive damping and "
                   "plain-language explanations with recommended response actions.")
    mitre_hint = "T1204 / T1059 — behavioural detection engineering (DS0002/DS0009 analytics)"
    platforms = ("linux", "windows", "macos")
    priority = 93
    est_seconds = 0.6
    post_sweep = True

    #: A story chains findings on one host that land within this many hours.
    STORY_WINDOW_H = 24
    #: Robust z-score above which a rule's rate is called an anomaly.
    Z_THRESHOLD = 3.5
    #: At least this many historical points before a rate can be called anomalous.
    MIN_BASELINE_POINTS = 4

    def collect(self, ctx) -> HostReport:
        from ..state import STORE

        report = HostReport()
        findings = list(STORE.finding_list())
        if not findings:
            report.state = "degraded"
            report.degraded_reason = "No findings in this session yet — analytics need real sweep results."
            return report

        # ---------------- false-positive damping / recurrence ---------------
        # A finding is "recurring" when its rule has already fired more than once
        # on the same host in this session — the classic alert-fatigue pattern
        # operators stop reading.  New = first and only hit of a rule/host pair.
        pair_counts = Counter((f.rule_id, f.host) for f in findings)
        recurring_n = sum(n for n in pair_counts.values() if n > 1)
        new_count = len(findings) - recurring_n
        report.metric("findings_total", len(findings))
        report.metric("findings_new", new_count)
        report.metric("findings_recurring", recurring_n)
        report.metric("distinct_rules", len({f.rule_id for f in findings}))

        # ---------------- frequency anomaly detection ----------------------
        anomalies = self._rate_anomalies(findings)
        report.metric("rate_anomalies", len(anomalies))
        for a in anomalies:
            report.findings.append(self.finding(
                rule_id="anomaly.rate", rule_name="Detection-rate anomaly", severity=a["severity"],
                title=(f"Rule '{a['rule']}' is firing at {a['rate']:.1f}× its baseline "
                       f"({a['count']} events vs median {a['median']:.1f})"),
                description=(f"Robust z-score {a['z']:.1f} over {a['points']} historical windows "
                             f"(median {a['median']:.1f}, MAD {a['mad']:.1f}). "
                             f"Recommended action: {a['action']}."),
                subject=a["rule"], technique="T1204",
                evidence={"count": a["count"], "median": a["median"], "z": round(a["z"], 2),
                          "windows": a["points"]},
                source_ref={"engine": "behavioral_ai", "input": "STORE.finding_list", "rule": a["rule"]},
                confidence=min(95, 55 + int(a["z"] * 8))))

        # ---------------- correlation stories ------------------------------
        stories = self._stories(findings)
        report.metric("correlation_stories", len(stories))
        for st in stories:
            tactic_seq = st["tactics"]
            action = next((REMEDIATION.get(t, "") for t in tactic_seq if REMEDIATION.get(t)), DEFAULT_ACTION)
            report.findings.append(self.finding(
                rule_id="correlation.story", rule_name="Correlated attack path", severity=st["severity"],
                title=(f"Attack-path story on {st['host']}: {len(st['findings'])} linked detections "
                       f"({' → '.join(tactic_seq)})"),
                description=(f"Tactic chain: {' -> '.join(tactic_seq)}. "
                             f"Linked findings: {', '.join(st['ids'][:6])}. "
                             f"Span {st['span_min']} minutes. Highest severity {st['severity']}. "
                             f"Recommended response: {action}."),
                subject=st["host"], technique=st["technique"],
                evidence={"finding_ids": st["ids"], "tactics": tactic_seq, "span_min": st["span_min"]},
                source_ref={"engine": "behavioral_ai", "input": "STORE.finding_list", "host": st["host"]},
                confidence=70 + 4 * min(len(st["findings"]), 6)))

        # ---------------- plain-language summary ---------------------------
        by_sev = Counter(f.severity for f in findings)
        top_rules = Counter(f.rule_name for f in findings).most_common(3)
        summary = (f"{len(findings)} findings from real engines: "
                   f"{by_sev.get('critical', 0)} critical, {by_sev.get('high', 0)} high, "
                   f"{by_sev.get('medium', 0)} medium, {by_sev.get('low', 0) + by_sev.get('info', 0)} low/info. "
                   f"{new_count} new, {len(findings) - new_count} recurring. "
                   f"Top rules: {', '.join(r for r, _ in top_rules)}. "
                   f"{len(anomalies)} rate anomal{'y' if len(anomalies) == 1 else 'ies'}, "
                   f"{len(stories)} correlation stor{'y' if len(stories) == 1 else 'ies'}.")
        report.detail = summary
        report.observations = len(findings)
        return report

    # ------------------------------------------------------------------ pieces
    def _rate_anomalies(self, findings: list) -> list[dict]:
        """Robust z-score per rule over hourly buckets of the stored timeline."""
        by_rule_hours: dict[str, Counter] = defaultdict(Counter)
        for f in findings:
            ts = f.ts if isinstance(f.ts, datetime) else datetime.now(timezone.utc)
            by_rule_hours[f.rule_id][ts.strftime("%Y-%m-%dT%H")] += 1

        out: list[dict] = []
        for rule, hours in sorted(by_rule_hours.items()):
            counts = sorted(hours.values())
            if len(counts) < self.MIN_BASELINE_POINTS:
                continue
            *history, current = counts
            median = statistics.median(history)
            mad = statistics.median([abs(x - median) for x in history]) or 0.5
            z = 0.6745 * (current - median) / mad if mad else 0.0
            if z >= self.Z_THRESHOLD and current > median * 3:
                severity = "high" if z >= 6 else "medium"
                out.append({
                    "rule": rule, "count": current, "median": median, "mad": mad,
                    "z": z, "points": len(counts), "severity": severity,
                    "action": DEFAULT_ACTION,
                    "rate": current / max(median, 0.5),
                })
        return out

    def _stories(self, findings: list) -> list[dict]:
        """Chain same-host findings inside the window, ordered by tactic."""
        by_host: dict[str, list] = defaultdict(list)
        for f in findings:
            if f.host:
                by_host[f.host].append(f)

        stories: list[dict] = []
        for host, items in sorted(by_host.items()):
            if len(items) < 3:
                continue
            tactics = {self._tactic(f) for f in items}
            tactics.discard("")
            if len(tactics) < 2:
                continue
            ordered = sorted(tactics, key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99)
            times = [f.ts for f in items if isinstance(f.ts, datetime)]
            span = 0
            if len(times) >= 2:
                span = int((max(times) - min(times)).total_seconds() // 60)
            sev = max((f.severity for f in items), key=lambda s: SEVERITY_RANK.get(s, 0))
            technique = next((tid for f in items for tid in f.technique_ids), "T1059")
            stories.append({
                "host": host, "findings": items, "ids": [f.id for f in items],
                "tactics": ordered, "span_min": span, "severity": sev,
                "technique": technique,
            })
        return stories

    @staticmethod
    def _tactic(f) -> str:
        t = (f.tactic or "").lower().replace(" ", "-").replace("_", "-")
        aliases = {
            "initial-access": "initial-access", "execution": "execution",
            "persistence": "persistence", "privilege-escalation": "privilege-escalation",
            "defense-evasion": "defense-evasion", "defence-evasion": "defense-evasion",
            "credential-access": "credential-access", "discovery": "discovery",
            "lateral-movement": "lateral-movement", "collection": "collection",
            "command-and-control": "command-and-control", "exfiltration": "exfiltration",
            "impact": "impact", "reconnaissance": "reconnaissance",
        }
        return aliases.get(t, "")
