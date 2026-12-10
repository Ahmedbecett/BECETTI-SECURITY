/**
 * Dashboard aggregates — one round-trip that assembles the SOC overview:
 * posture, risk, detection funnel, incident load, top techniques and coverage.
 *
 * Results are deterministic and cheap: every query is indexed and every window
 * is bounded. The dashboard never scans raw telemetry unbounded.
 */
import { handler } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { TECHNIQUES, TACTICS, TECHNIQUES_BY_ID } from '../detection/mitre.js';

export default async function dashboardRoutes(app) {
  const { db } = app.deps;

  app.get('/overview', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const hours = Math.min(Math.max(Number(request.query.hours) || 24, 1), 24 * 30);

    const [devices, detections24, openIncidents, topTechniques, recentCritical, agents, posture] = await Promise.all([
      db.query(
        `select status, count(*)::int as n from devices where tenant_id = $1 and status <> 'decommissioned' group by 1`,
        [p.tenantId]
      ),
      db.query(
        `select severity, count(*)::int as n from detections
         where tenant_id = $1 and suppressed = false and detected_at >= now() - ($2::int * interval '1 hour')
         group by 1`,
        [p.tenantId, hours]
      ),
      db.query(
        `select severity, status, count(*)::int as n from incidents
         where tenant_id = $1 and status not in ('closed','false_positive') group by 1,2`,
        [p.tenantId]
      ),
      db.query(
        `select unnest(techniques) as technique, count(*)::int as n from detections
         where tenant_id = $1 and suppressed = false and detected_at >= now() - ($2::int * interval '1 hour')
         group by 1 order by n desc limit 15`,
        [p.tenantId, hours]
      ),
      db.query(
        `select x.id, x.rule_name, x.severity, x.detected_at, d.hostname
         from detections x join devices d on d.id = x.device_id
         where x.tenant_id = $1 and x.suppressed = false and x.severity in ('high','critical')
         order by x.detected_at desc limit 10`,
        [p.tenantId]
      ),
      db.query(
        `select count(*) filter (where last_seen_at > now() - interval '15 minutes')::int as online,
                count(*) filter (where last_seen_at <= now() - interval '15 minutes' or last_seen_at is null)::int as stale,
                avg(risk_score)::numeric(5,1) as avg_risk
         from devices where tenant_id = $1 and status <> 'decommissioned'`,
        [p.tenantId]
      ),
      db.query(
        `select avg(posture_score)::numeric(5,1) as avg_posture, min(posture_score)::int as min_posture
         from devices where tenant_id = $1 and status <> 'decommissioned'`,
        [p.tenantId]
      ),
    ]);

    const deviceStatus = Object.fromEntries(devices.rows.map((r) => [r.status, r.n]));
    const detectionSeverity = Object.fromEntries(detections24.rows.map((r) => [r.severity, r.n]));
    const techniqueRows = topTechniques.rows.map((r) => {
      const meta = TECHNIQUES_BY_ID.get(r.technique);
      return { id: r.technique, name: meta?.name ?? 'Unknown', tactic: meta?.tactic ?? null, count: r.n };
    });

    return {
      windowHours: hours,
      generatedAt: new Date().toISOString(),
      devices: {
        total: Object.values(deviceStatus).reduce((a, b) => a + b, 0),
        byStatus: deviceStatus,
        online: agents.rows[0].online,
        stale: agents.rows[0].stale,
        avgRiskScore: agents.rows[0].avg_risk ? Number(agents.rows[0].avg_risk) : null,
      },
      posture: {
        avgScore: posture.rows[0].avg_posture ? Number(posture.rows[0].avg_posture) : null,
        minScore: posture.rows[0].min_posture,
      },
      detections: {
        window: detectionSeverity,
        total: Object.values(detectionSeverity).reduce((a, b) => a + b, 0),
        recentHighSeverity: recentCritical.rows.map((r) => ({
          id: r.id, ruleName: r.rule_name, severity: r.severity, detectedAt: r.detected_at, hostname: r.hostname,
        })),
      },
      incidents: {
        open: openIncidents.rows.reduce((a, r) => a + r.n, 0),
        bySeverity: group(openIncidents.rows, 'severity'),
        byStatus: group(openIncidents.rows, 'status'),
      },
      topTechniques: techniqueRows,
      mitre: { catalogSize: TECHNIQUES.length, tactics: TACTICS.length },
    };
  }));

  /**
   * MITRE coverage matrix computed from what actually fired in this tenant plus
   * the rules that are enabled — never an invented score.
   */
  app.get('/coverage', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const days = Math.min(Math.max(Number(request.query.days) || 30, 1), 365);

    const fired = await db.query(
      `select unnest(techniques) as technique, count(*)::int as n from detections
       where tenant_id = $1 and detected_at >= now() - ($2::int * interval '1 day') group by 1`,
      [p.tenantId, days]
    );
    const firedMap = new Map(fired.rows.map((r) => [r.technique, r.n]));

    const enabledRules = await db.query(
      `select rule_id from detection_rules where tenant_id = $1 and enabled`,
      [p.tenantId]
    );
    const disabledIds = new Set((await db.query(
      `select rule_id from detection_rules where tenant_id = $1 and enabled = false`,
      [p.tenantId]
    )).rows.map((r) => r.rule_id));

    const { BUILTIN_RULES } = await import('../detection/builtin-rules.js');
    const coveredByRules = new Map();
    for (const rule of BUILTIN_RULES) {
      if (disabledIds.has(rule.id)) continue;
      for (const t of rule.techniques) coveredByRules.set(t, (coveredByRules.get(t) ?? 0) + 1);
    }

    const techniques = TECHNIQUES.map((t) => ({
      id: t.id,
      name: t.name,
      tactic: t.tactic,
      rulesCovering: coveredByRules.get(t.id) ?? 0,
      detections: firedMap.get(t.id) ?? 0,
      status: (firedMap.get(t.id) ?? 0) > 0 ? 'detected' : (coveredByRules.get(t.id) ?? 0) > 0 ? 'covered' : 'gap',
    }));

    const tactics = TACTICS.map((tac) => {
      const inTactic = techniques.filter((t) => t.tactic === tac.id);
      const covered = inTactic.filter((t) => t.status !== 'gap').length;
      return {
        id: tac.id,
        name: tac.name,
        techniques: inTactic.length,
        covered,
        detected: inTactic.filter((t) => t.status === 'detected').length,
        coveragePct: inTactic.length > 0 ? Math.round((covered / inTactic.length) * 100) : 0,
      };
    });

    const totalCovered = techniques.filter((t) => t.status !== 'gap').length;
    return {
      days,
      summary: {
        techniques: techniques.length,
        covered: totalCovered,
        gaps: techniques.length - totalCovered,
        coveragePct: Math.round((totalCovered / techniques.length) * 100),
        enabledRuleOverrides: enabledRules.rows.length,
      },
      tactics,
      techniques,
    };
  }));
}

function group(rows, key) {
  const out = {};
  for (const r of rows) out[r[key]] = (out[r[key]] ?? 0) + r.n;
  return out;
}
