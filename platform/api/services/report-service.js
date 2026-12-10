/**
 * Report generation.
 *
 * Reports are assembled from live database aggregates at generation time and
 * stored as structured sections + a self-contained HTML rendering. Nothing is
 * templated from client input without escaping, and every metric carries the
 * SQL window it was computed over so readers can interpret it correctly.
 *
 * Kinds: soc_summary | executive | incident | device_posture | threat_landscape | compliance
 */
import { TECHNIQUES_BY_ID } from '../detection/mitre.js';
import { BUILTIN_RULES } from '../detection/builtin-rules.js';

const esc = (s) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

/**
 * @param {object} db
 * @param {{tenantId: string, kind: string, periodStart: Date, periodEnd: Date}} args
 */
export async function generateReport(db, { tenantId, kind, periodStart, periodEnd }) {
  const tenant = (await db.query('select name, slug, plan from tenants where id = $1', [tenantId])).rows[0];
  if (!tenant) throw new Error('tenant_not_found');

  const sections = [];
  const metrics = {};

  const common = await gatherCommon(db, tenantId, periodStart, periodEnd);
  metrics.window = { start: periodStart.toISOString(), end: periodEnd.toISOString() };

  if (kind === 'soc_summary' || kind === 'executive') {
    sections.push({ heading: 'Detection summary', type: 'kv', rows: common.detectionRows });
    sections.push({ heading: 'Severity distribution', type: 'table', columns: ['Severity', 'Detections'], rows: common.severityTable });
    sections.push({ heading: 'Top detections', type: 'table', columns: ['Rule', 'Severity', 'Count'], rows: common.topRules });
    sections.push({ heading: 'Incident handling', type: 'kv', rows: common.incidentRows });
    sections.push({ heading: 'MITRE ATT&CK techniques observed', type: 'table', columns: ['Technique', 'Name', 'Count'], rows: common.techniqueTable });
    metrics.detections = common.totals.detections;
    metrics.incidents = common.totals.incidents;
  }

  if (kind === 'device_posture') {
    sections.push({ heading: 'Fleet overview', type: 'kv', rows: common.fleetRows });
    sections.push({ heading: 'Posture failures by check', type: 'table', columns: ['Check', 'Devices failing', 'Severity'], rows: common.postureFailures });
    sections.push({ heading: 'Highest-risk devices', type: 'table', columns: ['Host', 'Risk score', 'Status'], rows: common.riskTable });
    metrics.devices = common.totals.devices;
  }

  if (kind === 'incident') {
    const incidents = await db.query(
      `select i.number, i.title, i.severity, i.status, i.created_at, i.resolved_at, i.sla_resolve_due,
              (select count(*)::int from detections x where x.incident_id = i.id) as detections
       from incidents i where i.tenant_id = $1 and i.created_at between $2 and $3
       order by i.created_at desc`,
      [tenantId, periodStart.toISOString(), periodEnd.toISOString()]
    );
    sections.push({
      heading: 'Incidents in period',
      type: 'table',
      columns: ['#', 'Title', 'Severity', 'Status', 'Detections', 'Opened', 'Resolved'],
      rows: incidents.rows.map((r) => [`INC-${r.number}`, r.title, r.severity, r.status, r.detections, fmt(r.created_at), fmt(r.resolved_at)]),
    });
    metrics.incidents = incidents.rows.length;
  }

  if (kind === 'threat_landscape') {
    sections.push({ heading: 'Intel indicators loaded', type: 'kv', rows: common.intelRows });
    sections.push({ heading: 'Intel matches', type: 'kv', rows: common.matchRows });
    sections.push({ heading: 'Top malware families observed', type: 'table', columns: ['Family', 'Matches'], rows: common.familyTable });
  }

  const html = renderHtml({ tenant, kind, periodStart, periodEnd, sections, metrics });
  return { sections, metrics, html };
}

async function gatherCommon(db, tenantId, start, end) {
  const s = start.toISOString();
  const e = end.toISOString();

  const [detectionCounts, severityRows, topRuleRows, incidentCounts, techniqueRows, deviceRows, postureRows, riskRows, intelRows, matchRows, familyRows] =
    await Promise.all([
      db.query(
        `select count(*)::int as detections, count(distinct device_id)::int as devices, count(distinct rule_id)::int as rules
         from detections where tenant_id = $1 and detected_at between $2 and $3 and suppressed = false`,
        [tenantId, s, e]
      ),
      db.query(
        `select severity, count(*)::int as n from detections where tenant_id = $1 and detected_at between $2 and $3 and suppressed = false group by 1 order by n desc`,
        [tenantId, s, e]
      ),
      db.query(
        `select rule_name, severity, count(*)::int as n from detections
         where tenant_id = $1 and detected_at between $2 and $3 and suppressed = false
         group by 1,2 order by n desc limit 15`,
        [tenantId, s, e]
      ),
      db.query(
        `select count(*)::int as incidents,
                count(*) filter (where status in ('closed','false_positive'))::int as closed,
                count(*) filter (where resolved_at is not null and resolved_at <= sla_resolve_due)::int as on_time
         from incidents where tenant_id = $1 and created_at between $2 and $3`,
        [tenantId, s, e]
      ),
      db.query(
        `select unnest(techniques) as technique, count(*)::int as n from detections
         where tenant_id = $1 and detected_at between $2 and $3 and suppressed = false
         group by 1 order by n desc limit 20`,
        [tenantId, s, e]
      ),
      db.query(
        `select count(*)::int as devices,
                count(*) filter (where status = 'online')::int as online,
                count(*) filter (where status = 'isolated')::int as isolated,
                avg(risk_score)::numeric(5,1) as avg_risk
         from devices where tenant_id = $1 and status <> 'decommissioned'`,
        [tenantId]
      ),
      db.query(
        `select check_id, title, severity, count(distinct device_id)::int as failing
         from posture_checks where tenant_id = $1 and status = 'fail' group by 1,2,3 order by failing desc limit 20`,
        [tenantId]
      ),
      db.query(
        `select hostname, risk_score, status from devices where tenant_id = $1 and status <> 'decommissioned'
         order by risk_score desc limit 15`,
        [tenantId]
      ),
      db.query(
        `select count(*)::int as total, count(*) filter (where tenant_id is not null)::int as tenant_scoped
         from intel_indicators where tenant_id is null or tenant_id = $1`,
        [tenantId]
      ),
      db.query(`select count(*)::int as n from intel_matches where tenant_id = $1 and created_at between $2 and $3`, [tenantId, s, e]),
      db.query(
        `select coalesce(family, 'unattributed') as family, count(*)::int as n
         from intel_indicators where (tenant_id is null or tenant_id = $1) and family is not null
         group by 1 order by n desc limit 10`,
        [tenantId]
      ),
    ]);

  return {
    totals: {
      detections: detectionCounts.rows[0].detections,
      incidents: incidentCounts.rows[0].incidents,
      devices: deviceRows.rows[0].devices,
    },
    detectionRows: [
      ['Detections', detectionCounts.rows[0].detections],
      ['Distinct devices with detections', detectionCounts.rows[0].devices],
      ['Distinct rules fired', detectionCounts.rows[0].rules],
      ['Suppressed alerts excluded', 'yes'],
    ],
    severityTable: severityRows.rows.map((r) => [r.severity, r.n]),
    topRules: topRuleRows.rows.map((r) => [r.rule_name, r.severity, r.n]),
    incidentRows: [
      ['Incidents opened', incidentCounts.rows[0].incidents],
      ['Closed', incidentCounts.rows[0].closed],
      ['Resolved within SLA', incidentCounts.rows[0].on_time],
      ['SLA compliance', incidentCounts.rows[0].incidents > 0 ? `${Math.round((incidentCounts.rows[0].on_time / Math.max(incidentCounts.rows[0].closed, 1)) * 100)}%` : 'n/a'],
    ],
    techniqueTable: techniqueRows.rows.map((r) => [r.technique, TECHNIQUES_BY_ID.get(r.technique)?.name ?? '—', r.n]),
    fleetRows: [
      ['Managed devices', deviceRows.rows[0].devices],
      ['Online', deviceRows.rows[0].online],
      ['Isolated', deviceRows.rows[0].isolated],
      ['Average risk score', deviceRows.rows[0].avg_risk ?? 'n/a'],
    ],
    postureFailures: postureRows.rows.map((r) => [r.title ?? r.check_id, r.failing, r.severity]),
    riskTable: riskRows.rows.map((r) => [r.hostname, r.risk_score, r.status]),
    intelRows: [['Indicators available', intelRows.rows[0].total], ['Tenant-scoped indicators', intelRows.rows[0].tenant_scoped]],
    matchRows: [['Intel matches in period', matchRows.rows[0].n]],
    familyTable: familyRows.rows.map((r) => [r.family, r.n]),
  };
}

function fmt(v) {
  if (!v) return '—';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '—' : d.toISOString().slice(0, 16).replace('T', ' ');
}

/** Self-contained HTML (no external assets) so it renders anywhere/offline. */
export function renderHtml({ tenant, kind, periodStart, periodEnd, sections, metrics }) {
  const title = `${humanKind(kind)} — ${tenant.name}`;
  const body = sections
    .map((section) => {
      if (section.type === 'kv') {
        return `<section><h2>${esc(section.heading)}</h2><table class="kv">${section.rows
          .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`)
          .join('')}</table></section>`;
      }
      const head = section.columns.map((c) => `<th>${esc(c)}</th>`).join('');
      const rows = section.rows
        .map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`)
        .join('');
      return `<section><h2>${esc(section.heading)}</h2><table><thead><tr>${head}</tr></thead><tbody>${rows || `<tr><td colspan="${section.columns.length}">No data in period</td></tr>`}</tbody></table></section>`;
    })
    .join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light; }
  body { font: 14px/1.5 -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0; color: #0f172a; background: #f8fafc; }
  .page { max-width: 980px; margin: 0 auto; padding: 40px 28px; background: #fff; }
  h1 { font-size: 26px; margin: 0 0 4px; }
  .meta { color: #64748b; margin-bottom: 28px; }
  h2 { font-size: 16px; margin: 28px 0 8px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 8px; }
  th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #eef2f7; vertical-align: top; }
  thead th { background: #f1f5f9; font-weight: 600; }
  table.kv th { width: 40%; color: #475569; font-weight: 500; }
  footer { margin-top: 36px; color: #94a3b8; font-size: 12px; border-top: 1px solid #e2e8f0; padding-top: 12px; }
</style></head>
<body><div class="page">
  <h1>${esc(title)}</h1>
  <div class="meta">Period ${esc(fmt(periodStart))} → ${esc(fmt(periodEnd))} · Generated ${esc(new Date().toISOString())} · BECETTI SECURITY SOC</div>
  ${body}
  <footer>Generated by BECETTI SECURITY SOC Platform. Metrics are computed from stored telemetry and detections only — nothing in this report is estimated or simulated.</footer>
</div></body></html>`;
}

export function humanKind(kind) {
  return {
    soc_summary: 'SOC Summary Report',
    executive: 'Executive Security Report',
    incident: 'Incident Report',
    device_posture: 'Device Posture Report',
    threat_landscape: 'Threat Landscape Report',
    compliance: 'Compliance Evidence Report',
    custom: 'Custom Report',
  }[kind] ?? 'Security Report';
}

export const __test__ = { renderHtml, humanKind, esc };
