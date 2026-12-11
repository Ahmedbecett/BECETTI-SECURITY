/**
 * SOC command-centre aggregates — the data layer for the enterprise SOC
 * dashboards (main KPI row, hosts, activity, identity, cloud, vulnerabilities,
 * severity analytics, servers, detection catalogue and the network centre).
 *
 * Ground rules (the product's integrity contract):
 *  - Every number is a real SQL aggregate over recorded rows. An empty tenant
 *    shows zeros, never invented activity.
 *  - Modules whose backing integration is not connected (cloud posture, CVE
 *    scanning beyond the patch catalogue, security-awareness campaigns) report
 *    their connection status honestly instead of fabricating findings.
 *  - Labels taken from the reference dashboards ("CrowdScore", "EPxRT", "EIC")
 *    are preserved verbatim; their computation is documented in `definitions`.
 */
import { handler } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';

const DAY = 24 * 3600 * 1000;

export default async function socRoutes(app) {
  const { db, config } = app.deps;

  /** Window bounds helper: returns [from, previousFrom] as Dates. */
  const windowFrom = (days) => {
    const d = Math.min(Math.max(Number(days) || 30, 1), 365);
    return [new Date(Date.now() - d * DAY), new Date(Date.now() - 2 * d * DAY), d];
  };

  /**
   * Engine-host connection status (the real analysis engines: Defender, YARA,
   * ClamAV, Event Log, Sysmon, Sigma, OSQuery, Zeek). Honest states:
   * connected / disconnected / not-configured.
   */
  app.get('/status', handler(async (request) => {
    requirePermission(request.principal, 'tenant:read');
    const base = (config.socEngineUrl ?? '').replace(/\/$/, '');
    if (!base) {
      return {
        engineHost: { state: 'not-configured', detail: 'SOC_ENGINE_URL is not set for this deployment.' },
        rules: { builtin: (await import('../detection/builtin-rules.js')).BUILTIN_RULES.length, custom: 0 },
      };
    }
    try {
      const res = await fetch(`${base}/api/engines`, { signal: AbortSignal.timeout(4000) });
      const engines = res.ok ? await res.json() : null;
      return {
        engineHost: { state: res.ok ? 'connected' : 'error', url: base, engines: engines?.engines ?? engines ?? [] },
        rules: { builtin: (await import('../detection/builtin-rules.js')).BUILTIN_RULES.length, custom: 0 },
      };
    } catch (err) {
      return {
        engineHost: { state: 'disconnected', url: base, detail: String(err?.message ?? err) },
        rules: { builtin: (await import('../detection/builtin-rules.js')).BUILTIN_RULES.length, custom: 0 },
      };
    }
  }));

  /**
   * The six KPI cards of the main SOC dashboard (PART 1). Each carries its
   * current value, today's count, the previous-window comparison and the
   * windowed history series used for the sparkline.
   */
  app.get('/kpis', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const [from, prevFrom, days] = windowFrom(request.query.days);

    const q = (sql, params) => db.query(sql, params);

    const [
      detNow, detPrev, detToday, detDaily,
      prevActions, prevActionsPrev, prevDaily,
      huntsNow, huntsPrev, leadsNow, leadsPrev,
      incNow, incPrev, incOpen, incClosed,
      remNow, remPrev, remDaily,
      posture, sevWeights,
    ] = await Promise.all([
      q(`select count(*)::int as n from detections where tenant_id=$1 and detected_at >= $2`, [p.tenantId, from]),
      q(`select count(*)::int as n from detections where tenant_id=$1 and detected_at >= $2 and detected_at < $3`, [p.tenantId, prevFrom, from]),
      q(`select count(*)::int as n from detections where tenant_id=$1 and detected_at >= now() - interval '1 day'`, [p.tenantId]),
      q(`select date_trunc('day', detected_at) as b, count(*)::int as n from detections where tenant_id=$1 and detected_at >= $2 group by 1 order by 1`, [p.tenantId, from]),
      q(`select count(*)::int as n from response_actions where tenant_id=$1 and created_at >= $2 and action_type in ('isolate','kill_process','quarantine_file','block_ip')`, [p.tenantId, from]),
      q(`select count(*)::int as n from response_actions where tenant_id=$1 and created_at >= $2 and created_at < $3 and action_type in ('isolate','kill_process','quarantine_file','block_ip')`, [p.tenantId, prevFrom, from]),
      q(`select date_trunc('day', created_at) as b, count(*)::int as n from response_actions where tenant_id=$1 and created_at >= $2 and action_type in ('isolate','kill_process','quarantine_file','block_ip') group by 1 order by 1`, [p.tenantId, from]),
      q(`select count(*)::int as n from saved_hunts where tenant_id=$1 and created_at >= $2`, [p.tenantId, from]),
      q(`select count(*)::int as n from saved_hunts where tenant_id=$1 and created_at >= $2 and created_at < $3`, [p.tenantId, prevFrom, from]),
      q(`select count(*)::int as n from xdr_correlations where tenant_id=$1 and created_at >= $2`, [p.tenantId, from]).catch(() => ({ rows: [{ n: 0 }] })),
      q(`select count(*)::int as n from xdr_correlations where tenant_id=$1 and created_at >= $2 and created_at < $3`, [p.tenantId, prevFrom, from]).catch(() => ({ rows: [{ n: 0 }] })),
      q(`select count(*)::int as n from incidents where tenant_id=$1 and created_at >= $2`, [p.tenantId, from]),
      q(`select count(*)::int as n from incidents where tenant_id=$1 and created_at >= $2 and created_at < $3`, [p.tenantId, prevFrom, from]),
      q(`select count(*)::int as n from incidents where tenant_id=$1 and status in ('open','triaged','investigating')`, [p.tenantId]),
      q(`select count(*)::int as n from incidents where tenant_id=$1 and status in ('contained','eradicated','recovered','closed')`, [p.tenantId]),
      q(`select count(*)::int as n from response_actions where tenant_id=$1 and created_at >= $2 and status = 'completed'`, [p.tenantId, from]),
      q(`select count(*)::int as n from response_actions where tenant_id=$1 and created_at >= $2 and created_at < $3 and status = 'completed'`, [p.tenantId, prevFrom, from]),
      q(`select date_trunc('day', created_at) as b, count(*)::int as n from response_actions where tenant_id=$1 and created_at >= $2 and status='completed' group by 1 order by 1`, [p.tenantId, from]),
      q(`select coalesce(avg(posture_score), 0)::numeric(5,1) as posture, coalesce(avg(risk_score), 0)::numeric(5,1) as risk from devices where tenant_id=$1 and status <> 'decommissioned'`, [p.tenantId]),
      q(`select severity, count(*)::int as n from detections where tenant_id=$1 and detected_at >= $2 group by 1`, [p.tenantId, from]),
    ]);

    // CrowdScore (label preserved from the reference dashboard): a 0–100
    // health index where 100 = no open risk. Computed from real severity
    // pressure and fleet posture; the formula is published in `definitions`.
    const weights = { critical: 12, high: 7, medium: 3, low: 1, info: 0 };
    let pressure = 0;
    for (const r of sevWeights.rows) pressure += (weights[r.severity] ?? 0) * r.n;
    const postureAvg = Number(posture.rows[0].posture ?? 0);
    const crowdScore = Math.max(0, Math.min(100, Math.round(100 - Math.min(60, pressure) - (100 - postureAvg) * 0.4)));

    const series = (rowsOrResult) => (rowsOrResult?.rows ?? rowsOrResult ?? [])
      .map((r) => ({ bucket: r.b ?? r.bucket, count: r.n ?? r.count }));
    const card = (id, total, today, prev, history, extra = {}) => ({
      id, total, today, previousWindow: prev,
      trendPct: prev > 0 ? Math.round(((total - prev) / prev) * 100) : (total > 0 ? 100 : 0),
      history: series(history.rows), ...extra,
    });

    return {
      window: { days, from, previousFrom: prevFrom },
      cards: {
        newDetections: card('newDetections', detNow.rows[0].n, detToday.rows[0].n, detPrev.rows[0].n, detDaily),
        preventedAttacks: card('preventedAttacks', prevActions.rows[0].n, prevActions.rows[0].n, prevActionsPrev.rows[0].n, prevDaily),
        leadsGenerated: card('leadsGenerated', huntsNow.rows[0].n + leadsNow.rows[0].n, huntsNow.rows[0].n + leadsNow.rows[0].n, huntsPrev.rows[0].n + leadsPrev.rows[0].n, huntsNow.rows, {
          breakdown: { savedHunts: huntsNow.rows[0].n, correlations: leadsNow.rows[0].n },
        }),
        leadsInvestigated: card('leadsInvestigated', incNow.rows[0].n, incNow.rows[0].n, incPrev.rows[0].n, [], {
          breakdown: { pending: incOpen.rows[0].n, completed: incClosed.rows[0].n },
        }),
        remediated: card('remediated', remNow.rows[0].n, remNow.rows[0].n, remPrev.rows[0].n, remDaily),
        crowdScore: card('crowdScore', crowdScore, crowdScore, crowdScore, [], {
          scale: '0-100',
          riskLevel: crowdScore >= 80 ? 'low' : crowdScore >= 55 ? 'medium' : 'high',
        }),
      },
      definitions: {
        crowdScore: 'Label preserved from the reference dashboard. 100 minus severity pressure (critical 12, high 7, medium 3, low 1 per open-window detection) minus 40% of the fleet posture gap, clamped to 0–100. Real inputs only.',
        preventedAttacks: "response_actions of type isolate, kill_process, quarantine_file or block_ip recorded in the window — actions the platform actually took.",
        leadsGenerated: 'saved_hunts (analyst hypotheses) + xdr_correlations (cross-source investigation leads) created in the window.',
        leadsInvestigated: 'incidents opened in the window, split into pending (open/triaged/investigating) and completed.',
        remediated: "response_actions with status=completed in the window.",
      },
    };
  }));

  /** One round-trip bundle of the image-1 analytic panels (PARTS 2–10). */
  app.get('/panels', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const [from, , days] = windowFrom(request.query.days);
    const q = (sql, params) => db.query(sql, params);

    const [
      hostPlatforms, hostStatus, hostRisk,
      activity, detToday,
      sevDist, sevDaily,
      byName, byNameTotal,
      serverSev, serverTotal,
      identity, identityTopIps,
      vulns, vulnDeploy,
      cloudRows,
      traffic,
    ] = await Promise.all([
      // ── PART 2: hosts ──
      q(`select coalesce(nullif(split_part(os_version, ' ', 1), ''), platform) as os, platform, count(*)::int as n
         from devices where tenant_id=$1 and status <> 'decommissioned' group by 1,2 order by n desc`, [p.tenantId]),
      q(`select status, count(*)::int as n from devices where tenant_id=$1 and status <> 'decommissioned' group by 1`, [p.tenantId]),
      q(`select case when risk_score >= 70 then 'high' when risk_score >= 40 then 'medium' else 'low' end as class, count(*)::int as n
         from devices where tenant_id=$1 and status <> 'decommissioned' group by 1`, [p.tenantId]),
      // ── PART 3: activity by OS ──
      q(`select date_trunc('day', x.detected_at) as b, coalesce(d.platform, 'unknown') as os, count(*)::int as n
         from detections x left join devices d on d.id = x.device_id
         where x.tenant_id=$1 and x.detected_at >= $2 group by 1,2 order by 1`, [p.tenantId, from]),
      q(`select count(*)::int as n from detections where tenant_id=$1 and detected_at >= now() - interval '1 day'`, [p.tenantId]),
      // ── PART 8: severity distribution ──
      q(`select severity, count(*)::int as n from detections where tenant_id=$1 and detected_at >= $2 group by 1`, [p.tenantId, from]),
      q(`select date_trunc('day', detected_at) as b, severity, count(*)::int as n
         from detections where tenant_id=$1 and detected_at >= $2 group by 1,2 order by 1`, [p.tenantId, from]),
      // ── PART 10: detections by name ──
      q(`select rule_name, severity, category, count(*)::int as n, min(detected_at) as first_seen, max(detected_at) as last_seen
         from detections where tenant_id=$1 and detected_at >= $2
         group by 1,2,3 order by n desc limit 50`, [p.tenantId, from]),
      q(`select count(*)::int as n from detections where tenant_id=$1 and detected_at >= $2`, [p.tenantId, from]),
      // ── PART 9: server detections ──
      q(`select x.severity, count(*)::int as n
         from detections x join devices d on d.id = x.device_id
         where x.tenant_id=$1 and x.detected_at >= $2
           and (d.os_version ilike '%server%' or d.group_name ilike '%server%')
         group by 1`, [p.tenantId, from]),
      q(`select count(*)::int as n from detections x join devices d on d.id = x.device_id
         where x.tenant_id=$1 and x.detected_at >= $2
           and (d.os_version ilike '%server%' or d.group_name ilike '%server%')`, [p.tenantId, from]),
      // ── PART 5: identity (real auth trail from the audit log) ──
      q(`select action, count(*)::int as n, max(created_at) as last_seen
         from audit_log where tenant_id=$1 and created_at >= $2
           and (action ilike '%login%' or action ilike '%auth%' or action ilike '%password%'
                or action ilike '%mfa%' or action ilike '%session%' or action ilike '%email%'
                or action ilike '%role%' or action ilike '%member%' or action ilike '%invite%'
                or action ilike '%api_key%' or action ilike '%token%')
         group by 1 order by n desc limit 30`, [p.tenantId, from]),
      q(`select ip_address, count(*)::int as n, count(distinct actor_id)::int as actors
         from audit_log where tenant_id=$1 and created_at >= $2 and ip_address is not null
         group by 1 order by n desc limit 15`, [p.tenantId, from]),
      // ── PART 7: vulnerabilities (real CVE patch catalogue) ──
      q(`select severity, count(*)::int as n, count(cves)::int as with_cve
         from patch_catalog group by 1`, []),
      q(`select state, count(*)::int as n from patch_deployments where tenant_id=$1 group by 1`, [p.tenantId]),
      // ── PART 6: cloud (honest status — inventory from asset_context is real) ──
      q(`select a.criticality, a.data_classification, count(*)::int as n
         from asset_context a where a.tenant_id=$1 group by 1,2 order by n desc limit 20`, [p.tenantId]),
      // ── PART 11.1: traffic (real telemetry volume by type) ──
      q(`select date_trunc('day', occurred_at) as b, event_type, count(*)::int as n
         from telemetry_events where tenant_id=$1 and occurred_at >= $2
         group by 1,2 order by 1 limit 500`, [p.tenantId, from]),
    ]);

    const sevMap = (rows) => Object.fromEntries(rows.map((r) => [r.severity, r.n]));
    return {
      window: { days, from },
      hosts: {
        total: hostPlatforms.rows.reduce((a, r) => a + r.n, 0),
        byPlatform: hostPlatforms.rows,
        byStatus: Object.fromEntries(hostStatus.rows.map((r) => [r.status, r.n])),
        byRisk: Object.fromEntries(hostRisk.rows.map((r) => [r.class, r.n])),
      },
      activity: {
        today: detToday.rows[0].n,
        byOsByDay: activity.rows.map((r) => ({ bucket: r.b, os: r.os, count: r.n })),
      },
      severity: {
        distribution: sevMap(sevDist.rows),
        byDay: sevDaily.rows.map((r) => ({ bucket: r.b, severity: r.severity, count: r.n })),
      },
      byName: {
        total: byNameTotal.rows[0].n,
        rows: byName.rows.map((r) => ({
          name: r.rule_name, severity: r.severity, category: r.category,
          events: r.n, firstSeen: r.first_seen, lastSeen: r.last_seen,
        })),
      },
      servers: {
        total: serverTotal.rows[0].n,
        distribution: sevMap(serverSev.rows),
      },
      identity: {
        events: identity.rows.map((r) => ({ action: r.action, count: r.n, lastSeen: r.last_seen })),
        total: identity.rows.reduce((a, r) => a + r.n, 0),
        topIps: identityTopIps.rows,
        note: 'Identity analytics are computed from the platform audit trail (sign-ins, MFA, session and account changes). Connecting an IdP (SAML/SSO) enriches this feed.',
      },
      vulnerabilities: {
        catalogue: vulns.rows,
        total: vulns.rows.reduce((a, r) => a + r.n, 0),
        deployments: Object.fromEntries(vulnDeploy.rows.map((r) => [r.state, r.n])),
        source: 'patch_catalog (real CVE identifiers from vendor advisories)',
      },
      cloud: {
        assets: cloudRows.rows,
        connection: {
          state: 'inventory-only',
          detail: 'Cloud misconfiguration scanning requires a cloud connector (AWS/Azure/GCP read-only role). Asset context and classification below are real; misconfiguration findings appear once a connector is configured.',
        },
      },
      traffic: {
        byTypeByDay: traffic.rows.map((r) => ({ bucket: r.b, type: r.event_type, count: r.n })),
        awareness: {
          state: 'not-connected',
          detail: '“Link Clicked” / “Employee Compromised” series require a security-awareness campaign integration; no such integration is configured, so no numbers are shown.',
        },
      },
    };
  }));

  /**
   * Detail rows for one panel's independent dashboard: windowed rows with the
   * exact columns the panel's table needs, for search/filter/export clients.
   */
  app.get('/panels/:panel', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const { panel } = request.params;
    const [from, , days] = windowFrom(request.query.days);
    const q = (sql, params) => db.query(sql, params);
    const limit = Math.min(Math.max(Number(request.query.limit) || 200, 1), 1000);

    switch (panel) {
      case 'hosts': {
        const rows = await q(
          `select d.hostname, d.platform, d.os_version, d.architecture, d.status, d.group_name,
                  d.risk_score, d.posture_score, d.last_seen_at,
                  (select count(*)::int from detections x where x.device_id = d.id and x.detected_at >= $2) as detections
           from devices d where d.tenant_id=$1 and d.status <> 'decommissioned'
           order by d.risk_score desc nulls last limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'detections': {
        const rows = await q(
          `select x.id, x.rule_name, x.severity, x.category, x.detected_at, x.event_type, x.techniques,
                  d.hostname, d.platform
           from detections x left join devices d on d.id = x.device_id
           where x.tenant_id=$1 and x.detected_at >= $2
           order by x.detected_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'identity': {
        const rows = await q(
          `select action, actor_type, actor_id, ip_address, user_agent, resource_type, resource_id, created_at
           from audit_log where tenant_id=$1 and created_at >= $2
             and (action ilike '%login%' or action ilike '%auth%' or action ilike '%password%'
                  or action ilike '%mfa%' or action ilike '%session%' or action ilike '%email%'
                  or action ilike '%role%' or action ilike '%member%' or action ilike '%invite%'
                  or action ilike '%api_key%' or action ilike '%token%')
           order by created_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'vulns': {
        const rows = await q(
          `select pc.identifier, pc.title, pc.severity, pc.platform, pc.cves, pc.released_at,
                  count(pd.id)::int as deployments,
                  count(pd.id) filter (where pd.state = 'installed')::int as installed
           from patch_catalog pc left join patch_deployments pd on pd.rollout_id in (
             select id from patch_rollouts where tenant_id = $1)
           group by 1,2,3,4,5,6 order by pc.released_at desc nulls last limit $2`, [p.tenantId, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'servers': {
        const rows = await q(
          `select d.hostname, d.os_version, d.group_name, d.status, d.risk_score, d.posture_score,
                  (select count(*)::int from detections x where x.device_id = d.id and x.detected_at >= $2) as detections
           from devices d where d.tenant_id=$1
             and (d.os_version ilike '%server%' or d.group_name ilike '%server%')
           order by d.risk_score desc nulls last limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'byName': {
        const rows = await q(
          `select rule_name, severity, category, count(*)::int as events,
                  min(detected_at) as first_seen, max(detected_at) as last_seen,
                  array_agg(distinct event_type) as event_types
           from detections where tenant_id=$1 and detected_at >= $2
           group by 1,2,3 order by events desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'devices': {
        const rows = await q(
          `select d.id, d.hostname, d.platform, d.status, d.risk_score, d.last_seen_at,
                  (select x.severity from detections x where x.device_id = d.id and x.detected_at >= $2 order by x.detected_at desc limit 1) as last_severity,
                  (select x.detected_at from detections x where x.device_id = d.id and x.detected_at >= $2 order by x.detected_at desc limit 1) as last_detection
           from devices d where d.tenant_id=$1 and d.status <> 'decommissioned'
           order by d.last_seen_at desc nulls last limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'remediation': {
        const rows = await q(
          `select action_type, status, device_id, dispatched_at, completed_at, error_message
           from response_actions where tenant_id=$1 and created_at >= $2
           order by created_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'connections': {
        const rows = await q(
          `select xe.id, xe.category, xe.severity, xe.source_ip, xe.hostname, xe.actor,
                  xe.target, xe.detail, xe.occurred_at
           from xdr_events xe where xe.tenant_id=$1 and xe.occurred_at >= $2
           order by xe.occurred_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'events': {
        const rows = await q(
          `select te.id, te.event_type, te.occurred_at, te.data
           from telemetry_events te where te.tenant_id=$1 and te.occurred_at >= $2
           order by te.occurred_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'audit': {
        const rows = await q(
          `select al.id, al.action, al.actor_type, al.actor_id, al.resource_type, al.resource_id,
                  al.ip_address, al.user_agent, al.created_at
           from audit_log al where al.tenant_id=$1 and al.created_at >= $2
           order by al.created_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'hunts': {
        const rows = await q(
          `select sh.id, sh.name, sh.description, sh.query, sh.created_at
           from saved_hunts sh where sh.tenant_id=$1 and sh.created_at >= $2
           order by sh.created_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'patches': {
        // patch_catalog is the shared CVE/EPxRT catalogue (no tenant column) —
        // like /catalog/recent it is read-only reference data for every tenant.
        const rows = await q(
          `select pc.id, pc.identifier, pc.title, pc.severity, pc.platform, pc.cves, pc.released_at
           from patch_catalog pc
           order by pc.released_at desc nulls last limit $1`, [limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      case 'access': {
        const rows = await q(
          `select zd.id, zd.decision, zd.reason, zd.posture, zd.source_ip, zd.decided_at,
                  zd.user_id, zd.device_id
           from ztna_decisions zd where zd.tenant_id=$1 and zd.decided_at >= $2
           order by zd.decided_at desc limit $3`, [p.tenantId, from, limit]);
        return { panel, window: { days, from }, rows: rows.rows };
      }
      default:
        return { panel, window: { days, from }, rows: [] };
    }
  }));

  /** Visible-network intelligence (PARTS 11.4–11.5): real endpoints + IOC cross-check. */
  app.get('/network/origins', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const [from, , days] = windowFrom(request.query.days ?? 30);
    const rows = await db.query(
      `select coalesce(data->'network'->'destination'->>'ip', data->>'remoteIp', data->'destination'->>'ip') as ip,
              count(*)::int as events, max(occurred_at) as last_seen
       from telemetry_events
       where tenant_id=$1 and occurred_at >= $2 and event_type ilike 'network%'
       group by 1 order by events desc limit 100`, [p.tenantId, from]);
    const iocs = await db.query(
      `select value_norm from intel_indicators where (tenant_id=$1 or tenant_id is null) and kind='ip' limit 1000`,
      [p.tenantId]).catch(() => ({ rows: [] }));
    const c2 = new Set(iocs.rows.map((r) => String(r.value_norm)));
    return {
      window: { days, from },
      origins: rows.rows.filter((r) => r.ip).map((r) => ({
        ip: r.ip, events: r.events, lastSeen: r.last_seen, c2Match: c2.has(String(r.ip)),
      })),
      note: 'Country attribution is provided by /dashboard/geo when a GEO_RESOLVER_URL is configured (estimated geolocation, not verified attacker location).',
    };
  }));

  /**
   * Engine analytics — one real metrics bundle per security domain (the 15
   * areas of the global-evolution plan). Every number is an aggregate of the
   * tenant's own tables; modules without a backing integration carry their
   * honest connection state instead of invented scores. Engine health comes
   * from the analysis-engine host when SOC_ENGINE_URL is configured.
   */
  app.get('/analytics', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const [from, , days] = windowFrom(request.query.days ?? 30);

    const [detCats, detSev, actions, incidents, patches, intel, audits,
      correlations, hunts, telemetry, members, devices] = await Promise.all([
      db.query(`select category, count(*)::int as n from detections
         where tenant_id=$1 and detected_at >= $2 group by 1 order by n desc limit 30`, [p.tenantId, from]),
      db.query(`select severity, count(*)::int as n from detections
         where tenant_id=$1 and detected_at >= $2 group by 1`, [p.tenantId, from]),
      db.query(`select action_type, status, count(*)::int as n from response_actions
         where tenant_id=$1 and created_at >= $2 group by 1, 2`, [p.tenantId, from]),
      db.query(`select status, severity, count(*)::int as n from incidents
         where tenant_id=$1 and created_at >= $2 group by 1, 2`, [p.tenantId, from]),
      db.query(`select severity, count(*)::int as n from patch_catalog group by 1`).catch(() => ({ rows: [] })),
      db.query(`select kind, count(*)::int as n from intel_indicators
         where (tenant_id=$1 or tenant_id is null) group by 1`, [p.tenantId]).catch(() => ({ rows: [] })),
      db.query(`select count(*)::int as n from audit_log where tenant_id=$1 and created_at >= $2`, [p.tenantId, from]),
      db.query(`select count(*)::int as n from xdr_correlations where tenant_id=$1 and created_at >= $2`, [p.tenantId, from])
        .catch(() => ({ rows: [{ n: 0 }] })),
      db.query(`select count(*)::int as n from saved_hunts where tenant_id=$1 and created_at >= $2`, [p.tenantId, from])
        .catch(() => ({ rows: [{ n: 0 }] })),
      db.query(`select count(*)::int as n from telemetry_events where tenant_id=$1 and occurred_at >= $2`, [p.tenantId, from]),
      db.query(`select count(*)::int as n from memberships where tenant_id=$1`, [p.tenantId]).catch(() => ({ rows: [{ n: 0 }] })),
      db.query(`select count(*)::int as n from devices where tenant_id=$1`, [p.tenantId]),
    ]);

    const sevTotal = Object.fromEntries(detSev.rows.map((r) => [r.severity, r.n]));
    const catCount = (needle) => detCats.rows
      .filter((r) => String(r.category ?? '').toLowerCase().includes(needle))
      .reduce((s, r) => s + r.n, 0);
    const actionCount = (type) => actions.rows
      .filter((r) => r.action_type === type)
      .reduce((s, r) => s + r.n, 0);
    const incOpen = incidents.rows.filter((r) => !['closed', 'resolved'].includes(r.status))
      .reduce((s, r) => s + r.n, 0);

    const feature = (id, label, labelAr, engines, metrics, notes) =>
      ({ id, label, labelAr, engines, metrics, notes: notes ?? null });

    const features = [
      feature('ai', 'AI Cybersecurity Engine', 'محرك الذكاء السيبراني',
        ['behavioral_ai', 'sigma', 'score_engine', 'detection_gap'],
        [
          { key: 'correlations', label: 'Correlated stories (XDR)', value: correlations.rows[0].n },
          { key: 'huntingLeads', label: 'Hunting leads', value: hunts.rows[0].n },
          { key: 'detections', label: 'Detections analysed', value: detSev.rows.reduce((s, r) => s + r.n, 0) },
          { key: 'critical', label: 'Critical', value: sevTotal.critical ?? 0 },
        ]),
      feature('malware', 'Advanced Malware Protection', 'الحماية المتقدمة من البرمجيات الخبيثة',
        ['yara', 'defender', 'clamav', 'macro_scanner', 'webshell_hunter', 'entropy_packer'],
        [
          { key: 'malwareFindings', label: 'Malware-category detections', value: catCount('malware') + catCount('trojan') + catCount('ransom') },
          { key: 'quarantined', label: 'Files quarantined', value: actionCount('quarantine_file') },
          { key: 'yaraRules', label: 'YARA rules (engine host)', value: null },
        ]),
      feature('realtime', 'Real-Time Protection', 'الحماية اللحظية',
        ['sysmon', 'eventlog', 'sigma', 'file_integrity', 'canary_guard'],
        [
          { key: 'events', label: 'Telemetry events ingested', value: telemetry.rows[0].n },
          { key: 'today', label: 'Detections in window', value: detSev.rows.reduce((s, r) => s + r.n, 0) },
          { key: 'isolations', label: 'Host isolations', value: actionCount('isolate') },
        ]),
      feature('firewall', 'Advanced Firewall Center', 'مركز جدار الحماية المتقدم',
        ['firewall_audit', 'wfp_filter'],
        [
          { key: 'blockActions', label: 'IPs blocked by response', value: actionCount('block_ip') },
          { key: 'networkDetections', label: 'Network-category detections', value: catCount('network') + catCount('firewall') },
        ],
        'Windows Firewall/WFP policy auditing runs on the endpoint via the firewall_audit and wfp_filter engines.'),
      feature('network', 'Network Security Center', 'مركز أمن الشبكة',
        ['socket_inventory', 'arp_guard', 'dns_guard', 'tls_audit', 'port_scan', 'zeek'],
        [
          { key: 'devices', label: 'Managed devices', value: devices.rows[0].n },
          { key: 'networkEvents', label: 'Network XDR events', value: catCount('network') },
          { key: 'dnsDetections', label: 'DNS-category detections', value: catCount('dns') },
        ]),
      feature('ransomware', 'Anti-Ransomware Protection', 'الحماية من الفدية',
        ['canary_guard', 'entropy_packer', 'file_integrity'],
        [
          { key: 'ransomware', label: 'Ransomware-category detections', value: catCount('ransom') },
          { key: 'kills', label: 'Processes killed by response', value: actionCount('kill_process') },
          { key: 'isolations', label: 'Host isolations', value: actionCount('isolate') },
        ]),
      feature('vuln', 'Vulnerability Management', 'إدارة الثغرات',
        ['vuln_match', 'package_inventory', 'dependency_audit'],
        [
          { key: 'catalogue', label: 'Catalogue entries by severity', value: patches.rows.reduce((s, r) => s + r.n, 0) },
          { key: 'criticalPatches', label: 'Critical-rated entries', value: patches.rows.find((r) => r.severity === 'critical')?.n ?? 0 },
        ]),
      feature('privacy', 'Privacy & Identity Protection', 'الخصوصية وحماية الهوية',
        ['pii_scan', 'account_audit', 'pam_policy'],
        [
          { key: 'auditEvents', label: 'Identity/audit events', value: audits.rows[0].n },
          { key: 'accountDetections', label: 'Account-category detections', value: catCount('account') + catCount('identity') },
        ]),
      feature('web', 'Web Protection', 'حماية الويب',
        ['web_guard', 'dns_guard', 'tls_audit'],
        [
          { key: 'webDetections', label: 'Web/phishing-category detections', value: catCount('phish') + catCount('web') },
          { key: 'dnsDetections', label: 'DNS-category detections', value: catCount('dns') },
        ]),
      feature('intel', 'Threat Intelligence Center', 'مركز استخبارات التهديدات',
        ['sigma', 'detection_gap'],
        [
          { key: 'indicators', label: 'Indicators', value: intel.rows.reduce((s, r) => s + r.n, 0) },
          ...intel.rows.slice(0, 4).map((r) => ({ key: `ioc_${r.kind}`, label: `${r.kind} indicators`, value: r.n })),
        ]),
      feature('forensics', 'Digital Forensics', 'التحليل الجنائي الرقمي',
        ['file_integrity', 'case_management', 'report_engine', 'eventlog'],
        [
          { key: 'events', label: 'Timeline events', value: telemetry.rows[0].n },
          { key: 'auditTrail', label: 'Audit-trail entries', value: audits.rows[0].n },
        ]),
      feature('incident', 'Incident Response Center', 'مركز الاستجابة للحوادث',
        ['case_management', 'scheduler'],
        [
          { key: 'open', label: 'Open incidents', value: incOpen },
          { key: 'total', label: 'Incidents in window', value: incidents.rows.reduce((s, r) => s + r.n, 0) },
          { key: 'remediations', label: 'Response actions taken', value: actions.rows.reduce((s, r) => s + r.n, 0) },
        ]),
      feature('email', 'Email Security', 'أمن البريد الإلكتروني',
        ['email_security'],
        [
          { key: 'emailDetections', label: 'Email-category detections', value: catCount('email') + catCount('phish') },
          { key: 'attachments', label: 'Attachment actions', value: actionCount('quarantine_file') },
        ],
        'Scans .eml artefacts and mail spools on the endpoint; no external mail-gateway feed is assumed.'),
      feature('system', 'System Security Center', 'مركز أمان النظام',
        ['kernel_hardening', 'mount_audit', 'suid_audit', 'ssh_hardening', 'log_health', 'disk_health'],
        [
          { key: 'devices', label: 'Devices assessed', value: devices.rows[0].n },
          { key: 'hostDetections', label: 'Host-category detections', value: catCount('host') + catCount('persistence') },
        ]),
      feature('enterprise', 'Enterprise Security', 'الأمن المؤسسي',
        [],
        [
          { key: 'members', label: 'Workspace members', value: members.rows[0].n },
          { key: 'devices', label: 'Managed endpoints', value: devices.rows[0].n },
          { key: 'auditEvents', label: 'Audit-trail entries', value: audits.rows[0].n },
        ],
        'Multi-tenant control plane, RBAC, partner accounts and audit trail are served by the platform API.'),
    ];

    return {
      window: { days, from },
      features,
      severity: Object.fromEntries(detSev.rows.map((r) => [r.severity, r.n])),
      categories: detCats.rows,
    };
  }));
}
