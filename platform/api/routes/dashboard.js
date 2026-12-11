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
    // Real detection-content counts: builtin rules minus tenant disables,
    // plus the tenant's own enabled rules. This is what the console's
    // "Engines (N Active)" pill displays — a live number, never a slogan.
    const enginesActive = (BUILTIN_RULES.length - disabledIds.size) + enabledRules.rows.length;
    return {
      days,
      summary: {
        techniques: techniques.length,
        covered: totalCovered,
        gaps: techniques.length - totalCovered,
        coveragePct: Math.round((totalCovered / techniques.length) * 100),
        enabledRuleOverrides: enabledRules.rows.length,
        enginesActive,
        enginesTotal: BUILTIN_RULES.length + enabledRules.rows.length,
      },
      tactics,
      techniques,
    };
  }));

  /**
   * Hourly telemetry + detection counts for the dashboard's stacked bars.
   * Series 1 = verified events & scanned files (telemetry_events), series 2 =
   * rule hits (detections). Real rows only — an empty host returns zeros.
   */
  app.get('/timeseries', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const hours = Math.min(Math.max(Number(request.query.hours) || 24, 1), 24 * 30);

    const [events, hits] = await Promise.all([
      db.query(
        `select date_trunc('hour', occurred_at) as bucket, count(*)::int as n
         from telemetry_events
         where tenant_id = $1 and occurred_at >= now() - ($2::int * interval '1 hour')
         group by 1 order by 1`,
        [p.tenantId, hours]
      ),
      db.query(
        `select date_trunc('hour', detected_at) as bucket, count(*)::int as n
         from detections
         where tenant_id = $1 and detected_at >= now() - ($2::int * interval '1 hour')
         group by 1 order by 1`,
        [p.tenantId, hours]
      ),
    ]);

    const buckets = [];
    const now = new Date();
    const eventMap = new Map(events.rows.map((r) => [new Date(r.bucket).toISOString().slice(0, 13), r.n]));
    const hitMap = new Map(hits.rows.map((r) => [new Date(r.bucket).toISOString().slice(0, 13), r.n]));
    for (let i = hours - 1; i >= 0; i--) {
      const t = new Date(now.getTime() - i * 3600_000);
      const key = t.toISOString().slice(0, 13);
      buckets.push({ bucket: t.toISOString(), events: eventMap.get(key) ?? 0, hits: hitMap.get(key) ?? 0 });
    }
    return { hours, buckets };
  }));

  /**
   * Outbound GeoIP radar data. Every node is a real remote address observed
   * in the fleet's network.connect telemetry (or a tenant IOC), with real
   * counts and a real C2 cross-check against the tenant's threat-intel
   * indicators. Country/coordinates come from a runtime lookup through the
   * operator-configured GEO_RESOLVER_URL — when it is not configured or
   * cannot answer, the node is honestly reported as unmapped and is never
   * placed on the map from guesswork.
   */
  app.get('/geo', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const days = Math.min(Math.max(Number(request.query.days) || 7, 1), 90);

    const [conns, iocs] = await Promise.all([
      db.query(
        `select coalesce(data->'network'->'destination'->>'ip', data->>'remoteIp') as ip, count(*)::int as n
         from telemetry_events
         where tenant_id = $1 and event_type = 'network.connect'
           and occurred_at >= now() - ($2::int * interval '1 day')
         group by 1 order by n desc limit 100`,
        [p.tenantId, days]
      ),
      db.query(
        `select value_norm from intel_indicators
         where (tenant_id = $1 or tenant_id is null) and kind = 'ip'
         order by last_seen_at desc nulls last limit 500`,
        [p.tenantId]
      ).catch(() => ({ rows: [] })),
    ]);

    const c2Set = new Set(iocs.rows.map((r) => String(r.value_norm)));
    const nodes = [];
    for (const row of conns.rows) {
      const ip = String(row.ip ?? '').trim();
      if (!ip) continue;
      nodes.push({ ip, connections: row.n, c2Match: c2Set.has(ip), country: null, lat: null, lon: null });
    }

    // Best-effort runtime geolocation via the configured resolver, cached
    // in-process. Failure maps to "unmapped", never to a guessed country.
    const resolver = (app.deps.config.geoResolverUrl ?? '').replace(/\/$/, '');
    if (resolver) {
      for (const node of nodes.slice(0, 40)) {
        const cached = geoCache.get(node.ip);
        if (cached !== undefined) {
          Object.assign(node, cached);
          continue;
        }
        try {
          const res = await fetch(`${resolver}/api/abuseipdb-check?ip=${encodeURIComponent(node.ip)}`, {
            signal: AbortSignal.timeout(3000),
          });
          const body = res.ok ? await res.json() : null;
          const mapped = body && (body.countryCode || body.data?.countryCode)
            ? {
                country: body.countryName ?? body.data?.countryName ?? body.countryCode ?? body.data?.countryCode,
                lat: body.latitude ?? body.data?.latitude ?? null,
                lon: body.longitude ?? body.data?.longitude ?? null,
              }
            : { country: null, lat: null, lon: null };
          geoCache.set(node.ip, mapped);
          Object.assign(node, mapped);
        } catch {
          geoCache.set(node.ip, { country: null, lat: null, lon: null });
        }
      }
    }

    return {
      days,
      resolved: nodes.filter((n) => n.country).length,
      unmapped: nodes.filter((n) => !n.country).length,
      nodes,
    };
  }));

  /**
   * Live event stream (SSE). Emits real detections and incidents as they are
   * stored — no simulated events, ever. Clients use fetch-streaming so the
   * bearer token stays in headers and never appears in URLs or storage.
   */
  app.get('/stream', async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');

    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });

    // Cursor = row timestamps (the ids are UUIDs, so time is the ordering).
    let lastDetectionAt = new Date(0);
    let lastIncidentAt = new Date(0);
    try {
      const d = await db.query(
        `select coalesce(max(detected_at), to_timestamp(0)) as t from detections where tenant_id = $1`,
        [p.tenantId]);
      const i = await db.query(
        `select coalesce(max(created_at), to_timestamp(0)) as t from incidents where tenant_id = $1`,
        [p.tenantId]);
      lastDetectionAt = new Date(d.rows[0].t ?? 0);
      lastIncidentAt = new Date(i.rows[0].t ?? 0);
    } catch { /* tables may be fresh */ }

    reply.raw.write(`: connected\n\n`);

    const seenDetections = new Set();
    const seenIncidents = new Set();
    let closed = false;
    const onClose = () => { closed = true; };
    request.raw.on('close', onClose);

    const started = Date.now();
    // Bounded stream: clients may request a shorter session (?idle=seconds).
    const idleSeconds = Math.min(Math.max(Number(request.query.idle) || 1800, 1), 1800);
    while (!closed && Date.now() - started < idleSeconds * 1000) {
      await new Promise((r) => setTimeout(r, 5000));
      if (closed) break;
      try {
        const dets = await db.query(
          `select id, rule_name, severity, detected_at, device_id from detections
           where tenant_id = $1 and detected_at > $2 order by detected_at asc limit 20`,
          [p.tenantId, lastDetectionAt]
        );
        for (const row of dets.rows) {
          const key = String(row.id);
          if (seenDetections.has(key)) continue;
          seenDetections.add(key);
          lastDetectionAt = new Date(Math.max(lastDetectionAt.getTime(), new Date(row.detected_at).getTime()));
          reply.raw.write(`event: detection\ndata: ${JSON.stringify(row)}\n\n`);
        }
        const incs = await db.query(
          `select id, number, title, severity, status, created_at from incidents
           where tenant_id = $1 and created_at > $2 order by created_at asc limit 20`,
          [p.tenantId, lastIncidentAt]
        );
        for (const row of incs.rows) {
          const key = String(row.id);
          if (seenIncidents.has(key)) continue;
          seenIncidents.add(key);
          lastIncidentAt = new Date(Math.max(lastIncidentAt.getTime(), new Date(row.created_at).getTime()));
          reply.raw.write(`event: incident\ndata: ${JSON.stringify(row)}\n\n`);
        }
        if (dets.rows.length === 0 && incs.rows.length === 0) {
          reply.raw.write(`: keepalive\n\n`);
        }
      } catch {
        reply.raw.write(`: keepalive\n\n`);
      }
    }
    try { reply.raw.end(); } catch { /* already closed */ }
    return reply;
  });
}

/** In-process cache for runtime IP geolocation (ip -> {country,lat,lon}). */
const geoCache = new Map();

function group(rows, key) {
  const out = {};
  for (const r of rows) out[r[key]] = (out[r[key]] ?? 0) + r.n;
  return out;
}
