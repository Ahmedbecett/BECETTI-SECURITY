/**
 * Detection alert triage.
 *
 *   GET  /                    list (filter by severity/status/rule/device)
 *   GET  /stats               counts by severity/status/rule for the UI
 *   GET  /:id                 detail with event evidence + incident link
 *   PATCH /:id                acknowledge / resolve / false-positive
 *   POST /bulk                bulk status change
 *   POST /:id/promote         create (or attach to) an incident
 *   POST /suppressions        create a suppression for a rule/pattern
 *   GET  /suppressions        list suppressions
 *   DELETE /suppressions/:id  remove a suppression
 */
import { z } from 'zod';
import { handler, badRequest, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { pageParams, camelize } from '../lib/repository.js';

const STATUS = z.enum(['new', 'acknowledged', 'in_progress', 'resolved', 'false_positive', 'suppressed']);
const SEV = z.enum(['info', 'low', 'medium', 'high', 'critical']);

export default async function detectionRoutes(app) {
  const { db } = app.deps;

  app.get('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:read');
    const { limit, offset } = pageParams(request.query);
    const q = request.query;
    const where = ['x.tenant_id = $1'];
    const bag = [p.tenantId];
    if (q.severity) { bag.push(String(q.severity).split(',')); where.push(`x.severity = any($${bag.length}::text[])`); }
    if (q.status) { bag.push(String(q.status).split(',')); where.push(`x.status = any($${bag.length}::text[])`); }
    if (q.ruleId) { bag.push(q.ruleId); where.push(`x.rule_id = $${bag.length}`); }
    if (q.deviceId) { bag.push(q.deviceId); where.push(`x.device_id = $${bag.length}::uuid`); }
    if (q.technique) { bag.push([String(q.technique).toUpperCase()]); where.push(`x.techniques && $${bag.length}::text[]`); }
    if (q.since) { bag.push(new Date(String(q.since)).toISOString()); where.push(`x.detected_at >= $${bag.length}::timestamptz`); }
    if (q.includeSuppressed !== 'true') where.push('x.suppressed = false');
    bag.push(limit, offset);

    const rows = await db.query(
      `select x.id, x.rule_id, x.rule_name, x.severity, x.category, x.techniques, x.tags,
              x.occurred_at, x.detected_at, x.status, x.suppressed, x.incident_id,
              x.evidence, d.hostname, d.platform
       from detections x join devices d on d.id = x.device_id
       where ${where.join(' and ')}
       order by x.detected_at desc limit $${bag.length - 1} offset $${bag.length}`,
      bag
    );
    const total = await db.query(`select count(*)::int as n from detections x where ${where.join(' and ')}`, bag.slice(0, -2));
    return {
      detections: rows.rows.map((r) => ({
        id: r.id, ruleId: r.rule_id, ruleName: r.rule_name, severity: r.severity, category: r.category,
        techniques: r.techniques, tags: r.tags, occurredAt: r.occurred_at, detectedAt: r.detected_at,
        status: r.status, suppressed: r.suppressed, incidentId: r.incident_id,
        evidence: r.evidence, hostname: r.hostname, platform: r.platform,
      })),
      total: total.rows[0].n, limit, offset,
    };
  }));

  app.get('/stats', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:read');
    const windowHours = Math.min(Math.max(Number(request.query.hours) || 24, 1), 24 * 90);
    const [bySeverity, byStatus, topRules, trend] = await Promise.all([
      db.query(
        `select severity, count(*)::int as n from detections
         where tenant_id = $1 and suppressed = false and detected_at >= now() - ($2::int * interval '1 hour')
         group by 1`,
        [p.tenantId, windowHours]
      ),
      db.query(
        `select status, count(*)::int as n from detections
         where tenant_id = $1 and suppressed = false group by 1`,
        [p.tenantId]
      ),
      db.query(
        `select rule_id, rule_name, severity, count(*)::int as n from detections
         where tenant_id = $1 and suppressed = false and detected_at >= now() - ($2::int * interval '1 hour')
         group by 1,2,3 order by n desc limit 10`,
        [p.tenantId, windowHours]
      ),
      db.query(
        `select date_trunc('hour', detected_at) as bucket, count(*)::int as n
         from detections where tenant_id = $1 and suppressed = false
           and detected_at >= now() - ($2::int * interval '1 hour')
         group by 1 order by 1 asc`,
        [p.tenantId, windowHours]
      ),
    ]);
    return {
      windowHours,
      bySeverity: Object.fromEntries(bySeverity.rows.map((r) => [r.severity, r.n])),
      byStatus: Object.fromEntries(byStatus.rows.map((r) => [r.status, r.n])),
      topRules: topRules.rows.map(camelize),
      trend: trend.rows,
    };
  }));

  app.get('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query(
      `select x.*, d.hostname, d.platform, d.os_version, d.risk_score
       from detections x join devices d on d.id = x.device_id
       where x.id = $1 and x.tenant_id = $2`,
      [id, p.tenantId]
    );
    if (res.rows.length === 0) throw notFound('Detection not found.');
    const row = res.rows[0];
    const related = await db.query(
      `select id, rule_name, severity, detected_at from detections
       where device_id = $1 and tenant_id = $2 and id <> $3 and detected_at > $4::timestamptz - interval '1 hour'
       order by detected_at desc limit 10`,
      [row.device_id, p.tenantId, id, row.detected_at]
    );
    const incident = row.incident_id
      ? await db.query('select id, number, title, status, severity from incidents where id = $1', [row.incident_id])
      : { rows: [] };
    return {
      detection: camelize(row),
      device: { id: row.device_id, hostname: row.hostname, platform: row.platform, osVersion: row.os_version, riskScore: row.risk_score },
      relatedDetections: related.rows.map(camelize),
      incident: incident.rows[0] ? camelize(incident.rows[0]) : null,
    };
  }));

  app.patch('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ status: STATUS, reason: z.string().max(2000).optional() }).parse(request.body ?? {});
    const res = await db.query(
      `update detections set status = $3 where id = $1 and tenant_id = $2 returning id, status`,
      [id, p.tenantId, body.status]
    );
    if (res.rowCount === 0) throw notFound('Detection not found.');
    await audit(db, {
      tenantId: p.tenantId, actorId: p.userId, action: `detection.${body.status}`,
      resourceType: 'detection', resourceId: id, detail: { reason: body.reason }, ...clientMeta(request),
    });
    return res.rows[0];
  }));

  app.post('/bulk', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:write');
    const body = z.object({ ids: z.array(z.string().uuid()).min(1).max(500), status: STATUS }).parse(request.body ?? {});
    const res = await db.query(
      `update detections set status = $3 where tenant_id = $1 and id = any($2::uuid[]) returning id`,
      [p.tenantId, body.ids, body.status]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'detection.bulk_update', detail: { count: res.rowCount, status: body.status }, ...clientMeta(request) });
    return { updated: res.rowCount };
  }));

  app.post('/:id/promote', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'incidents:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ title: z.string().min(3).max(300).optional() }).parse(request.body ?? {});
    const det = await db.query('select * from detections where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (det.rows.length === 0) throw notFound('Detection not found.');
    const d = det.rows[0];

    const result = await db.tx(async (tx) => {
      if (d.incident_id) {
        return { incidentId: d.incident_id, created: false };
      }
      const seq = await tx.query(
        `select coalesce(max(number), 0) + 1 as next from incidents where tenant_id = $1`,
        [p.tenantId]
      );
      const number = Number(seq.rows[0].next);
      const incident = await tx.query(
        `insert into incidents (tenant_id, number, title, summary, severity, affected_devices, techniques, priority)
         values ($1,$2,$3,$4,$5,$6::uuid[],$7::text[],$8)
         returning id, number`,
        [
          p.tenantId, number,
          body.title ?? `[${d.severity.toUpperCase()}] ${d.rule_name}`,
          d.description ?? d.rule_name,
          d.severity,
          [d.device_id],
          d.techniques ?? [],
          d.severity === 'critical' ? 1 : d.severity === 'high' ? 2 : 3,
        ]
      );
      const incidentId = incident.rows[0].id;
      await tx.query('update detections set incident_id = $2, status = $3 where id = $1', [id, incidentId, 'in_progress']);
      await tx.query(
        `insert into incident_events (tenant_id, incident_id, actor_id, kind, detail)
         values ($1,$2,$3,'detection_linked',$4::jsonb)`,
        [p.tenantId, incidentId, p.userId, JSON.stringify({ detectionId: id, ruleId: d.rule_id })]
      );
      return { incidentId, number, created: true };
    });

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'incident.created_from_detection', resourceId: result.incidentId, ...clientMeta(request) });
    reply.code(result.created ? 201 : 200);
    return result;
  }));

  // -------------------------------------------------------- suppressions ---
  app.post('/suppressions', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'detections:suppress');
    const body = z.object({
      ruleId: z.string().min(3).max(120),
      matchField: z.string().max(120).optional(),
      matchValue: z.string().max(512).optional(),
      reason: z.string().min(5).max(2000),
      expiresInDays: z.number().int().min(1).max(365).optional(),
    }).parse(request.body ?? {});
    const res = await db.query(
      `insert into alert_suppressions (tenant_id, rule_id, match_field, match_value, reason, created_by, expires_at)
       values ($1,$2,$3,$4,$5,$6, case when $7::int is null then null else now() + ($7::int * interval '1 day') end)
       returning id, rule_id, match_field, match_value, reason, expires_at, created_at`,
      [p.tenantId, body.ruleId, body.matchField ?? null, body.matchValue ?? null, body.reason, p.userId, body.expiresInDays ?? null]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'detection.suppression_created', detail: { ruleId: body.ruleId }, ...clientMeta(request) });
    reply.code(201);
    return camelize(res.rows[0]);
  }));

  app.get('/suppressions', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:read');
    const res = await db.query(
      `select id, rule_id, match_field, match_value, reason, expires_at, created_at from alert_suppressions
       where tenant_id = $1 order by created_at desc`,
      [p.tenantId]
    );
    return { suppressions: res.rows.map(camelize) };
  }));

  app.delete('/suppressions/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detections:suppress');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('delete from alert_suppressions where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Suppression not found.');
    return { deleted: true };
  }));
}
