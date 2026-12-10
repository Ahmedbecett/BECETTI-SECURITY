/**
 * Incident case management.
 *
 *   GET   /                    list with filters
 *   POST  /                    create manually
 *   GET   /:id                 full case (timeline, linked detections, comments)
 *   PATCH /:id                 update status/severity/assignee/resolution
 *   POST  /:id/timeline        append a timeline note
 *   POST  /:id/comments        comment
 *   GET   /:id/comments        list comments
 *   POST  /:id/close           close with resolution + lessons learned
 *   GET   /stats/sla           SLA compliance metrics
 */
import { z } from 'zod';
import { handler, badRequest, notFound, conflict } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { pageParams, camelize } from '../lib/repository.js';

const STATUS = z.enum(['open', 'triaged', 'investigating', 'contained', 'eradicated', 'recovered', 'closed', 'false_positive']);
const SEV = z.enum(['info', 'low', 'medium', 'high', 'critical']);

const SLA_HOURS = { critical: 1, high: 4, medium: 12, low: 24, info: 48 };

export default async function incidentRoutes(app) {
  const { db } = app.deps;

  app.get('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'incidents:read');
    const { limit, offset } = pageParams(request.query);
    const q = request.query;
    const where = ['i.tenant_id = $1'];
    const bag = [p.tenantId];
    if (q.status) { bag.push(String(q.status).split(',')); where.push(`i.status = any($${bag.length}::text[])`); }
    if (q.severity) { bag.push(String(q.severity).split(',')); where.push(`i.severity = any($${bag.length}::text[])`); }
    if (q.assigneeId) { bag.push(q.assigneeId); where.push(`i.assignee_id = $${bag.length}::uuid`); }
    if (q.openOnly === 'true') where.push("i.status not in ('closed','false_positive')");
    bag.push(limit, offset);
    const rows = await db.query(
      `select i.*, u.email as assignee_email,
              (select count(*)::int from detections x where x.incident_id = i.id) as detection_count
       from incidents i left join users u on u.id = i.assignee_id
       where ${where.join(' and ')}
       order by i.priority asc, i.created_at desc limit $${bag.length - 1} offset $${bag.length}`,
      bag
    );
    const total = await db.query(`select count(*)::int as n from incidents i where ${where.join(' and ')}`, bag.slice(0, -2));
    return {
      incidents: rows.rows.map((r) => ({
        ...camelize(r),
        slaOverdue: r.sla_resolve_due ? !r.resolved_at && new Date(r.sla_resolve_due) < new Date() : undefined,
      })),
      total: total.rows[0].n, limit, offset,
    };
  }));

  app.post('/', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'incidents:write');
    const body = z.object({
      title: z.string().min(3).max(300),
      summary: z.string().max(10000).optional(),
      severity: SEV.default('medium'),
      deviceIds: z.array(z.string().uuid()).max(500).optional(),
      techniques: z.array(z.string().max(16)).max(50).optional(),
      priority: z.number().int().min(1).max(5).optional(),
    }).parse(request.body ?? {});

    const result = await db.tx(async (tx) => {
      const seq = await tx.query('select coalesce(max(number),0)+1 as next from incidents where tenant_id = $1', [p.tenantId]);
      const sla = SLA_HOURS[body.severity] ?? 12;
      const res = await tx.query(
        `insert into incidents (tenant_id, number, title, summary, severity, affected_devices, techniques, priority,
                                sla_response_due, sla_resolve_due)
         values ($1,$2,$3,$4,$5,$6::uuid[],$7::text[],$8, now() + ($9::int * interval '1 hour'), now() + ($10::int * interval '1 hour'))
         returning *`,
        [p.tenantId, Number(seq.rows[0].next), body.title, body.summary ?? null, body.severity,
         body.deviceIds ?? [], body.techniques ?? [], body.priority ?? (body.severity === 'critical' ? 1 : 3), sla, sla * 4]
      );
      const inc = res.rows[0];
      await tx.query(
        `insert into incident_events (tenant_id, incident_id, actor_id, kind, detail)
         values ($1,$2,$3,'created',$4::jsonb)`,
        [p.tenantId, inc.id, p.userId, JSON.stringify({ severity: body.severity })]
      );
      return inc;
    });

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'incident.created', resourceId: result.id, ...clientMeta(request) });
    reply.code(201);
    return camelize(result);
  }));

  app.get('/stats/sla', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'incidents:read');
    const days = Math.min(Math.max(Number(request.query.days) || 30, 1), 365);
    const res = await db.query(
      `select severity,
              count(*)::int as total,
              count(*) filter (where resolved_at is not null)::int as resolved,
              count(*) filter (where resolved_at is not null and resolved_at <= sla_resolve_due)::int as resolved_on_time,
              avg(extract(epoch from (resolved_at - created_at))/3600)::numeric(10,2) as avg_hours_to_resolve
       from incidents where tenant_id = $1 and created_at >= now() - ($2::int * interval '1 day')
       group by 1`,
      [p.tenantId, days]
    );
    return {
      days,
      bySeverity: res.rows.map((r) => ({
        severity: r.severity, total: r.total, resolved: r.resolved, resolvedOnTime: r.resolved_on_time,
        complianceRate: r.resolved > 0 ? Math.round((r.resolved_on_time / r.resolved) * 1000) / 10 : null,
        avgHoursToResolve: r.avg_hours_to_resolve ? Number(r.avg_hours_to_resolve) : null,
      })),
    };
  }));

  app.get('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'incidents:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query(
      `select i.*, u.email as assignee_email from incidents i left join users u on u.id = i.assignee_id
       where i.id = $1 and i.tenant_id = $2`,
      [id, p.tenantId]
    );
    if (res.rows.length === 0) throw notFound('Incident not found.');
    const [timeline, detections, comments] = await Promise.all([
      db.query('select id, actor_id, actor_type, kind, detail, created_at from incident_events where incident_id = $1 order by created_at asc', [id]),
      db.query(
        `select x.id, x.rule_name, x.severity, x.detected_at, d.hostname from detections x
         join devices d on d.id = x.device_id where x.incident_id = $1 order by x.detected_at asc`,
        [id]
      ),
      db.query(
        `select c.id, c.body, c.created_at, u.email from comments c join users u on u.id = c.author_id
         where c.target_type = 'incident' and c.target_id = $1 and c.deleted_at is null order by c.created_at asc`,
        [id]
      ),
    ]);
    return {
      incident: camelize(res.rows[0]),
      timeline: timeline.rows.map(camelize),
      linkedDetections: detections.rows.map(camelize),
      comments: comments.rows.map(camelize),
    };
  }));

  app.patch('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'incidents:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      status: STATUS.optional(),
      severity: SEV.optional(),
      assigneeId: z.string().uuid().nullable().optional(),
      priority: z.number().int().min(1).max(5).optional(),
      summary: z.string().max(10000).optional(),
    }).parse(request.body ?? {});

    // Handing an incident to a different analyst is its own permission: a
    // responder may work an incident without being able to reassign the queue.
    if (body.assigneeId !== undefined) requirePermission(p, 'incidents:assign');

    const current = await db.query('select * from incidents where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (current.rows.length === 0) throw notFound('Incident not found.');
    const now = new Date();

    const sets = [];
    const bag = [];
    const stamp = (col, value) => { bag.push(value); sets.push(`${col} = $${bag.length}`); };
    if (body.status) {
      stamp('status', body.status);
      const map = { contained: 'contained_at', recovered: 'resolved_at', closed: 'closed_at' };
      if (map[body.status] && !current.rows[0][map[body.status]]) stamp(map[body.status], now.toISOString());
      if (body.status !== 'open' && !current.rows[0].acknowledged_at) stamp('acknowledged_at', now.toISOString());
    }
    if (body.severity) stamp('severity', body.severity);
    if (body.assigneeId !== undefined) stamp('assignee_id', body.assigneeId);
    if (body.priority) stamp('priority', body.priority);
    if (body.summary) stamp('summary', body.summary);
    if (sets.length === 0) throw badRequest('Nothing to update.');
    bag.push(id, p.tenantId);

    const res = await db.query(
      `update incidents set ${sets.join(', ')} where id = $${bag.length - 1} and tenant_id = $${bag.length} returning *`,
      bag
    );
    await db.query(
      `insert into incident_events (tenant_id, incident_id, actor_id, kind, detail) values ($1,$2,$3,'updated',$4::jsonb)`,
      [p.tenantId, id, p.userId, JSON.stringify(body)]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'incident.updated', resourceId: id, detail: body, ...clientMeta(request) });
    return camelize(res.rows[0]);
  }));

  app.post('/:id/timeline', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'incidents:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ kind: z.string().min(1).max(64), detail: z.record(z.string(), z.unknown()).optional() }).parse(request.body ?? {});
    const exists = await db.query('select 1 from incidents where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (exists.rows.length === 0) throw notFound('Incident not found.');
    const res = await db.query(
      `insert into incident_events (tenant_id, incident_id, actor_id, kind, detail)
       values ($1,$2,$3,$4,$5::jsonb) returning id, created_at`,
      [p.tenantId, id, p.userId, body.kind, JSON.stringify(body.detail ?? {})]
    );
    reply.code(201);
    return res.rows[0];
  }));

  app.post('/:id/comments', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'incidents:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ body: z.string().min(1).max(20000), mentions: z.array(z.string().uuid()).max(20).optional() }).parse(request.body ?? {});
    const exists = await db.query('select 1 from incidents where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (exists.rows.length === 0) throw notFound('Incident not found.');
    const res = await db.query(
      `insert into comments (tenant_id, target_type, target_id, author_id, body, mentions)
       values ($1,'incident',$2,$3,$4,$5::uuid[]) returning id, body, created_at`,
      [p.tenantId, id, p.userId, body.body, body.mentions ?? []]
    );
    reply.code(201);
    return res.rows[0];
  }));

  app.post('/:id/close', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'incidents:close');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      resolution: z.string().min(10).max(10000),
      rootCause: z.string().max(10000).optional(),
      lessonsLearned: z.string().max(10000).optional(),
      falsePositive: z.boolean().default(false),
    }).parse(request.body ?? {});
    const current = await db.query('select status from incidents where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (current.rows.length === 0) throw notFound('Incident not found.');
    if (['closed', 'false_positive'].includes(current.rows[0].status)) throw conflict('Incident is already closed.');

    const res = await db.query(
      `update incidents set status = $3, closed_at = now(), resolved_at = coalesce(resolved_at, now()), resolution = $4::jsonb
       where id = $1 and tenant_id = $2 returning id, number, status, closed_at`,
      [id, p.tenantId, body.falsePositive ? 'false_positive' : 'closed',
       JSON.stringify({ resolution: body.resolution, rootCause: body.rootCause, lessonsLearned: body.lessonsLearned })]
    );
    await db.query(
      `insert into incident_events (tenant_id, incident_id, actor_id, kind, detail) values ($1,$2,$3,'closed',$4::jsonb)`,
      [p.tenantId, id, p.userId, JSON.stringify({ falsePositive: body.falsePositive })]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'incident.closed', resourceId: id, detail: { falsePositive: body.falsePositive }, ...clientMeta(request) });
    return camelize(res.rows[0]);
  }));
}
