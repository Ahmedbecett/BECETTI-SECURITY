/**
 * Reporting API.
 *
 *   POST /              generate a report (stored + rendered HTML)
 *   GET  /              list reports
 *   GET  /:id           report metadata + sections + metrics
 *   GET  /:id/html      rendered HTML (downloadable)
 *   DELETE /:id         delete
 */
import { z } from 'zod';
import { handler, badRequest, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { generateReport } from '../services/report-service.js';
import { pageParams } from '../lib/repository.js';

const KINDS = ['soc_summary', 'executive', 'incident', 'device_posture', 'threat_landscape', 'compliance', 'custom'];

export default async function reportRoutes(app) {
  const { db } = app.deps;

  app.post('/', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'reports:generate');
    const body = z.object({
      kind: z.enum(KINDS),
      title: z.string().min(3).max(300).optional(),
      periodStart: z.string(),
      periodEnd: z.string(),
    }).parse(request.body ?? {});
    const start = new Date(body.periodStart);
    const end = new Date(body.periodEnd);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) throw badRequest('Invalid period timestamps.');
    if (end <= start) throw badRequest('periodEnd must be after periodStart.');
    if (end - start > 366 * 86_400_000) throw badRequest('Report period cannot exceed one year.');

    const generated = await generateReport(db, { tenantId: p.tenantId, kind: body.kind, periodStart: start, periodEnd: end });
    // ASCII hyphen, not an arrow: report titles are rendered into PDFs whose
    // standard fonts cannot represent U+2192, and a title that becomes
    // "2026-11-01 ? 2026-12-01" in a customer deliverable looks broken.
    const title = body.title ?? `${body.kind} ${start.toISOString().slice(0, 10)} to ${end.toISOString().slice(0, 10)}`;
    const res = await db.query(
      `insert into reports (tenant_id, kind, title, period_start, period_end, sections, metrics, rendered_html, created_by)
       values ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9) returning id, created_at`,
      [p.tenantId, body.kind, title, start.toISOString(), end.toISOString(), JSON.stringify(generated.sections),
       JSON.stringify(generated.metrics), generated.html, p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'report.generated', resourceId: res.rows[0].id, detail: { kind: body.kind }, ...clientMeta(request) });
    reply.code(201);
    return { id: res.rows[0].id, title, sections: generated.sections.length, createdAt: res.rows[0].created_at };
  }));

  app.get('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'reports:read');
    const { limit, offset } = pageParams(request.query);
    const res = await db.query(
      `select id, kind, title, period_start, period_end, status, created_at from reports
       where tenant_id = $1 order by created_at desc limit $2 offset $3`,
      [p.tenantId, limit, offset]
    );
    return { reports: res.rows };
  }));

  app.get('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'reports:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('select * from reports where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Report not found.');
    const r = res.rows[0];
    return { id: r.id, kind: r.kind, title: r.title, periodStart: r.period_start, periodEnd: r.period_end, sections: r.sections, metrics: r.metrics, createdAt: r.created_at };
  }));

  app.get('/:id/html', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'reports:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('select title, rendered_html from reports where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Report not found.');
    reply.header('content-type', 'text/html; charset=utf-8');
    reply.header('content-disposition', `inline; filename="becetti-report-${id}.html"`);
    return res.rows[0].rendered_html;
  }));

  app.delete('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'reports:delete');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('delete from reports where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Report not found.');
    return { deleted: true };
  }));
}
