/**
 * Playbook (SOAR automation) management and execution.
 *
 *   GET    /                     list playbooks
 *   POST   /                     create
 *   PATCH  /:id                  update (steps/trigger/enabled)
 *   DELETE /:id                  delete
 *   POST   /:id/run              manual run against a trigger payload
 *   GET    /:id/runs             run history
 *   GET    /runs/:runId          single run detail
 *   POST   /:id/dry-run          run in dry-run mode
 */
import { z } from 'zod';
import { handler, badRequest, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { runPlaybook, MAX_STEPS } from '../services/playbook-service.js';

const STEP_TYPES = ['notify', 'create_incident', 'isolate_device', 'add_tag', 'comment', 'assign_incident', 'set_status', 'wait', 'condition'];

const stepSchema = z.object({ type: z.enum(STEP_TYPES) }).passthrough();
const playbookSchema = z.object({
  name: z.string().min(2).max(200),
  description: z.string().max(4000).optional(),
  trigger: z.object({ kind: z.enum(['detection', 'incident', 'manual']), severityAtLeast: z.enum(['info', 'low', 'medium', 'high', 'critical']).optional(), ruleIds: z.array(z.string()).max(50).optional() }).default({ kind: 'detection' }),
  steps: z.array(stepSchema).min(1).max(MAX_STEPS),
  enabled: z.boolean().default(true),
  dryRun: z.boolean().default(false),
  rateLimitPerHour: z.number().int().min(0).max(100000).default(60),
});

export default async function playbookRoutes(app) {
  const { db } = app.deps;

  app.get('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:read');
    const res = await db.query(
      `select p.*, (select count(*)::int from playbook_runs r where r.playbook_id = p.id and r.status = 'succeeded') as success_runs,
              (select count(*)::int from playbook_runs r where r.playbook_id = p.id and r.status = 'failed') as failed_runs
       from playbooks p where p.tenant_id = $1 order by p.created_at desc`,
      [p.tenantId]
    );
    return {
      playbooks: res.rows.map((r) => ({
        id: r.id, name: r.name, description: r.description, trigger: r.trigger, steps: r.steps,
        enabled: r.enabled, dryRun: r.dry_run, rateLimitPerHour: r.rate_limit_per_hour,
        successRuns: r.success_runs, failedRuns: r.failed_runs, createdAt: r.created_at,
      })),
    };
  }));

  app.post('/', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:write');
    const body = playbookSchema.parse(request.body ?? {});
    const res = await db.query(
      `insert into playbooks (tenant_id, name, description, trigger, steps, enabled, dry_run, rate_limit_per_hour, created_by)
       values ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9) returning id, created_at`,
      [p.tenantId, body.name, body.description ?? null, JSON.stringify(body.trigger), JSON.stringify(body.steps),
       body.enabled, body.dryRun, body.rateLimitPerHour, p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'playbook.created', resourceId: res.rows[0].id, ...clientMeta(request) });
    reply.code(201);
    return res.rows[0];
  }));

  app.patch('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = playbookSchema.partial().parse(request.body ?? {});
    const sets = [];
    const bag = [];
    const set = (col, value) => { bag.push(value); sets.push(`${col} = $${bag.length}`); };
    if (body.name) set('name', body.name);
    if (body.description !== undefined) set('description', body.description ?? null);
    if (body.trigger) set('trigger', JSON.stringify(body.trigger));
    if (body.steps) set('steps', JSON.stringify(body.steps));
    if (body.enabled !== undefined) set('enabled', body.enabled);
    if (body.dryRun !== undefined) set('dry_run', body.dryRun);
    if (body.rateLimitPerHour !== undefined) set('rate_limit_per_hour', body.rateLimitPerHour);
    if (sets.length === 0) throw badRequest('Nothing to update.');
    bag.push(id, p.tenantId);
    const res = await db.query(
      `update playbooks set ${sets.join(', ')} where id = $${bag.length - 1} and tenant_id = $${bag.length} returning id, name, enabled`,
      bag
    );
    if (res.rowCount === 0) throw notFound('Playbook not found.');
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'playbook.updated', resourceId: id, ...clientMeta(request) });
    return res.rows[0];
  }));

  app.delete('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('delete from playbooks where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Playbook not found.');
    return { deleted: true };
  }));

  const run = async (request, reply, { forceDryRun }) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ trigger: z.record(z.string(), z.unknown()).default({}) }).parse(request.body ?? {});
    const res = await db.query('select * from playbooks where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Playbook not found.');
    const playbook = { ...res.rows[0], dry_run: forceDryRun ? true : res.rows[0].dry_run };
    const result = await runPlaybook({ db }, { tenantId: p.tenantId, playbook, trigger: body.trigger, actorId: p.userId });
    reply.code(201);
    return result;
  };

  app.post('/:id/run', handler(async (request, reply) => run(request, reply, { forceDryRun: false })));
  app.post('/:id/dry-run', handler(async (request, reply) => run(request, reply, { forceDryRun: true })));

  app.get('/:id/runs', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query(
      `select id, status, steps_result, error, started_at, finished_at from playbook_runs
       where playbook_id = $1 and tenant_id = $2 order by started_at desc limit 50`,
      [id, p.tenantId]
    );
    return { runs: res.rows };
  }));

  app.get('/runs/:runId', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'playbooks:read');
    const { runId } = z.object({ runId: z.string().uuid() }).parse(request.params);
    const res = await db.query('select * from playbook_runs where id = $1 and tenant_id = $2', [runId, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Run not found.');
    return res.rows[0];
  }));
}
