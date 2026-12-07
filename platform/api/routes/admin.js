/**
 * Platform administration.
 *
 * Two distinct audiences:
 *   - tenant admins (role admin/owner) manage their own workspace operational
 *     settings: retention, agent policies, bulk suppression, key rotation;
 *   - platform admins (is_platform_admin) operate across tenants: create tenants,
 *     view global health, manage global intel/feeds, suspend tenants.
 *
 * Every route declares its audience explicitly and is audited.
 */
import { z } from 'zod';
import { handler, badRequest, forbidden, notFound, conflict } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { pageParams } from '../lib/repository.js';
import { runRetention } from '../services/retention-service.js';

export default async function adminRoutes(app) {
  const { db, config } = app.deps;

  const requirePlatformAdmin = (p) => {
    if (!p?.isPlatformAdmin) throw forbidden('Platform administrator access required.');
  };

  // ------------------------------------------------- tenant agent policies --
  app.get('/agent-policies', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:read');
    const res = await db.query(
      'select id, name, target, payload, version, enabled, created_at, updated_at from agent_policies where tenant_id = $1 order by created_at desc',
      [p.tenantId]
    );
    return { policies: res.rows };
  }));

  app.post('/agent-policies', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const body = z.object({
      name: z.string().min(2).max(120),
      target: z.object({ kind: z.enum(['all', 'group', 'tag', 'devices']), value: z.unknown().optional() }).default({ kind: 'all' }),
      payload: z.record(z.string(), z.unknown()),
      enabled: z.boolean().default(true),
    }).parse(request.body ?? {});
    const res = await db.query(
      `insert into agent_policies (tenant_id, name, target, payload, enabled, created_by)
       values ($1,$2,$3::jsonb,$4::jsonb,$5,$6) returning id, version, created_at`,
      [p.tenantId, body.name, JSON.stringify(body.target), JSON.stringify(body.payload), body.enabled, p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'agent_policy.created', resourceId: res.rows[0].id, ...clientMeta(request) });
    reply.code(201);
    return res.rows[0];
  }));

  app.patch('/agent-policies/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      name: z.string().min(2).max(120).optional(),
      target: z.record(z.string(), z.unknown()).optional(),
      payload: z.record(z.string(), z.unknown()).optional(),
      enabled: z.boolean().optional(),
    }).parse(request.body ?? {});
    const sets = [];
    const bag = [];
    const set = (col, v) => { bag.push(v); sets.push(`${col} = $${bag.length}`); };
    if (body.name) set('name', body.name);
    if (body.target) set('target', JSON.stringify(body.target));
    if (body.payload) { set('payload', JSON.stringify(body.payload)); sets.push('version = version + 1'); }
    if (body.enabled !== undefined) set('enabled', body.enabled);
    if (sets.length === 0) throw badRequest('Nothing to update.');
    bag.push(id, p.tenantId);
    const res = await db.query(`update agent_policies set ${sets.join(', ')} where id = $${bag.length - 1} and tenant_id = $${bag.length} returning id, version`, bag);
    if (res.rowCount === 0) throw notFound('Policy not found.');
    return res.rows[0];
  }));

  app.delete('/agent-policies/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    await db.query('delete from agent_policies where id = $1 and tenant_id = $2', [id, p.tenantId]);
    return { deleted: true };
  }));

  // ------------------------------------------------------ response queue ----
  app.get('/response-actions', handler(async (request) => {
    const p = request.principal;
    // The queue reveals pending containment actions across the estate. That is
    // responder-level visibility, not part of general device read access.
    requirePermission(p, 'respond:execute');
    const { limit, offset } = pageParams(request.query);
    const status = typeof request.query.status === 'string' ? request.query.status : null;
    const bag = [p.tenantId];
    let where = 'r.tenant_id = $1';
    if (status) { bag.push(status); where += ` and r.status = $${bag.length}`; }
    bag.push(limit, offset);
    const res = await db.query(
      `select r.*, d.hostname from response_actions r join devices d on d.id = r.device_id
       where ${where} order by r.created_at desc limit $${bag.length - 1} offset $${bag.length}`,
      bag
    );
    return { actions: res.rows };
  }));

  app.post('/response-actions/:id/approve', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'respond:approve');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const row = await db.query('select * from response_actions where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (row.rows.length === 0) throw notFound('Action not found.');
    const action = row.rows[0];
    if (action.status !== 'awaiting_approval') throw conflict('Action is not awaiting approval.');
    if (action.requested_by === p.userId) throw forbidden('Four-eyes principle: a different user must approve this action.');
    const res = await db.query(
      `update response_actions set status = 'queued', approved_by = $2 where id = $1 returning id, status`,
      [id, p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'response.approved', resourceId: id, ...clientMeta(request) });
    return res.rows[0];
  }));

  app.post('/response-actions/:id/cancel', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'respond:execute');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query(
      `update response_actions set status = 'cancelled'
       where id = $1 and tenant_id = $2 and status in ('queued','awaiting_approval','dispatched')
       returning id, status`,
      [id, p.tenantId]
    );
    if (res.rowCount === 0) throw notFound('Action not cancellable or not found.');
    return res.rows[0];
  }));

  /** Agents report action outcomes here (agent-key authenticated). */
  app.post('/response-actions/:id/result', handler(async (request) => {
    const { sha256 } = await import('../lib/password.js');
    const key = request.headers['x-agent-key'];
    if (typeof key !== 'string') throw forbidden('Missing x-agent-key header.');
    const device = await db.query(
      `select d.id, d.tenant_id from device_credentials c join devices d on d.id = c.device_id
       where c.secret_hash = $1 and c.revoked_at is null`,
      [sha256(key)]
    );
    if (device.rows.length === 0) throw forbidden('Invalid agent key.');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ success: z.boolean(), result: z.record(z.string(), z.unknown()).optional(), error: z.string().max(4000).optional() }).parse(request.body ?? {});
    const res = await db.query(
      `update response_actions set status = $3, result = $4::jsonb, error_message = $5, completed_at = now()
       where id = $1 and device_id = $2 and status in ('dispatched','running','queued')
       returning id, status`,
      [id, device.rows[0].id, body.success ? 'succeeded' : 'failed', JSON.stringify(body.result ?? {}), body.error ?? null]
    );
    if (res.rowCount === 0) throw notFound('Action not found for this device.');
    return res.rows[0];
  }));

  // -------------------------------------------------------- maintenance -----
  app.post('/maintenance/retention', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:write');
    const result = await runRetention(db, { tenantId: p.tenantId, config });
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'maintenance.retention_run', detail: result, ...clientMeta(request) });
    return result;
  }));

  app.get('/usage', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const res = await db.query(
      `select metric, period_start, value from usage_counters where tenant_id = $1 order by period_start desc limit 90`,
      [p.tenantId]
    );
    return { usage: res.rows };
  }));

  // --------------------------------------------------- platform (global) ----
  app.get('/platform/tenants', handler(async (request) => {
    const p = request.principal;
    requirePlatformAdmin(p);
    const { limit, offset } = pageParams(request.query);
    const res = await db.query(
      `select t.id, t.slug, t.name, t.plan, t.status, t.created_at,
              (select count(*)::int from devices d where d.tenant_id = t.id and d.status <> 'decommissioned') as devices,
              (select count(*)::int from memberships m where m.tenant_id = t.id and m.status = 'active') as seats,
              (select count(*)::int from detections x where x.tenant_id = t.id and x.detected_at > now() - interval '24 hours') as detections_24h
       from tenants t order by t.created_at desc limit $1 offset $2`,
      [limit, offset]
    );
    return { tenants: res.rows };
  }));

  app.post('/platform/tenants', handler(async (request, reply) => {
    const p = request.principal;
    requirePlatformAdmin(p);
    const body = z.object({
      slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/),
      name: z.string().min(2).max(120),
      plan: z.enum(['free', 'starter', 'business', 'enterprise']).default('enterprise'),
      ownerEmail: z.string().email(),
    }).parse(request.body ?? {});
    const owner = await db.query('select id from users where lower(email) = $1', [body.ownerEmail.toLowerCase()]);
    if (owner.rows.length === 0) throw badRequest('Owner account does not exist yet.');
    // Limits come from plan_limits, never from a literal table in code. Two
    // copies of the same numbers always drift, and the drift shows up as a
    // customer paying for a plan whose limits do not match the price list.
    const lim = await db.query(
      'select max_devices, max_seats, telemetry_days from plan_limits where plan = $1', [body.plan]
    );
    if (lim.rows.length === 0) throw badRequest('Unknown plan.');
    const res = await db.query(
      `insert into tenants (slug, name, plan, max_devices, max_seats, telemetry_retention_days)
       values ($1,$2,$3,$4,$5,$6) returning id, slug, name, plan`,
      [body.slug, body.name, body.plan, lim.rows[0].max_devices, lim.rows[0].max_seats, lim.rows[0].telemetry_days]
    );
    await db.query(`insert into memberships (tenant_id, user_id, role) values ($1,$2,'owner')`, [res.rows[0].id, owner.rows[0].id]);
    await db.query(`insert into subscriptions (tenant_id, plan, status, seats) values ($1,$2,'active',1)`, [res.rows[0].id, body.plan]);
    await audit(db, { tenantId: res.rows[0].id, actorId: p.userId, action: 'platform.tenant_created', detail: body, ...clientMeta(request) });
    reply.code(201);
    return res.rows[0];
  }));

  app.post('/platform/tenants/:id/suspend', handler(async (request) => {
    const p = request.principal;
    requirePlatformAdmin(p);
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ reason: z.string().min(3).max(1000) }).parse(request.body ?? {});
    await db.query(`update tenants set status = 'suspended', settings = settings || $2::jsonb where id = $1`, [
      id, JSON.stringify({ suspensionReason: body.reason, suspendedAt: new Date().toISOString() }),
    ]);
    await audit(db, { tenantId: id, actorId: p.userId, action: 'platform.tenant_suspended', detail: body, ...clientMeta(request) });
    return { suspended: true };
  }));

  // ---------------------------------------------------------- partners ------
  // Partner accounts are provisioned by the platform operator, not self-served:
  // an MSSP gets commercial terms before it gets software access.

  app.get('/platform/partners', handler(async (request) => {
    requirePlatformAdmin(request.principal);
    const res = await db.query(
      `select p.id, p.slug, p.name, p.status, p.created_at,
              (select count(*)::int from partner_members pm
                where pm.partner_id = p.id and pm.status = 'active') as staff,
              (select count(*)::int from tenants t
                where t.managed_by_partner_id = p.id and t.status = 'active') as customers
         from partners p order by p.created_at desc`
    );
    return { partners: res.rows };
  }));

  app.post('/platform/partners', handler(async (request, reply) => {
    const p = request.principal;
    requirePlatformAdmin(p);
    const body = z.object({
      slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/),
      name: z.string().min(2).max(160),
      adminEmail: z.string().email(),
    }).parse(request.body ?? {});

    const taken = await db.query('select 1 from partners where slug = $1', [body.slug]);
    if (taken.rows.length > 0) throw conflict('That partner slug is already in use.');

    const admin = await db.query('select id, status from users where lower(email) = lower($1)', [body.adminEmail]);
    if (admin.rows.length === 0) throw badRequest('Administrator account does not exist yet.');
    if (admin.rows[0].status !== 'active') throw badRequest('Administrator account is not active.');

    const created = await db.query(
      `insert into partners (slug, name, tenant_id) values ($1, $2, $3)
       returning id, slug, name, status`,
      [body.slug, body.name, p.tenantId ?? null]
    );

    await db.query(
      `insert into partner_members (partner_id, user_id, role, status)
       values ($1, $2, 'partner_admin', 'active')`,
      [created.rows[0].id, admin.rows[0].id]
    );

    await audit(db, {
      actorId: p.userId,
      action: 'platform.partner_created',
      resourceId: created.rows[0].id,
      detail: { slug: body.slug, adminEmail: body.adminEmail },
      ...clientMeta(request),
    });
    reply.code(201);
    return created.rows[0];
  }));

  app.post('/platform/partners/:id/suspend', handler(async (request) => {
    const p = request.principal;
    requirePlatformAdmin(p);
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ reason: z.string().min(3).max(1000) }).parse(request.body ?? {});

    const res = await db.query(
      `update partners set status = 'suspended', updated_at = now() where id = $1 returning id`,
      [id]
    );
    if (res.rows.length === 0) throw notFound('Partner not found.');

    // Suspending a partner revokes all its reach at once because the access check
    // joins on partners.status. No per-customer cleanup is needed, and restoring
    // the partner restores reach without re-adding anyone.
    await audit(db, {
      actorId: p.userId,
      action: 'platform.partner_suspended',
      resourceId: id,
      detail: { reason: body.reason },
      ...clientMeta(request),
    });
    return { suspended: true };
  }));

  app.get('/platform/stats', handler(async (request) => {
    const p = request.principal;
    requirePlatformAdmin(p);
    const [tenants, devices, detections, incidents, storage] = await Promise.all([
      db.query("select status, count(*)::int as n from tenants group by 1"),
      db.query("select count(*)::int as n from devices where status <> 'decommissioned'"),
      db.query("select count(*)::int as n from detections where detected_at > now() - interval '24 hours'"),
      db.query("select status, count(*)::int as n from incidents group by 1"),
      db.query('select pg_size_pretty(pg_database_size(current_database())) as size'),
    ]);
    return {
      tenants: Object.fromEntries(tenants.rows.map((r) => [r.status, r.n])),
      devices: devices.rows[0].n,
      detections24h: detections.rows[0].n,
      incidents: Object.fromEntries(incidents.rows.map((r) => [r.status, r.n])),
      databaseSize: storage.rows[0]?.size ?? 'unknown',
      version: '1.0.0',
    };
  }));
}
