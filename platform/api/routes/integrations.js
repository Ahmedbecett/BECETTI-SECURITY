/**
 * Integrations: outbound webhooks (with HMAC-signed payloads) and notification
 * channels (email/Slack/Teams/PagerDuty/webhook). Delivery is asynchronous
 * through webhook_deliveries; this API manages configuration and visibility.
 *
 *   GET    /webhooks               list
 *   POST   /webhooks               create (secret returned once)
 *   PATCH  /webhooks/:id           update
 *   DELETE /webhooks/:id           delete
 *   POST   /webhooks/:id/test      enqueue a test delivery (signed)
 *   GET    /webhooks/:id/deliveries  delivery history
 *   GET    /channels               list notification channels
 *   POST   /channels               create
 *   PATCH  /channels/:id           update
 *   DELETE /channels/:id           delete
 */
import { z } from 'zod';
import { handler, badRequest, conflict, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { generateToken, sha256 } from '../lib/password.js';
import { audit, clientMeta } from '../lib/audit.js';

const EVENT_NAMES = [
  'detection.created', 'incident.created', 'incident.closed', 'device.enrolled',
  'device.isolated', 'playbook.notify', 'intel.updated', 'report.ready',
];

export default async function integrationRoutes(app) {
  const { db, cryptoBox } = app.deps;

  // ------------------------------------------------------------ webhooks ---
  app.get('/webhooks', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:read');
    const res = await db.query(
      `select id, name, url, events, enabled, created_at, last_delivery_at, failure_count from webhooks
       where tenant_id = $1 order by created_at desc`,
      [p.tenantId]
    );
    return { webhooks: res.rows };
  }));

  app.post('/webhooks', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const body = z.object({
      name: z.string().min(2).max(120),
      url: z.string().url().startsWith('https://', { message: 'Webhook URLs must use HTTPS.' }),
      events: z.array(z.enum(EVENT_NAMES)).min(1).max(20),
      enabled: z.boolean().default(true),
    }).parse(request.body ?? {});

    const secret = generateToken('whk', 24);
    const res = await db.query(
      `insert into webhooks (tenant_id, name, url, secret_hash, secret_enc, events, enabled, created_by)
       values ($1,$2,$3,$4,$5,$6::text[],$7,$8) returning id, created_at`,
      [p.tenantId, body.name, body.url, sha256(secret), cryptoBox.encrypt(secret), body.events, body.enabled, p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'integration.webhook_created', resourceId: res.rows[0].id, ...clientMeta(request) });
    reply.code(201);
    return {
      id: res.rows[0].id,
      secret,
      signingHeader: 'X-Becetti-Signature',
      signatureFormat: 'sha256=<hex hmac of raw body>',
      warning: 'The signing secret is shown once. Verify it in your receiver to authenticate deliveries.',
    };
  }));

  app.patch('/webhooks/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      name: z.string().min(2).max(120).optional(),
      url: z.string().url().startsWith('https://').optional(),
      events: z.array(z.enum(EVENT_NAMES)).min(1).max(20).optional(),
      enabled: z.boolean().optional(),
    }).parse(request.body ?? {});
    const sets = [];
    const bag = [];
    const set = (col, value) => { bag.push(value); sets.push(`${col} = $${bag.length}`); };
    if (body.name) set('name', body.name);
    if (body.url) set('url', body.url);
    if (body.events) set('events', body.events);
    if (body.enabled !== undefined) set('enabled', body.enabled);
    if (sets.length === 0) throw badRequest('Nothing to update.');
    bag.push(id, p.tenantId);
    const res = await db.query(`update webhooks set ${sets.join(', ')} where id = $${bag.length - 1} and tenant_id = $${bag.length}`, bag);
    if (res.rowCount === 0) throw notFound('Webhook not found.');
    return { ok: true };
  }));

  app.delete('/webhooks/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('delete from webhooks where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Webhook not found.');
    return { deleted: true };
  }));

  app.post('/webhooks/:id/test', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const hook = await db.query('select id, url from webhooks where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (hook.rows.length === 0) throw notFound('Webhook not found.');
    const delivery = await db.query(
      `insert into webhook_deliveries (tenant_id, webhook_id, event, payload)
       values ($1,$2,'test',$3::jsonb) returning id`,
      [p.tenantId, id, JSON.stringify({ event: 'test', message: 'BECETTI test delivery', at: new Date().toISOString() })]
    );
    reply.code(202);
    return { enqueued: true, deliveryId: delivery.rows[0].id };
  }));

  app.get('/webhooks/:id/deliveries', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query(
      `select id, event, status, attempts, last_status_code, last_error, delivered_at, created_at
       from webhook_deliveries where webhook_id = $1 and tenant_id = $2 order by created_at desc limit 100`,
      [id, p.tenantId]
    );
    return { deliveries: res.rows };
  }));

  // --------------------------------------------------------- channels -----
  const CHANNELS = ['email', 'slack', 'teams', 'pagerduty', 'webhook', 'sms'];

  app.get('/channels', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:read');
    const res = await db.query(
      `select id, kind, target, config, min_severity, enabled, created_at from notification_channels
       where tenant_id = $1 order by created_at desc`,
      [p.tenantId]
    );
    return { channels: res.rows };
  }));

  app.post('/channels', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const body = z.object({
      kind: z.enum(CHANNELS),
      target: z.string().min(3).max(512),
      config: z.record(z.string(), z.unknown()).optional(),
      minSeverity: z.enum(['info', 'low', 'medium', 'high', 'critical']).default('high'),
      enabled: z.boolean().default(true),
    }).parse(request.body ?? {});
    const res = await db.query(
      `insert into notification_channels (tenant_id, kind, target, config, min_severity, enabled)
       values ($1,$2,$3,$4::jsonb,$5,$6) returning id, created_at`,
      [p.tenantId, body.kind, body.target, JSON.stringify(body.config ?? {}), body.minSeverity, body.enabled]
    );
    reply.code(201);
    return res.rows[0];
  }));

  app.patch('/channels/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      target: z.string().min(3).max(512).optional(),
      config: z.record(z.string(), z.unknown()).optional(),
      minSeverity: z.enum(['info', 'low', 'medium', 'high', 'critical']).optional(),
      enabled: z.boolean().optional(),
    }).parse(request.body ?? {});
    const sets = [];
    const bag = [];
    const set = (col, value) => { bag.push(value); sets.push(`${col} = $${bag.length}`); };
    if (body.target) set('target', body.target);
    if (body.config) set('config', JSON.stringify(body.config));
    if (body.minSeverity) set('min_severity', body.minSeverity);
    if (body.enabled !== undefined) set('enabled', body.enabled);
    if (sets.length === 0) throw badRequest('Nothing to update.');
    bag.push(id, p.tenantId);
    const res = await db.query(`update notification_channels set ${sets.join(', ')} where id = $${bag.length - 1} and tenant_id = $${bag.length}`, bag);
    if (res.rowCount === 0) throw notFound('Channel not found.');
    return { ok: true };
  }));

  app.delete('/channels/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'integrations:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('delete from notification_channels where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Channel not found.');
    return { deleted: true };
  }));
}
