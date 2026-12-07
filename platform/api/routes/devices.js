/**
 * Device fleet management.
 *
 *   GET    /                         list devices (filter/sort/paginate)
 *   POST   /enroll                   enroll a device, returns its one-time agent key
 *   GET    /:id                      device detail incl. posture + risk factors
 *   PATCH  /:id                      rename, retag, regroup, set criticality
 *   DELETE /:id                      decommission (soft: status='decommissioned')
 *   POST   /:id/isolate              network-isolate via the response queue
 *   POST   /:id/release              release isolation
 *   POST   /:id/actions              enqueue an arbitrary response action
 *   GET    /:id/actions              action history
 *   POST   /:id/checkin              agent heartbeat (agent key auth)
 *   GET    /:id/policy               resolved effective policy for the agent
 */
import { z } from 'zod';
import { handler, badRequest, conflict, forbidden, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { generateToken, sha256 } from '../lib/password.js';
import { audit, clientMeta } from '../lib/audit.js';
import { pageParams, camelize, orderBy } from '../lib/repository.js';

const ACTION_TYPES = [
  'isolate', 'release', 'kill_process', 'quarantine_file', 'full_scan', 'yara_scan',
  'collect_triage', 'collect_forensics', 'update_signatures', 'restart_agent',
  'disable_usb', 'flush_dns', 'remove_scheduled_task', 'prefetch_scan',
];
// Actions that change the security posture of a host require four-eyes approval.
const APPROVAL_REQUIRED = new Set(['isolate', 'kill_process', 'quarantine_file', 'disable_usb', 'restart_agent']);

const SORTERS = {
  risk: 'd.risk_score desc, d.last_seen_at desc',
  recent: 'd.last_seen_at desc nulls last',
  hostname: 'lower(d.hostname) asc',
  created: 'd.created_at desc',
};

export default async function deviceRoutes(app) {
  const { db } = app.deps;

  const getDevice = async (tenantId, id) => {
    const res = await db.query('select * from devices where id = $1 and tenant_id = $2', [id, tenantId]);
    if (res.rows.length === 0) throw notFound('Device not found.');
    return res.rows[0];
  };

  // ------------------------------------------------------------- list ------
  app.get('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:read');
    const { limit, offset } = pageParams(request.query);
    const q = request.query;
    const where = ['d.tenant_id = $1', "d.status <> 'decommissioned'"];
    const bag = [p.tenantId];
    if (q.status) { bag.push(q.status); where.push(`d.status = $${bag.length}`); }
    if (q.platform) { bag.push(q.platform); where.push(`d.platform = $${bag.length}`); }
    if (q.group) { bag.push(q.group); where.push(`d.group_name = $${bag.length}`); }
    if (q.tag) { bag.push(q.tag); where.push(`$${bag.length} = any(d.tags)`); }
    if (q.search) {
      bag.push(`%${String(q.search).toLowerCase()}%`);
      where.push(`lower(d.hostname) like $${bag.length}`);
    }
    if (q.minRisk) { bag.push(Number(q.minRisk)); where.push(`d.risk_score >= $${bag.length}`); }
    const order = orderBy(typeof q.sort === 'string' ? q.sort : 'risk', SORTERS, SORTERS.risk);
    bag.push(limit);
    const limitIdx = bag.length;
    bag.push(offset);

    const rows = await db.query(
      `select d.id, d.device_key, d.hostname, d.platform, d.os_version, d.agent_version,
              d.status, d.risk_score, d.posture_score, d.tags, d.group_name, d.last_seen_at,
              d.last_ip, d.created_at, d.isolation_reason,
              (select count(*)::int from detections x where x.device_id = d.id and x.suppressed = false and x.detected_at > now() - interval '24 hours') as detections_24h
       from devices d where ${where.join(' and ')}
       order by ${order} limit $${limitIdx} offset $${bag.length}`,
      bag
    );
    const total = await db.query(`select count(*)::int as n from devices d where ${where.join(' and ')}`, bag.slice(0, -2));
    return { devices: rows.rows.map((r) => ({ ...camelize(r), detections24h: r.detections_24h })), total: total.rows[0].n, limit, offset };
  }));

  // ----------------------------------------------------------- enroll ------
  app.post('/enroll', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const body = z.object({
      deviceKey: z.string().min(8).max(128),
      hostname: z.string().min(1).max(253),
      platform: z.enum(['windows', 'macos', 'linux']),
      osVersion: z.string().max(128).optional(),
      osBuild: z.string().max(64).optional(),
      architecture: z.enum(['x64', 'arm64', 'x86']).optional(),
      agentVersion: z.string().max(32).optional(),
      group: z.string().max(120).optional(),
      tags: z.array(z.string().max(40)).max(30).optional(),
      inventory: z.record(z.string(), z.unknown()).optional(),
    }).parse(request.body ?? {});

    const tenant = await db.query('select max_devices from tenants where id = $1', [p.tenantId]);
    const count = await db.query(
      "select count(*)::int as n from devices where tenant_id = $1 and status <> 'decommissioned'",
      [p.tenantId]
    );
    if (count.rows[0].n >= tenant.rows[0].max_devices) throw conflict('Device limit reached for this plan.');

    const existing = await db.query('select id from devices where tenant_id = $1 and device_key = $2', [p.tenantId, body.deviceKey]);
    if (existing.rows.length > 0) throw conflict('This device key is already enrolled. Rotate its credential instead.');

    const agentKey = generateToken('dk', 32);
    const result = await db.tx(async (tx) => {
      const dev = await tx.query(
        `insert into devices (tenant_id, device_key, hostname, platform, os_version, os_build, architecture,
                              agent_version, group_name, tags, inventory, status, last_seen_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,'online', now())
         returning id, hostname, platform, created_at`,
        [p.tenantId, body.deviceKey, body.hostname, body.platform, body.osVersion ?? null, body.osBuild ?? null,
         body.architecture ?? null, body.agentVersion ?? null, body.group ?? null, body.tags ?? [],
         JSON.stringify(body.inventory ?? {})]
      );
      await tx.query(
        `insert into device_credentials (device_id, secret_hash, expires_at)
         values ($1, $2, now() + interval '180 days')`,
        [dev.rows[0].id, sha256(agentKey)]
      );
      return dev.rows[0];
    });

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'device.enrolled', resourceId: result.id,
      detail: { hostname: body.hostname }, ...clientMeta(request) });

    reply.code(201);
    return {
      device: { id: result.id, hostname: result.hostname, platform: result.platform },
      agentKey,
      ingestUrl: '/api/v1/ingest/agent',
      warning: 'Store the agent key in the device secret store; it is shown once.',
    };
  }));

  // ----------------------------------------------------------- detail ------
  app.get('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const device = await getDevice(p.tenantId, id);

    const [posture, risk, detections, actions, asset] = await Promise.all([
      db.query(
        `select distinct on (check_id) check_id, title, status, severity, weight, remediation, evaluated_at
         from posture_checks where device_id = $1 order by check_id, evaluated_at desc`,
        [id]
      ),
      db.query(
        `select factor, weight, detail, created_at, expires_at from risk_factors
         where device_id = $1 and (expires_at is null or expires_at > now()) order by created_at desc limit 50`,
        [id]
      ),
      db.query(
        `select id, rule_name, severity, detected_at, status from detections
         where device_id = $1 and suppressed = false order by detected_at desc limit 20`,
        [id]
      ),
      db.query(
        `select id, action_type, status, created_at, completed_at, error_message from response_actions
         where device_id = $1 order by created_at desc limit 20`,
        [id]
      ),
      db.query('select criticality, owner, department, data_classification, notes from asset_context where device_id = $1', [id]),
    ]);

    return {
      ...camelize(device),
      posture: posture.rows.map(camelize),
      riskFactors: risk.rows.map(camelize),
      recentDetections: detections.rows.map(camelize),
      recentActions: actions.rows.map(camelize),
      assetContext: asset.rows[0] ? camelize(asset.rows[0]) : null,
    };
  }));

  // ------------------------------------------------------------ update -----
  app.patch('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    await getDevice(p.tenantId, id);
    const body = z.object({
      hostname: z.string().min(1).max(253).optional(),
      group: z.string().max(120).nullable().optional(),
      tags: z.array(z.string().max(40)).max(30).optional(),
      assetContext: z.object({
        criticality: z.enum(['low', 'standard', 'high', 'critical', 'crown_jewel']),
        owner: z.string().max(120).optional(),
        department: z.string().max(120).optional(),
        dataClassification: z.enum(['public', 'internal', 'confidential', 'restricted']).optional(),
        notes: z.string().max(4000).optional(),
      }).optional(),
    }).parse(request.body ?? {});

    const updates = [];
    const bag = [];
    if (body.hostname) { bag.push(body.hostname); updates.push(`hostname = $${bag.length}`); }
    if (body.group !== undefined) { bag.push(body.group); updates.push(`group_name = $${bag.length}`); }
    if (body.tags) { bag.push(body.tags); updates.push(`tags = $${bag.length}`); }
    if (updates.length > 0) {
      bag.push(id, p.tenantId);
      await db.query(`update devices set ${updates.join(', ')} where id = $${bag.length - 1} and tenant_id = $${bag.length}`, bag);
    }
    if (body.assetContext) {
      const a = body.assetContext;
      await db.query(
        `insert into asset_context (tenant_id, device_id, criticality, owner, department, data_classification, notes)
         values ($1,$2,$3,$4,$5,$6,$7)
         on conflict (device_id) do update set criticality = excluded.criticality, owner = excluded.owner,
           department = excluded.department, data_classification = excluded.data_classification, notes = excluded.notes, updated_at = now()`,
        [p.tenantId, id, a.criticality, a.owner ?? null, a.department ?? null, a.dataClassification ?? null, a.notes ?? null]
      );
    }
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'device.updated', resourceId: id, detail: body, ...clientMeta(request) });
    return { ok: true };
  }));

  app.delete('/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:decommission');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    await getDevice(p.tenantId, id);
    await db.query(
      `update devices set status = 'decommissioned' where id = $1 and tenant_id = $2`,
      [id, p.tenantId]
    );
    await db.query('update device_credentials set revoked_at = now() where device_id = $1 and revoked_at is null', [id]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'device.decommissioned', resourceId: id, ...clientMeta(request) });
    return { decommissioned: true };
  }));

  // ---------------------------------------------------- isolate/release ----
  const enqueueAction = async (p, deviceId, actionType, params, request, { autoApprove = false } = {}) => {
    const needsApproval = !autoApprove && APPROVAL_REQUIRED.has(actionType);
    const res = await db.query(
      `insert into response_actions (tenant_id, device_id, action_type, params, requested_by, approval_required, status)
       values ($1,$2,$3,$4::jsonb,$5,$6,$7)
       returning id, status, expires_at`,
      [p.tenantId, deviceId, actionType, JSON.stringify(params ?? {}), p.userId, needsApproval,
       needsApproval ? 'awaiting_approval' : 'queued']
    );
    await audit(db, {
      tenantId: p.tenantId, actorId: p.userId, action: `response.${actionType}`,
      resourceType: 'device', resourceId: deviceId, detail: { actionId: res.rows[0].id, params },
      ...clientMeta(request),
    });
    return res.rows[0];
  };

  app.post('/:id/isolate', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:isolate');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ reason: z.string().min(3).max(500), bypassApproval: z.boolean().optional() }).parse(request.body ?? {});
    const device = await getDevice(p.tenantId, id);
    if (device.status === 'isolated') throw conflict('Device is already isolated.');
    const action = await enqueueAction(p, id, 'isolate', { reason: body.reason }, request, {
      autoApprove: body.bypassApproval === true && p.role === 'owner',
    });
    await db.query(`update devices set isolation_reason = $2 where id = $1`, [id, body.reason]);
    return { action, status: action.status === 'awaiting_approval' ? 'awaiting_approval' : 'queued' };
  }));

  app.post('/:id/release', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:isolate');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const device = await getDevice(p.tenantId, id);
    if (device.status !== 'isolated') throw conflict('Device is not isolated.');
    const action = await enqueueAction(p, id, 'release', {}, request, { autoApprove: true });
    await db.query(`update devices set isolation_reason = null where id = $1`, [id]);
    return { action };
  }));

  app.post('/:id/actions', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'respond:execute');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    await getDevice(p.tenantId, id);
    const body = z.object({
      action: z.enum(ACTION_TYPES),
      params: z.record(z.string(), z.unknown()).optional(),
      ttlSeconds: z.number().int().min(30).max(86400).optional(),
    }).parse(request.body ?? {});
    if (body.action === 'isolate' || body.action === 'release') {
      throw badRequest('Use the dedicated isolate/release endpoints for network actions.');
    }
    const action = await enqueueAction(p, id, body.action, body.params, request);
    if (body.ttlSeconds) {
      await db.query(`update response_actions set expires_at = now() + ($2::int * interval '1 second') where id = $1`, [action.id, body.ttlSeconds]);
    }
    return { action };
  }));

  app.get('/:id/actions', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    await getDevice(p.tenantId, id);
    const res = await db.query(
      `select id, action_type, params, status, requested_by, approved_by, result, error_message,
              dispatched_at, completed_at, expires_at, created_at
       from response_actions where device_id = $1 and tenant_id = $2 order by created_at desc limit 100`,
      [id, p.tenantId]
    );
    return { actions: res.rows.map(camelize) };
  }));

  // ----------------------------------------------------- agent endpoints ---
  // These are authenticated by the per-device key in `x-agent-key`, resolved by
  // the ingest route; here we expose check-in and policy pull using the same key.
  const resolveAgent = async (request) => {
    const key = request.headers['x-agent-key'];
    if (typeof key !== 'string' || !key.startsWith('dk_')) throw forbidden('Missing x-agent-key header.');
    const res = await db.query(
      `select c.id as credential_id, d.* from device_credentials c join devices d on d.id = c.device_id
       where c.secret_hash = $1 and c.revoked_at is null and (c.expires_at is null or c.expires_at > now())`,
      [sha256(key)]
    );
    if (res.rows.length === 0) throw forbidden('Invalid agent key.');
    return res.rows[0];
  };

  app.post('/:id/checkin', handler(async (request) => {
    const device = await resolveAgent(request);
    const body = z.object({
      agentVersion: z.string().max(32),
      configVersion: z.number().int().min(0).default(0),
      uptimeSeconds: z.number().int().min(0).optional(),
      activeProtections: z.record(z.string(), z.union([z.boolean(), z.string(), z.number()])).optional(),
      inventory: z.record(z.string(), z.unknown()).optional(),
    }).parse(request.body ?? {});

    await db.tx(async (tx) => {
      await tx.query(
        `insert into agent_checkins (tenant_id, device_id, agent_version, config_version, uptime_seconds, active_protections)
         values ($1,$2,$3,$4,$5,$6::jsonb)`,
        [device.tenant_id, device.id, body.agentVersion, body.configVersion, body.uptimeSeconds ?? null,
         JSON.stringify(body.activeProtections ?? {})]
      );
      await tx.query(
        `update devices set last_seen_at = now(), agent_version = $2,
           status = case when status = 'offline' then 'online' else status end
         where id = $1`,
        [device.id, body.agentVersion]
      );
      if (body.inventory) {
        await tx.query('update devices set inventory = $2::jsonb where id = $1', [device.id, JSON.stringify(body.inventory)]);
      }
    });

    const pending = await db.query(
      `select id, action_type, params, expires_at from response_actions
       where device_id = $1 and status = 'queued' and expires_at > now() order by created_at asc`,
      [device.id]
    );
    if (pending.rows.length > 0) {
      await db.query(
        `update response_actions set status = 'dispatched', dispatched_at = now()
         where id = any($1::uuid[])`,
        [pending.rows.map((r) => r.id)]
      );
    }
    return {
      ok: true,
      // `type` is the field the shipped Windows agent deserialises into
      // PlatformPendingAction; `action` is kept for the existing web clients so
      // the contract change is additive rather than breaking.
      pendingActions: pending.rows.map((r) => ({
        id: r.id,
        type: r.action_type,
        action: r.action_type,
        params: r.params,
        expiresAt: r.expires_at,
      })),
    };
  }));

  app.get('/:id/policy', handler(async (request) => {
    const device = await resolveAgent(request);
    const policies = await db.query(
      `select p.id, p.name, p.payload, p.version, p.target
       from agent_policies p where p.tenant_id = $1 and p.enabled`,
      [device.tenant_id]
    );
    const applicable = policies.rows.filter((row) => targetMatches(row.target, device));
    return {
      deviceId: device.id,
      policies: applicable.map((p) => ({ id: p.id, name: p.name, version: p.version, payload: p.payload })),
      evaluatedAt: new Date().toISOString(),
    };
  }));
}

function targetMatches(target, device) {
  if (!target || target.kind === 'all') return true;
  if (target.kind === 'group') return device.group_name === target.value;
  if (target.kind === 'tag') return Array.isArray(device.tags) && device.tags.includes(target.value);
  if (target.kind === 'devices') return Array.isArray(target.value) && target.value.includes(device.id);
  return false;
}

export const __test__ = { targetMatches, APPROVAL_REQUIRED };
