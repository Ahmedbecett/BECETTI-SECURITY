/**
 * Tenant administration: profile, team memberships, invitations, API keys,
 * entitlements, audit log access and tamper-evidence verification.
 *
 * All routes operate strictly inside the caller's tenant (`request.principal`
 * supplies it); there is no tenant id in any request body.
 */
import { z } from 'zod';
import { handler, badRequest, conflict, forbidden, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { generateToken, sha256, validatePassword, hashPassword } from '../lib/password.js';
import { audit, clientMeta, verifyChain } from '../lib/audit.js';
import { pageParams, decodeCursor, encodeCursor } from '../lib/repository.js';

const ROLE = z.enum(['owner', 'admin', 'analyst', 'responder', 'viewer', 'auditor']);

export default async function tenantRoutes(app) {
  const { db, cryptoBox } = app.deps;

  // ------------------------------------------------------------- profile ---
  app.get('/tenant', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const res = await db.query(
      `select t.*, s.plan as subscription_plan, s.status as subscription_status,
              s.seats, s.current_period_end,
              (select count(*)::int from devices d where d.tenant_id = t.id and d.status <> 'decommissioned') as device_count,
              (select count(*)::int from memberships m where m.tenant_id = t.id and m.status = 'active') as seat_count
       from tenants t left join subscriptions s on s.tenant_id = t.id
       where t.id = $1`,
      [p.tenantId]
    );
    const t = res.rows[0];
    if (!t) throw notFound('Tenant not found.');
    return {
      id: t.id,
      slug: t.slug,
      name: t.name,
      plan: t.plan,
      region: t.region,
      status: t.status,
      settings: t.settings,
      limits: {
        maxDevices: t.max_devices,
        maxSeats: t.max_seats,
        telemetryRetentionDays: t.telemetry_retention_days,
      },
      usage: { devices: t.device_count, seats: t.seat_count },
      subscription: t.subscription_plan
        ? { plan: t.subscription_plan, status: t.subscription_status, seats: t.seats, currentPeriodEnd: t.current_period_end }
        : null,
      createdAt: t.created_at,
    };
  }));

  app.patch('/tenant', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:write');
    const body = z
      .object({
        name: z.string().min(2).max(120).optional(),
        region: z.enum(['eu', 'us', 'me', 'ap', 'au']).optional(),
        settings: z.record(z.string(), z.unknown()).optional(),
        telemetryRetentionDays: z.number().int().min(7).max(3650).optional(),
      })
      .parse(request.body ?? {});

    const updates = [];
    const bag = [];
    if (body.name) {
      bag.push(body.name);
      updates.push(`name = $${bag.length}`);
    }
    if (body.region) {
      bag.push(body.region);
      updates.push(`region = $${bag.length}`);
    }
    if (body.settings) {
      bag.push(JSON.stringify(body.settings));
      updates.push(`settings = $${bag.length}::jsonb`);
    }
    if (body.telemetryRetentionDays) {
      bag.push(body.telemetryRetentionDays);
      updates.push(`telemetry_retention_days = $${bag.length}`);
    }
    if (updates.length === 0) throw badRequest('No supported fields to update.');
    bag.push(p.tenantId);
    const res = await db.query(
      `update tenants set ${updates.join(', ')} where id = $${bag.length} returning id, name, region, settings, telemetry_retention_days`,
      bag
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'tenant.updated', detail: body, ...clientMeta(request) });
    return res.rows[0];
  }));

  // ----------------------------------------------------------- members -----
  app.get('/members', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'members:read');
    const res = await db.query(
      `select m.id, m.role, m.status, m.created_at, u.id as user_id, u.email, u.display_name,
              u.last_login_at, u.mfa_enabled
       from memberships m join users u on u.id = m.user_id
       where m.tenant_id = $1 order by m.created_at asc`,
      [p.tenantId]
    );
    return {
      members: res.rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        email: r.email,
        displayName: r.display_name,
        role: r.role,
        status: r.status,
        mfaEnabled: r.mfa_enabled,
        lastLoginAt: r.last_login_at,
        joinedAt: r.created_at,
      })),
    };
  }));

  app.patch('/members/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'members:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ role: ROLE.optional(), status: z.enum(['active', 'suspended']).optional() }).parse(request.body ?? {});
    if (!body.role && !body.status) throw badRequest('Nothing to update.');

    const target = await db.query('select id, role, user_id from memberships where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (target.rows.length === 0) throw notFound('Member not found.');
    if (target.rows[0].role === 'owner' && p.role !== 'owner') throw forbidden('Only an owner can modify another owner.');

    // Never allow removing the last owner.
    if (body.role && body.role !== 'owner' && target.rows[0].role === 'owner') {
      const owners = await db.query(
        `select count(*)::int as n from memberships where tenant_id = $1 and role = 'owner' and status = 'active'`,
        [p.tenantId]
      );
      if (owners.rows[0].n <= 1) throw badRequest('A workspace must retain at least one active owner.');
    }

    const res = await db.query(
      `update memberships set role = coalesce($3, role), status = coalesce($4, status)
       where id = $1 and tenant_id = $2
       returning id, role, status`,
      [id, p.tenantId, body.role ?? null, body.status ?? null]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'member.updated', resourceId: id, detail: body, ...clientMeta(request) });
    return res.rows[0];
  }));

  app.delete('/members/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'members:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const target = await db.query('select id, role, user_id from memberships where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (target.rows.length === 0) throw notFound('Member not found.');
    if (target.rows[0].user_id === p.userId) throw badRequest('Use "leave workspace" to remove yourself.');
    if (target.rows[0].role === 'owner') {
      const owners = await db.query(
        `select count(*)::int as n from memberships where tenant_id = $1 and role = 'owner' and status = 'active'`,
        [p.tenantId]
      );
      if (owners.rows[0].n <= 1) throw badRequest('A workspace must retain at least one active owner.');
    }
    await db.query('delete from memberships where id = $1 and tenant_id = $2', [id, p.tenantId]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'member.removed', resourceId: id, ...clientMeta(request) });
    return { removed: true };
  }));

  // ------------------------------------------------------- invitations -----
  app.post('/invitations', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'members:invite');
    const body = z.object({ email: z.string().email(), role: ROLE.default('analyst') }).parse(request.body ?? {});
    if (body.role === 'owner' && p.role !== 'owner') throw forbidden('Only an owner can invite another owner.');

    const tenant = await db.query('select max_seats from tenants where id = $1', [p.tenantId]);
    const seats = await db.query(
      `select count(*)::int as n from memberships where tenant_id = $1 and status in ('active','invited')`,
      [p.tenantId]
    );
    if (seats.rows[0].n >= tenant.rows[0].max_seats) throw conflict('Seat limit reached for this plan.');

    const raw = generateToken('inv', 24);
    const res = await db.query(
      `insert into invitations (tenant_id, email, role, token_hash, invited_by, expires_at)
       values ($1, $2, $3, $4, $5, now() + interval '7 days')
       on conflict (tenant_id, lower(email)) where accepted_at is null
       do update set role = excluded.role, token_hash = excluded.token_hash, expires_at = excluded.expires_at
       returning id, email, role, expires_at`,
      [p.tenantId, body.email.toLowerCase(), body.role, sha256(raw), p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'member.invited', detail: { email: body.email, role: body.role }, ...clientMeta(request) });
    return {
      invitation: res.rows[0],
      // The caller distributes the link; email delivery is an integration concern.
      acceptUrl: `/invite/${raw}`,
      token: app.deps.config.production ? undefined : raw,
    };
  }));

  app.get('/invitations', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'members:read');
    const res = await db.query(
      `select id, email, role, expires_at, accepted_at, created_at from invitations
       where tenant_id = $1 order by created_at desc limit 100`,
      [p.tenantId]
    );
    return { invitations: res.rows };
  }));

  app.delete('/invitations/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'members:invite');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('delete from invitations where id = $1 and tenant_id = $2 and accepted_at is null', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Invitation not found.');
    return { revoked: true };
  }));

  /** Accepting an invitation is public (the token is the credential). */
  app.post('/invitations/accept', handler(async (request) => {
    const body = z
      .object({
        token: z.string().min(10),
        password: z.string().min(1).max(128).optional(),
        displayName: z.string().min(1).max(120).optional(),
      })
      .parse(request.body ?? {});
    const res = await db.query(
      `select i.id, i.tenant_id, i.email, i.role, i.expires_at, i.accepted_at, t.name as tenant_name
       from invitations i join tenants t on t.id = i.tenant_id
       where i.token_hash = $1`,
      [sha256(body.token)]
    );
    const invite = res.rows[0];
    if (!invite || invite.accepted_at) throw badRequest('Invitation is invalid or already used.');
    if (new Date(invite.expires_at) < new Date()) throw badRequest('Invitation expired.');

    let userId;
    const existing = await db.query('select id, status from users where lower(email) = $1', [invite.email]);
    if (existing.rows.length > 0) {
      userId = existing.rows[0].id;
      if (existing.rows[0].status !== 'active') throw forbidden('Account is disabled.');
    } else {
      if (!body.password) throw badRequest('A password is required to create the account.');
      const problem = validatePassword(body.password, invite.email);
      if (problem) throw badRequest(`Password rejected: ${problem}.`, { reason: problem });
      const created = await db.query(
        `insert into users (email, password_hash, display_name) values ($1, $2, $3) returning id`,
        [invite.email, await hashPassword(body.password), body.displayName ?? invite.email.split('@')[0]]
      );
      userId = created.rows[0].id;
    }

    await db.tx(async (tx) => {
      await tx.query(
        `insert into memberships (tenant_id, user_id, role, status) values ($1, $2, $3, 'active')
         on conflict (tenant_id, user_id) do update set role = excluded.role, status = 'active'`,
        [invite.tenant_id, userId, invite.role]
      );
      await tx.query('update invitations set accepted_at = now() where id = $1', [invite.id]);
    });

    await audit(db, { tenantId: invite.tenant_id, actorId: userId, action: 'member.joined', detail: { role: invite.role }, ...clientMeta(request) });
    return { ok: true, tenantId: invite.tenant_id, tenantName: invite.tenant_name, role: invite.role };
  }));

  // ------------------------------------------------------------ api keys ---
  app.post('/api-keys', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'keys:write');
    const body = z
      .object({
        name: z.string().min(1).max(120),
        scopes: z.array(z.string()).min(1).max(20).default(['read']),
        expiresInDays: z.number().int().min(1).max(3650).optional(),
      })
      .parse(request.body ?? {});
    const allowedScopes = new Set(['*', 'read', 'write', 'ingest', 'hunt', 'respond', 'devices', 'detections', 'incidents', 'intel', 'rules', 'reports']);
    for (const s of body.scopes) {
      if (!allowedScopes.has(s)) throw badRequest(`Unknown API key scope: ${s}`);
    }
    if (body.scopes.includes('*') && p.role !== 'owner') throw forbidden('Only an owner can mint wildcard keys.');

    const raw = generateToken('bck', 32);
    const prefix = raw.slice(0, 12);
    const res = await db.query(
      `insert into api_keys (tenant_id, name, prefix, key_hash, scopes, created_by, expires_at)
       values ($1, $2, $3, $4, $5, $6, case when $7::int is null then null else now() + ($7::int * interval '1 day') end)
       returning id, name, prefix, scopes, expires_at, created_at`,
      [p.tenantId, body.name, prefix, sha256(raw), body.scopes, p.userId, body.expiresInDays ?? null]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'apikey.created', resourceId: res.rows[0].id, detail: { name: body.name, scopes: body.scopes }, ...clientMeta(request) });
    return { apiKey: raw, ...res.rows[0], warning: 'The full key is shown once. Store it in a secret manager.' };
  }));

  app.get('/api-keys', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'keys:read');
    const res = await db.query(
      `select id, name, prefix, scopes, last_used_at, expires_at, revoked_at, created_at
       from api_keys where tenant_id = $1 order by created_at desc`,
      [p.tenantId]
    );
    return { keys: res.rows };
  }));

  app.delete('/api-keys/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'keys:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query('update api_keys set revoked_at = now() where id = $1 and tenant_id = $2 and revoked_at is null', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('API key not found.');
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'apikey.revoked', resourceId: id, ...clientMeta(request) });
    return { revoked: true };
  }));

  // ------------------------------------------------------------- audit -----
  app.get('/audit', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'audit:read');
    const { limit, offset } = pageParams(request.query, { defaultLimit: 100, maxLimit: 500 });
    const cursor = decodeCursor(request.query.cursor);
    const action = typeof request.query.action === 'string' ? request.query.action : null;
    const bag = [p.tenantId];
    let where = 'where tenant_id = $1';
    if (action) {
      bag.push(action);
      where += ` and action = $${bag.length}`;
    }
    if (cursor?.id) {
      bag.push(Number(cursor.id));
      where += ` and id < $${bag.length}`;
    }
    bag.push(limit);
    const res = await db.query(
      `select id, actor_type, actor_id, action, resource_type, resource_id, detail, ip_address, created_at
       from audit_log ${where} order by id desc limit $${bag.length}`,
      bag
    );
    const last = res.rows[res.rows.length - 1];
    return {
      entries: res.rows.map((r) => ({
        id: Number(r.id),
        actorType: r.actor_type,
        actorId: r.actor_id,
        action: r.action,
        resourceType: r.resource_type,
        resourceId: r.resource_id,
        detail: r.detail,
        ipAddress: r.ip_address,
        at: r.created_at,
      })),
      nextCursor: res.rows.length === limit && last ? encodeCursor({ id: Number(last.id) }) : null,
      offset,
    };
  }));

  app.post('/audit/verify', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'audit:read');
    const result = await verifyChain(db, p.tenantId);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'audit.chain_verified', detail: result, ...clientMeta(request) });
    return result;
  }));

  // ------------------------------------------------------ entitlements -----
  app.get('/entitlements', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'tenant:read');
    const res = await db.query('select feature, enabled, limits from entitlements where tenant_id = $1', [p.tenantId]);
    const map = {};
    for (const r of res.rows) map[r.feature] = { enabled: r.enabled, limits: r.limits };
    return { plan: await currentPlan(db, p.tenantId), entitlements: map };
  }));
}

async function currentPlan(db, tenantId) {
  const r = await db.query('select plan from tenants where id = $1', [tenantId]);
  return r.rows[0]?.plan ?? 'free';
}
