/**
 * MSSP partner API.
 *
 *   GET    /partners                          partners this user belongs to
 *   GET    /partners/:id                      partner detail + staff
 *   GET    /partners/:id/rollup               cross-customer triage view
 *   POST   /partners/:id/customers            attach a customer tenant
 *   DELETE /partners/:id/customers/:tenantId  detach (offboard)
 *   GET    /partners/:id/staff                list partner staff
 *   POST   /partners/:id/staff                grant a user partner access
 *   PATCH  /partners/:id/staff/:memberId      change role or status
 *   DELETE /partners/:id/staff/:memberId      revoke partner access
 *
 * Partner scope is always resolved from the caller's own user id, never from a
 * header or body, so a partner id in the URL cannot be used to widen reach.
 */
import { z } from 'zod';
import { handler, badRequest, forbidden, notFound, conflict } from '../lib/errors.js';
import { audit, clientMeta } from '../lib/audit.js';
import {
  partnersForUser,
  partnerAccessFor,
  rollupForPartner,
  PARTNER_ROLES,
} from '../services/partner-service.js';

const uuid = z.string().uuid();

export default async function partnerRoutes(app) {
  const { db } = app.deps;

  /** Resolve the caller's role inside a partner, or refuse. */
  const requirePartnerMember = async (userId, partnerId, { manage = false, customers = false } = {}) => {
    const res = await db.query(
      `select pm.role, p.name from partner_members pm join partners p on p.id = pm.partner_id
        where pm.partner_id = $1 and pm.user_id = $2 and pm.status = 'active' and p.status = 'active'`,
      [partnerId, userId]
    );
    const row = res.rows[0];
    if (!row) throw forbidden('You are not a member of this partner.');
    const caps = PARTNER_ROLES[row.role];
    if (manage && !caps.canManageStaff) throw forbidden('Your partner role cannot manage staff.');
    if (customers && !caps.canManageCustomers) throw forbidden('Your partner role cannot manage customers.');
    return { ...row, ...caps };
  };

  // ------------------------------------------------------------------ list ---
  app.get('/partners', handler(async (request) => {
    const p = request.principal;
    const partners = await partnersForUser(db, p.userId);
    return { partners };
  }));

  // ---------------------------------------------------------------- detail ---
  app.get('/partners/:id', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    const membership = await requirePartnerMember(p.userId, partnerId);

    const [partner, staff, customers] = await Promise.all([
      db.query('select id, slug, name, status, settings, created_at from partners where id = $1', [partnerId]),
      db.query(
        `select pm.id, pm.role, pm.status, pm.created_at, u.id as user_id, u.email, u.display_name
           from partner_members pm join users u on u.id = pm.user_id
          where pm.partner_id = $1 order by pm.created_at asc`,
        [partnerId]
      ),
      db.query(
        `select id, slug, name, plan, status, partner_access_enabled
           from tenants where managed_by_partner_id = $1 order by name asc`,
        [partnerId]
      ),
    ]);
    if (partner.rows.length === 0) throw notFound('Partner not found.');

    return {
      partner: partner.rows[0],
      myRole: membership.role,
      capabilities: {
        manageStaff: membership.canManageStaff,
        manageCustomers: membership.canManageCustomers,
        writeAll: membership.canWriteAll,
      },
      staff: staff.rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        email: r.email,
        displayName: r.display_name,
        role: r.role,
        status: r.status,
        createdAt: r.created_at,
      })),
      customers: customers.rows,
    };
  }));

  // ---------------------------------------------------------------- rollup ---
  app.get('/partners/:id/rollup', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    await requirePartnerMember(p.userId, partnerId);

    return await rollupForPartner(db, partnerId, { hours: request.query.hours });
  }));

  // ------------------------------------------------------------- customers ---
  app.post('/partners/:id/customers', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    await requirePartnerMember(p.userId, partnerId, { customers: true });

    const body = z.object({
      // Accept either an existing tenant (by id or slug) or a brand-new customer.
      tenantId: z.string().uuid().optional(),
      slug: z.string().min(3).max(60).optional(),
      name: z.string().min(2).max(120).optional(),
      plan: z.enum(['free', 'starter', 'business', 'enterprise']).optional(),
      allowPartnerAccess: z.boolean().default(true),
    }).parse(request.body ?? {});

    let tenantId = body.tenantId;

    if (!tenantId) {
      if (!body.slug || !body.name) {
        throw badRequest('Provide tenantId, or both slug and name to create a customer workspace.');
      }
      const exists = await db.query('select 1 from tenants where slug = $1', [body.slug]);
      if (exists.rows.length > 0) throw conflict('That workspace slug is already taken.');

      const limits = await db.query('select max_seats, max_devices, telemetry_days from plan_limits where plan = $1',
        [body.plan ?? 'business']);
      const lim = limits.rows[0] ?? { max_seats: 5, max_devices: 25, telemetry_days: 90 };

      const created = await db.query(
        `insert into tenants (slug, name, plan, max_devices, max_seats, telemetry_retention_days,
                              managed_by_partner_id, partner_access_enabled)
         values ($1, $2, $3, $4, $5, $6, $7, $8)
         returning id, slug, name, plan`,
        [body.slug, body.name, body.plan ?? 'business', lim.max_devices, lim.max_seats,
         lim.telemetry_days, partnerId, body.allowPartnerAccess]
      );
      tenantId = created.rows[0].id;
    } else {
      const tenant = await db.query(
        'select id, managed_by_partner_id from tenants where id = $1 and status <> \'deleted\'',
        [tenantId]
      );
      if (tenant.rows.length === 0) throw notFound('Workspace not found.');
      if (tenant.rows[0].managed_by_partner_id) {
        throw conflict('That workspace is already managed by a partner. Detach it first.');
      }
      await db.query(
        'update tenants set managed_by_partner_id = $2, partner_access_enabled = $3 where id = $1',
        [tenantId, partnerId, body.allowPartnerAccess]
      );
    }

    await audit(db, {
      tenantId,
      actorId: p.userId,
      action: 'partner.customer_attached',
      detail: { partnerId, partnerAccessEnabled: body.allowPartnerAccess },
      ...clientMeta(request),
    });

    return { customer: { id: tenantId }, partnerId };
  }));

  app.delete('/partners/:id/customers/:tenantId', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    const tenantId = uuid.parse(request.params.tenantId);
    await requirePartnerMember(p.userId, partnerId, { customers: true });

    const res = await db.query(
      `update tenants set managed_by_partner_id = null
        where id = $1 and managed_by_partner_id = $2 returning id`,
      [tenantId, partnerId]
    );
    if (res.rows.length === 0) throw notFound('That workspace is not managed by this partner.');

    // The customer keeps every byte of its own data; only the partner's reach is
    // removed. Nothing is deleted, so offboarding cannot destroy evidence.
    await audit(db, {
      tenantId,
      actorId: p.userId,
      action: 'partner.customer_detached',
      detail: { partnerId },
      ...clientMeta(request),
    });
    return { detached: true };
  }));

  // ----------------------------------------------------------------- staff ---
  app.get('/partners/:id/staff', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    await requirePartnerMember(p.userId, partnerId);

    const res = await db.query(
      `select pm.id, pm.role, pm.status, u.email, u.display_name, pm.created_at
         from partner_members pm join users u on u.id = pm.user_id
        where pm.partner_id = $1 order by pm.created_at asc`,
      [partnerId]
    );
    return { staff: res.rows };
  }));

  app.post('/partners/:id/staff', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    await requirePartnerMember(p.userId, partnerId, { manage: true });

    const body = z.object({
      email: z.string().email(),
      role: z.enum(['partner_admin', 'partner_analyst', 'partner_viewer']).default('partner_analyst'),
    }).parse(request.body ?? {});

    // Only an existing platform user can be granted partner reach. Creating users
    // here would bypass the invitation flow and its audit trail.
    const user = await db.query('select id, email, status from users where lower(email) = lower($1)', [body.email]);
    if (user.rows.length === 0) {
      throw notFound('No account with that email. Invite them to a workspace first.');
    }
    if (user.rows[0].status !== 'active') throw badRequest('That account is not active.');

    const existing = await db.query(
      'select id, status from partner_members where partner_id = $1 and user_id = $2',
      [partnerId, user.rows[0].id]
    );
    if (existing.rows.length > 0) {
      throw conflict('That person is already a member of this partner.');
    }

    const created = await db.query(
      `insert into partner_members (partner_id, user_id, role, status)
       values ($1, $2, $3, 'active') returning id, role, status`,
      [partnerId, user.rows[0].id, body.role]
    );

    await audit(db, {
      actorId: p.userId,
      action: 'partner.staff_granted',
      resourceId: created.rows[0].id,
      detail: { partnerId, email: body.email, role: body.role },
      ...clientMeta(request),
    });
    return created.rows[0];
  }));

  app.patch('/partners/:id/staff/:memberId', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    const memberId = uuid.parse(request.params.memberId);
    await requirePartnerMember(p.userId, partnerId, { manage: true });

    const body = z.object({
      role: z.enum(['partner_admin', 'partner_analyst', 'partner_viewer']).optional(),
      status: z.enum(['active', 'suspended']).optional(),
    }).refine((b) => b.role || b.status, { message: 'Provide role or status.' }).parse(request.body ?? {});

    const current = await db.query(
      'select user_id from partner_members where id = $1 and partner_id = $2', [memberId, partnerId]
    );
    if (current.rows.length === 0) throw notFound('Partner member not found.');

    // Refuse to remove the last administrator, which would leave the partner
    // unmanageable with no way back in short of a database change.
    if (current.rows[0].user_id === p.userId && body.status === 'suspended') {
      throw badRequest('You cannot suspend your own partner access.');
    }
    if (body.role && body.role !== 'partner_admin') {
      const admins = await db.query(
        `select count(*)::int as n from partner_members
          where partner_id = $1 and role = 'partner_admin' and status = 'active' and id <> $2`,
        [partnerId, memberId]
      );
      if (admins.rows[0].n === 0) {
        throw badRequest('A partner needs at least one administrator.');
      }
    }

    const updated = await db.query(
      `update partner_members
          set role = coalesce($3, role), status = coalesce($4, status), updated_at = now()
        where id = $1 and partner_id = $2 returning id, role, status`,
      [memberId, partnerId, body.role ?? null, body.status ?? null]
    );

    await audit(db, {
      actorId: p.userId,
      action: 'partner.staff_updated',
      resourceId: memberId,
      detail: { partnerId, ...body },
      ...clientMeta(request),
    });
    return updated.rows[0];
  }));

  app.delete('/partners/:id/staff/:memberId', handler(async (request) => {
    const p = request.principal;
    const partnerId = uuid.parse(request.params.id);
    const memberId = uuid.parse(request.params.memberId);
    await requirePartnerMember(p.userId, partnerId, { manage: true });

    const current = await db.query(
      'select user_id, role from partner_members where id = $1 and partner_id = $2', [memberId, partnerId]
    );
    if (current.rows.length === 0) throw notFound('Partner member not found.');

    const admins = await db.query(
      `select count(*)::int as n from partner_members
        where partner_id = $1 and role = 'partner_admin' and status = 'active' and id <> $2`,
      [partnerId, memberId]
    );
    if (current.rows[0].role === 'partner_admin' && admins.rows[0].n === 0) {
      throw badRequest('A partner needs at least one administrator.');
    }

    await db.query('delete from partner_members where id = $1 and partner_id = $2', [memberId, partnerId]);
    await audit(db, {
      actorId: p.userId,
      action: 'partner.staff_revoked',
      resourceId: memberId,
      detail: { partnerId },
      ...clientMeta(request),
    });
    return { revoked: true };
  }));
}

export { partnerAccessFor };
