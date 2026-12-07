/**
 * Partner (MSSP) service.
 *
 * Holds the access rules in one place so a route cannot accidentally grant more
 * reach than intended. Every function here takes an explicit user id: partner
 * scope is never inferred from a request object, because a mistake in that
 * inference means one customer seeing another customer's incidents.
 */

export const PARTNER_ROLES = Object.freeze({
  partner_admin: {
    label: 'Partner administrator',
    // Manage the partner's own staff and which customers it manages.
    canManageStaff: true,
    canManageCustomers: true,
    canReadAll: true,
    canWriteAll: true,
  },
  partner_analyst: {
    label: 'Partner analyst',
    canManageStaff: false,
    canManageCustomers: false,
    canReadAll: true,
    canWriteAll: true,
  },
  partner_viewer: {
    label: 'Partner viewer',
    canManageStaff: false,
    canManageCustomers: false,
    canReadAll: true,
    canWriteAll: false,
  },
});

/**
 * Which partner, if any, may this user act through for this tenant.
 *
 * Returns null when the user is not partner staff, or when the customer has
 * switched off partner access. The caller decides whether null is a 403.
 */
export async function partnerAccessFor(db, userId, tenantId) {
  const res = await db.query(
    `select pm.partner_id, pm.role, p.name as partner_name, p.slug as partner_slug,
            p.status as partner_status, t.partner_access_enabled, t.managed_by_partner_id
       from partner_members pm
       join partners p on p.id = pm.partner_id
       join tenants t on t.id = $2
      where pm.user_id = $1 and pm.status = 'active' and p.status = 'active'
        and t.managed_by_partner_id = pm.partner_id`,
    [userId, tenantId]
  );
  const row = res.rows[0];
  if (!row) return null;

  // The customer's switch is authoritative. A partner must not be able to read a
  // workspace whose owner has revoked partner access, even though the management
  // row still exists — otherwise the revoke button is decorative.
  if (row.partner_access_enabled === false) return null;

  return {
    partnerId: row.partner_id,
    partnerName: row.partner_name,
    partnerSlug: row.partner_slug,
    role: row.role,
    ...PARTNER_ROLES[row.role],
  };
}

/** All partners this user belongs to, with their role in each. */
export async function partnersForUser(db, userId) {
  const res = await db.query(
    `select p.id, p.slug, p.name, p.status, pm.role,
            (select count(*)::int from tenants t
              where t.managed_by_partner_id = p.id and t.status = 'active') as customers
       from partner_members pm join partners p on p.id = pm.partner_id
      where pm.user_id = $1 and pm.status = 'active' and p.status = 'active'
      order by p.name asc`,
    [userId]
  );
  return res.rows;
}

/**
 * The cross-customer rollup: every managed workspace with the numbers a partner
 * needs to triage which customer to look at first.
 *
 * One query rather than N so the screen stays fast as a partner grows from three
 * customers to three hundred. It reads only aggregates — no event contents, no
 * incident bodies — so a viewer role can call it safely.
 */
export async function rollupForPartner(db, partnerId, { hours = 24 } = {}) {
  const windowHours = Math.min(Math.max(Number(hours) || 24, 1), 24 * 30);

  const res = await db.query(
    `select t.id, t.slug, t.name, t.plan, t.status, t.partner_access_enabled,
            (select count(*)::int from devices d
              where d.tenant_id = t.id and d.status <> 'decommissioned') as devices,
            (select count(*)::int from devices d
              where d.tenant_id = t.id and d.status <> 'decommissioned'
                and d.last_seen_at > now() - interval '15 minutes') as devices_online,
            (select count(*)::int from detections x
              where x.tenant_id = t.id and x.suppressed = false
                and x.detected_at >= now() - ($2::int * interval '1 hour')) as detections,
            (select count(*)::int from detections x
              where x.tenant_id = t.id and x.suppressed = false and x.severity = 'critical'
                and x.detected_at >= now() - ($2::int * interval '1 hour')) as critical_detections,
            (select count(*)::int from incidents i
              where i.tenant_id = t.id and i.status not in ('closed','false_positive')) as open_incidents,
            (select count(*)::int from incidents i
              where i.tenant_id = t.id and i.status not in ('closed','false_positive')
                and i.sla_resolve_due is not null and i.sla_resolve_due < now()) as sla_breached,
            (select max(x.detected_at) from detections x
              where x.tenant_id = t.id and x.suppressed = false) as last_detection_at,
            (select max(i.created_at) from incidents i where i.tenant_id = t.id) as last_incident_at
       from tenants t
      where t.managed_by_partner_id = $1 and t.status <> 'deleted'
      order by
        -- Worst first: a partner opens this screen to find the fire, so the
        -- ordering is part of the feature, not decoration.
        (select count(*)::int from incidents i
          where i.tenant_id = t.id and i.status not in ('closed','false_positive')
            and i.sla_resolve_due is not null and i.sla_resolve_due < now()) desc,
        (select count(*)::int from detections x
          where x.tenant_id = t.id and x.suppressed = false and x.severity = 'critical'
            and x.detected_at >= now() - ($2::int * interval '1 hour')) desc,
        (select count(*)::int from incidents i
          where i.tenant_id = t.id and i.status not in ('closed','false_positive')) desc,
        t.name asc`,
    [partnerId, windowHours]
  );

  const customers = res.rows.map((r) => ({
    id: r.id,
    slug: r.slug,
    name: r.name,
    plan: r.plan,
    status: r.status,
    partnerAccessEnabled: r.partner_access_enabled,
    devices: r.devices,
    devicesOnline: r.devices_online,
    detections: r.detections,
    criticalDetections: r.critical_detections,
    openIncidents: r.open_incidents,
    slaBreached: r.sla_breached,
    lastDetectionAt: r.last_detection_at,
    lastIncidentAt: r.last_incident_at,
  }));

  const totals = customers.reduce(
    (acc, c) => ({
      customers: acc.customers + 1,
      devices: acc.devices + c.devices,
      devicesOnline: acc.devicesOnline + c.devicesOnline,
      detections: acc.detections + c.detections,
      criticalDetections: acc.criticalDetections + c.criticalDetections,
      openIncidents: acc.openIncidents + c.openIncidents,
      slaBreached: acc.slaBreached + c.slaBreached,
    }),
    { customers: 0, devices: 0, devicesOnline: 0, detections: 0, criticalDetections: 0, openIncidents: 0, slaBreached: 0 }
  );

  return { hours: windowHours, totals, customers };
}

/**
 * Tenants this user may reach, either as a direct member or through a partner.
 * Used by anything that needs the user's real scope rather than the current
 * token's single tenant.
 */
export async function visibleTenantIds(db, userId) {
  const res = await db.query(
    `select t.id
       from tenants t
      where t.status = 'active' and (
        exists (select 1 from memberships m
                 where m.tenant_id = t.id and m.user_id = $1 and m.status = 'active')
        or exists (select 1 from partner_members pm
                    join partners p on p.id = pm.partner_id
                    where pm.user_id = $1 and pm.status = 'active' and p.status = 'active'
                      and t.managed_by_partner_id = pm.partner_id
                      and t.partner_access_enabled = true)
      )`,
    [userId]
  );
  return res.rows.map((r) => r.id);
}
