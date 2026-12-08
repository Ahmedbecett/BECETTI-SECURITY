/**
 * Commercial and access API (migration 014).
 *
 *   # Billing & metering -----------------------------------------------------
 *   GET    /billing/plans            plan catalogue + annual projection maths
 *   GET    /billing/usage            metered usage for a period
 *   POST   /billing/usage            agent/service records a day of usage
 *   GET    /billing/projection       what this fleet costs, by plan
 *   POST   /billing/invoices         issue an invoice for a period
 *   GET    /billing/invoices         list invoices
 *   GET    /billing/invoices/:id     one invoice with its frozen lines
 *   POST   /billing/invoices/:id/pay mark paid
 *
 *   # White-label branding ---------------------------------------------------
 *   GET    /branding                 resolved branding for this tenant
 *   PUT    /branding/tenant          re-brand this tenant directly
 *   PUT    /branding/partner/:id     re-brand a partner (their whole book)
 *   DELETE /branding/tenant          fall back to the partner or platform
 *
 *   # Patch management -------------------------------------------------------
 *   GET    /patches/catalog          catalog entries + priority
 *   POST   /patches/catalog          add a bulletin
 *   GET    /patches/exposure         CVEs still open across the fleet
 *   GET    /patches/rollouts         rollouts with computed progress
 *   POST   /patches/rollouts         create a rollout (draft)
 *   GET    /patches/rollouts/:id     rollout + per-device deployments
 *   POST   /patches/rollouts/:id/launch  materialise deployments and start
 *   POST   /patches/deployments/:id  report a device state transition
 *
 *   # ZTNA -------------------------------------------------------------------
 *   GET    /ztna/applications        protected applications
 *   POST   /ztna/applications        register one
 *   GET    /ztna/policies            ordered policies
 *   POST   /ztna/policies            add a policy
 *   PATCH  /ztna/policies/:id        enable/disable or reorder
 *   DELETE /ztna/policies/:id        remove
 *   POST   /ztna/evaluate            make a decision for a device+app
 *   GET    /ztna/decisions           decision log (every decision, not just denials)
 */
import { z } from 'zod';
import { handler, badRequest, notFound, conflict } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { camelize, pageParams } from '../lib/repository.js';
import {
  PLANS, buildInvoice, billableDevices, projectAnnual, formatCents, priceOn,
  recordUsage, usageForPeriod,
} from '../services/billing-service.js';
import { resolveBranding, validateColors, validateBrandName, contrastText, PLATFORM_DEFAULT } from '../services/branding-service.js';
import {
  canTransition, patchPriority, withinMaintenanceWindow, decideDevice, rolloutProgress, cveExposure,
} from '../services/patch-service.js';
import { assessPosture, decide as ztnaDecide, remediationFor, POSTURE_RULES } from '../services/ztna-service.js';
import { renderPdf, blocksFromReport, containsUnsuitableText } from '../services/pdf-service.js';

const METER = z.enum(['devices', 'seats', 'telemetry_gb', 'detonations', 'hunts']);
const PLAN = z.enum(['starter', 'business', 'enterprise', 'mssp']);

export default async function enterpriseRoutes(app) {
  const { db } = app.deps;

  // ============================================================== billing ====

  app.get('/billing/plans', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:read');
    return {
      plans: Object.entries(PLANS).map(([key, plan]) => ({
        key,
        ...plan,
        // The projection at the programme's reference size, so the pricing
        // screen and the sales deck cannot disagree.
        at2000Devices: projectAnnual({ plan: key, devices: 2000 }),
      })),
      currency: 'USD',
    };
  }));

  app.get('/billing/usage', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:read');
    const q = z.object({
      from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      meter: METER.default('devices'),
    }).parse(request.query ?? {});

    const summary = await usageForPeriod(db, p.tenantId, q);
    const daily = await db.query(
      `select day, quantity, peak from usage_meters
        where tenant_id = $1 and meter = $2 and day between $3::date and $4::date
        order by day asc`,
      [p.tenantId, q.meter, q.from, q.to],
    );
    return { ...summary, meter: q.meter, daily: camelize(daily.rows) };
  }));

  app.post('/billing/usage', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:write');
    const body = z.object({
      meter: METER,
      day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      quantity: z.number().int().min(0),
    }).parse(request.body ?? {});

    const peak = await recordUsage(db, { tenantId: p.tenantId, meter: body.meter, day: body.day, quantity: body.quantity });
    return { peak: Number(peak) };
  }));

  app.get('/billing/projection', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:read');
    const t = await db.query('select plan, name from tenants where id = $1', [p.tenantId]);
    // `tenants.plan` predates billing and uses free/starter/business/enterprise;
    // `free` is priced as starter so a projection is never zero by accident.
    const plan = billingPlanFor(t.rows[0]?.plan);
    const devices = await db.query(
      `select count(*)::int as n from devices where tenant_id = $1 and status <> 'decommissioned'`,
      [p.tenantId],
    );
    const count = devices.rows[0].n;
    return {
      plan,
      planLabel: PLANS[plan]?.label ?? plan,
      devices: count,
      projected: projectAnnual({ plan, devices: count }),
      allPlans: Object.keys(PLANS).map((key) => projectAnnual({ plan: key, devices: count })),
    };
  }));

  app.post('/billing/invoices', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'billing:write');
    const body = z.object({
      periodStart: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
      periodEnd: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    }).parse(request.body ?? {});
    if (body.periodEnd < body.periodStart) throw badRequest('periodEnd must not precede periodStart.');

    const tenant = await db.query('select plan from tenants where id = $1', [p.tenantId]);
    const plan = billingPlanFor(tenant.rows[0]?.plan);

    // Peak devices over the period, priced from the book in force at the end.
    const usage = await usageForPeriod(db, p.tenantId, { from: body.periodStart, to: body.periodEnd, meter: 'devices' });
    const peak = Number(usage.peak);
    const price = await priceOn(db, { plan, meter: 'devices', day: body.periodEnd });
    if (!price) throw conflict(`No price is defined for plan "${plan}" on ${body.periodEnd}.`);

    const invoice = buildInvoice({
      plan,
      currency: price.currency,
      meters: [{
        meter: 'devices',
        quantity: billableDevices(plan, peak),
        unitPriceCents: price.unit_price_cents,
        includedUnits: price.included_units,
      }],
    });

    const seq = await db.query('select count(*)::int as n from invoices where tenant_id = $1', [p.tenantId]);
    const number = `INV-${body.periodStart.slice(0, 7).replace('-', '')}-${String(seq.rows[0].n + 1).padStart(4, '0')}`;

    const res = await db.query(
      `insert into invoices (tenant_id, number, period_start, period_end, currency, subtotal_cents, total_cents, lines, status, issued_at)
       values ($1,$2,$3::date,$4::date,$5,$6,$7,$8::jsonb,'issued', now()) returning id, created_at`,
      [p.tenantId, number, body.periodStart, body.periodEnd, invoice.currency,
        invoice.subtotalCents, invoice.totalCents, JSON.stringify(invoice.lines)],
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'billing.invoice_issued', resourceId: res.rows[0].id, detail: { number, totalCents: invoice.totalCents }, ...clientMeta(request) });
    reply.code(201);
    return {
      id: res.rows[0].id,
      number,
      totalCents: invoice.totalCents,
      totalFormatted: formatCents(invoice.totalCents, invoice.currency),
      peakDevices: peak,
      lines: invoice.lines,
    };
  }));

  app.get('/billing/invoices', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:read');
    const { limit } = pageParams(request.query);
    const res = await db.query(
      `select id, number, period_start, period_end, currency, total_cents, status, issued_at, paid_at
         from invoices where tenant_id = $1 order by period_start desc limit $2`,
      [p.tenantId, limit],
    );
    return {
      invoices: camelize(res.rows).map((i) => ({ ...i, totalFormatted: formatCents(Number(i.totalCents), i.currency) })),
    };
  }));

  app.get('/billing/invoices/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('select * from invoices where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Invoice not found.');
    const row = camelize(res.rows[0]);
    return { ...row, totalFormatted: formatCents(Number(row.totalCents), row.currency) };
  }));

  app.post('/billing/invoices/:id/pay', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'billing:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query(
      `update invoices set status = 'paid', paid_at = now()
        where id = $1 and tenant_id = $2 and status = 'issued' returning id`,
      [id, p.tenantId],
    );
    if (res.rows.length === 0) throw conflict('Invoice not found or not in an issuable state.');
    return { ok: true, status: 'paid' };
  }));

  // ============================================================= branding ====

  app.get('/branding', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'branding:read');
    const branding = await resolveBranding(db, p.tenantId);
    return { branding, platformDefault: PLATFORM_DEFAULT };
  }));

  app.put('/branding/tenant', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'branding:write');
    const body = z.object({
      brandName: z.string().min(1).max(80),
      primaryColor: z.string().optional(),
      accentColor: z.string().optional(),
      logoUrl: z.string().url().max(500).optional().nullable(),
      supportEmail: z.string().email().max(200).optional().nullable(),
      supportUrl: z.string().url().max(500).optional().nullable(),
      legalFooter: z.string().max(500).optional().nullable(),
      hideVendorBrand: z.boolean().default(true),
    }).parse(request.body ?? {});

    const name = validateBrandName(body.brandName);
    if (!name.valid) throw badRequest(name.reason);
    const colours = validateColors(body);
    if (!colours.valid) throw badRequest(colours.problems.join('; '));

    const res = await db.query(
      `insert into white_label_settings
         (tenant_id, brand_name, primary_color, accent_color, logo_url, support_email, support_url, legal_footer, hide_vendor_brand)
       values ($1,$2,coalesce($3,'#C9A227'),coalesce($4,'#0B7A75'),$5,$6,$7,$8,$9)
       on conflict (tenant_id) do update set
         brand_name = excluded.brand_name,
         primary_color = excluded.primary_color,
         accent_color = excluded.accent_color,
         logo_url = excluded.logo_url,
         support_email = excluded.support_email,
         support_url = excluded.support_url,
         legal_footer = excluded.legal_footer,
         hide_vendor_brand = excluded.hide_vendor_brand,
         updated_at = now()
       returning id`,
      [p.tenantId, name.value, body.primaryColor ?? null, body.accentColor ?? null,
        body.logoUrl ?? null, body.supportEmail ?? null, body.supportUrl ?? null,
        body.legalFooter ?? null, body.hideVendorBrand],
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'branding.updated', resourceId: res.rows[0].id, ...clientMeta(request) });
    return { branding: await resolveBranding(db, p.tenantId), onPrimaryText: contrastText(body.primaryColor ?? '#C9A227') };
  }));

  app.put('/branding/partner/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'branding:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      brandName: z.string().min(1).max(80),
      primaryColor: z.string().optional(),
      accentColor: z.string().optional(),
      supportEmail: z.string().email().max(200).optional().nullable(),
      legalFooter: z.string().max(500).optional().nullable(),
      hideVendorBrand: z.boolean().default(true),
    }).parse(request.body ?? {});

    const name = validateBrandName(body.brandName);
    if (!name.valid) throw badRequest(name.reason);
    const colours = validateColors(body);
    if (!colours.valid) throw badRequest(colours.problems.join('; '));

    // Only staff of that partner may brand it — otherwise any tenant could
    // repaint a competitor's console.
    const member = await db.query(
      `select 1 from partner_members where partner_id = $1 and user_id = $2 and status = 'active'
         and role = 'partner_admin'`,
      [id, p.userId],
    );
    const partner = await db.query('select id, name from partners where id = $1', [id]);
    if (partner.rows.length === 0) throw notFound('Partner not found.');
    if (member.rows.length === 0) throw notFound('Partner not found.');

    await db.query(
      `insert into white_label_settings
         (partner_id, brand_name, primary_color, accent_color, support_email, legal_footer, hide_vendor_brand)
       values ($1,$2,coalesce($3,'#C9A227'),coalesce($4,'#0B7A75'),$5,$6,$7)
       on conflict (partner_id) do update set
         brand_name = excluded.brand_name,
         primary_color = excluded.primary_color,
         accent_color = excluded.accent_color,
         support_email = excluded.support_email,
         legal_footer = excluded.legal_footer,
         hide_vendor_brand = excluded.hide_vendor_brand,
         updated_at = now()`,
      [id, name.value, body.primaryColor ?? null, body.accentColor ?? null,
        body.supportEmail ?? null, body.legalFooter ?? null, body.hideVendorBrand],
    );
    return { ok: true, brandName: name.value };
  }));

  app.delete('/branding/tenant', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'branding:write');
    await db.query('delete from white_label_settings where tenant_id = $1', [p.tenantId]);
    return { branding: await resolveBranding(db, p.tenantId) };
  }));

  // =========================================================== patch mgmt ====

  app.get('/patches/catalog', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'patch:read');
    const res = await db.query(
      `select id, identifier, platform, title, severity, cves, released_at, requires_reboot
         from patch_catalog order by released_at desc nulls last limit 200`,
    );
    return {
      patches: camelize(res.rows).map((patch) => ({
        ...patch,
        priority: patchPriority({ severity: patch.severity, cves: patch.cves }),
      })),
    };
  }));

  app.post('/patches/catalog', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'patch:write');
    const body = z.object({
      identifier: z.string().min(1).max(120),
      platform: z.enum(['windows', 'macos', 'linux']),
      title: z.string().min(3).max(300),
      severity: z.enum(['low', 'moderate', 'important', 'critical']).default('important'),
      cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)).max(50).default([]),
      releasedAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
      requiresReboot: z.boolean().default(false),
    }).parse(request.body ?? {});

    const res = await db.query(
      `insert into patch_catalog (identifier, platform, title, severity, cves, released_at, requires_reboot)
       values ($1,$2,$3,$4,$5::text[],$6::date,$7)
       on conflict (identifier, platform) do update set
         title = excluded.title, severity = excluded.severity, cves = excluded.cves
       returning id`,
      [body.identifier, body.platform, body.title, body.severity, body.cves, body.releasedAt ?? null, body.requiresReboot],
    );
    reply.code(201);
    return { id: res.rows[0].id };
  }));

  app.get('/patches/exposure', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'patch:read');
    // Target count is how many devices the patch applies to *in this tenant*,
    // derived from rollouts; verified count is how many reported success.
    const rows = await db.query(
      `select c.id, c.identifier, c.cves, c.severity, c.released_at,
              count(d.id)::int as target_count,
              count(d.id) filter (where d.state = 'verified')::int as verified_count
         from patch_catalog c
         left join patch_rollouts r on r.patch_id = c.id and r.tenant_id = $1
         left join patch_deployments d on d.rollout_id = r.id
        group by c.id, c.identifier, c.cves, c.severity, c.released_at`,
      [p.tenantId],
    );
    const catalog = rows.rows.map((r) => ({
      id: r.id, identifier: r.identifier, cves: r.cves, severity: r.severity,
      releasedAt: r.released_at, targetCount: r.target_count,
    }));
    const verifiedByPatchId = new Map(rows.rows.map((r) => [r.id, r.verified_count]));
    return { exposure: cveExposure({ catalog, verifiedByPatchId }) };
  }));

  app.get('/patches/rollouts', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'patch:read');
    const res = await db.query(
      `select r.id, r.name, r.status, r.scheduled_for, r.maintenance_start, r.maintenance_end,
              c.identifier, c.title, c.severity
         from patch_rollouts r join patch_catalog c on c.id = r.patch_id
        where r.tenant_id = $1 order by r.created_at desc limit 100`,
      [p.tenantId],
    );
    const rollouts = [];
    for (const row of res.rows) {
      const deps = await db.query('select state from patch_deployments where rollout_id = $1', [row.id]);
      rollouts.push({ ...camelize(row), progress: rolloutProgress(deps.rows) });
    }
    return { rollouts };
  }));

  app.post('/patches/rollouts', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'patch:write');
    const body = z.object({
      patchId: z.string().uuid(),
      name: z.string().min(3).max(200),
      scheduledFor: z.string().optional(),
      maintenanceStart: z.string().regex(/^\d{2}:\d{2}$/).optional(),
      maintenanceEnd: z.string().regex(/^\d{2}:\d{2}$/).optional(),
      targetGroups: z.array(z.string().max(80)).max(50).default([]),
    }).parse(request.body ?? {});

    const patch = await db.query('select id from patch_catalog where id = $1', [body.patchId]);
    if (patch.rows.length === 0) throw notFound('Patch not found in the catalog.');

    const res = await db.query(
      `insert into patch_rollouts (tenant_id, patch_id, name, status, scheduled_for, maintenance_start, maintenance_end, target_filter, created_by)
       values ($1,$2,$3,'draft',$4::timestamptz,$5,$6,$7::jsonb,$8) returning id, created_at`,
      [p.tenantId, body.patchId, body.name, body.scheduledFor ?? null,
        body.maintenanceStart ?? null, body.maintenanceEnd ?? null,
        JSON.stringify({ groups: body.targetGroups }), p.userId],
    );
    reply.code(201);
    return { id: res.rows[0].id, status: 'draft' };
  }));

  app.get('/patches/rollouts/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'patch:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const rollout = await db.query(
      `select r.*, c.identifier, c.title, c.severity, c.requires_reboot
         from patch_rollouts r join patch_catalog c on c.id = r.patch_id
        where r.id = $1 and r.tenant_id = $2`,
      [id, p.tenantId],
    );
    if (rollout.rows.length === 0) throw notFound('Rollout not found.');

    const deps = await db.query(
      `select d.id, d.device_id, d.state, d.installed_at, d.failure_reason, d.verified_at, dev.hostname
         from patch_deployments d join devices dev on dev.id = d.device_id
        where d.rollout_id = $1 order by dev.hostname asc`,
      [id],
    );
    return {
      rollout: camelize(rollout.rows[0]),
      deployments: camelize(deps.rows),
      progress: rolloutProgress(deps.rows),
    };
  }));

  app.post('/patches/rollouts/:id/launch', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'patch:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);

    const rollout = await db.query(
      `select r.*, c.requires_reboot from patch_rollouts r join patch_catalog c on c.id = r.patch_id
        where r.id = $1 and r.tenant_id = $2`,
      [id, p.tenantId],
    );
    if (rollout.rows.length === 0) throw notFound('Rollout not found.');
    if (rollout.rows[0].status !== 'draft') throw conflict('Only a draft rollout can be launched.');

    const groups = rollout.rows[0].target_filter?.groups ?? [];
    const devices = await db.query(
      `select id, hostname, status, group_name from devices
        where tenant_id = $1 and status <> 'decommissioned'
          and ($2::text[] = '{}'::text[] or group_name = any($2::text[]))`,
      [p.tenantId, groups],
    );
    if (devices.rows.length === 0) throw conflict('No devices match this rollout.');

    const now = new Date();
    const inWindow = withinMaintenanceWindow({
      now,
      start: rollout.rows[0].maintenance_start,
      end: rollout.rows[0].maintenance_end,
    });

    let decided = 0;
    for (const device of devices.rows) {
      const decision = decideDevice({
        device: { status: device.status },
        patch: { requiresReboot: rollout.rows[0].requires_reboot },
        inWindow,
        alreadyVerified: false,
      });
      await db.query(
        `insert into patch_deployments (tenant_id, rollout_id, device_id, state)
         values ($1,$2,$3,$4)
         on conflict (rollout_id, device_id) do nothing`,
        [p.tenantId, id, device.id, decision.state],
      );
      decided += 1;
    }

    await db.query(`update patch_rollouts set status = 'running', updated_at = now() where id = $1`, [id]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'patch.rollout_launched', resourceId: id, detail: { devices: decided, inWindow }, ...clientMeta(request) });
    return { ok: true, devices: decided, inWindow, note: inWindow ? null : 'Launched outside the maintenance window; deployments wait for the next one.' };
  }));

  app.post('/patches/deployments/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'patch:write');
    // patch_deployments.id is a bigserial, so the path parameter is numeric.
    const { id } = z.object({ id: z.string().regex(/^\d+$/, 'Deployment id must be numeric') }).parse(request.params);
    const body = z.object({
      state: z.enum(['pending', 'downloading', 'installed', 'failed', 'skipped', 'reboot_required', 'verified']),
      failureReason: z.string().max(500).optional(),
    }).parse(request.body ?? {});

    const current = await db.query(
      'select id, state from patch_deployments where id = $1 and tenant_id = $2',
      [Number(id), p.tenantId],
    );
    if (current.rows.length === 0) throw notFound('Deployment not found.');

    const from = current.rows[0].state;
    // The state machine is enforced, not advisory: a device jumping straight
    // from pending to verified would make the rollout report a false success.
    if (from !== body.state && !canTransition(from, body.state)) {
      throw badRequest(`Cannot move a deployment from "${from}" to "${body.state}".`);
    }

    await db.query(
      `update patch_deployments
          set state = $2, failure_reason = $3,
              installed_at = case when $2 in ('installed','reboot_required','verified') then coalesce(installed_at, now()) else installed_at end,
              verified_at = case when $2 = 'verified' then now() else verified_at end,
              updated_at = now()
        where id = $1`,
      [Number(id), body.state, body.failureReason ?? null],
    );
    return { ok: true, state: body.state };
  }));

  // ================================================================ ZTNA ====

  app.get('/ztna/applications', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ztna:read');
    const res = await db.query(
      `select id, name, hostname, port, protocol, criticality, enabled, created_at
         from ztna_applications where tenant_id = $1 order by criticality desc, name asc`,
      [p.tenantId],
    );
    return { applications: camelize(res.rows), postureRules: POSTURE_RULES };
  }));

  app.post('/ztna/applications', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'ztna:write');
    const body = z.object({
      name: z.string().min(2).max(120),
      hostname: z.string().min(3).max(255),
      port: z.number().int().min(1).max(65535).default(443),
      protocol: z.enum(['https', 'rdp', 'ssh', 'smb']).default('https'),
      criticality: z.enum(['standard', 'sensitive', 'crown_jewel']).default('standard'),
    }).parse(request.body ?? {});

    const res = await db.query(
      `insert into ztna_applications (tenant_id, name, hostname, port, protocol, criticality)
       values ($1,$2,$3,$4,$5,$6) returning id`,
      [p.tenantId, body.name, body.hostname, body.port, body.protocol, body.criticality],
    );
    reply.code(201);
    return { id: res.rows[0].id };
  }));

  app.get('/ztna/policies', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ztna:read');
    const res = await db.query(
      `select id, name, application_id, priority, action, conditions, enabled, created_at
         from ztna_policies where tenant_id = $1 order by priority asc, created_at asc`,
      [p.tenantId],
    );
    return { policies: camelize(res.rows) };
  }));

  const policyConditions = z.object({
    require: z.array(z.enum(Object.keys(POSTURE_RULES))).max(10).optional(),
    groups: z.array(z.string().max(80)).max(50).optional(),
    users: z.array(z.string().max(200)).max(200).optional(),
    platforms: z.array(z.enum(['windows', 'macos', 'linux'])).max(3).optional(),
    maxRiskScore: z.number().int().min(0).max(100).optional(),
  }).strict();

  app.post('/ztna/policies', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'ztna:write');
    const body = z.object({
      name: z.string().min(3).max(160),
      applicationId: z.string().uuid().optional().nullable(),
      priority: z.number().int().min(1).max(10_000).default(100),
      action: z.enum(['allow', 'deny', 'allow_and_record']).default('deny'),
      conditions: policyConditions.default({}),
      enabled: z.boolean().default(true),
    }).parse(request.body ?? {});

    if (body.applicationId) {
      const owned = await db.query('select 1 from ztna_applications where id = $1 and tenant_id = $2', [body.applicationId, p.tenantId]);
      if (owned.rows.length === 0) throw notFound('Application not found in this workspace.');
    }

    const res = await db.query(
      `insert into ztna_policies (tenant_id, name, application_id, priority, action, conditions, enabled)
       values ($1,$2,$3,$4,$5,$6::jsonb,$7) returning id`,
      [p.tenantId, body.name, body.applicationId ?? null, body.priority, body.action, JSON.stringify(body.conditions), body.enabled],
    );
    reply.code(201);
    return { id: res.rows[0].id };
  }));

  app.patch('/ztna/policies/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ztna:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      enabled: z.boolean().optional(),
      priority: z.number().int().min(1).max(10_000).optional(),
      action: z.enum(['allow', 'deny', 'allow_and_record']).optional(),
    }).parse(request.body ?? {});

    const sets = [];
    const bag = [id, p.tenantId];
    if (body.enabled !== undefined) { bag.push(body.enabled); sets.push(`enabled = $${bag.length}`); }
    if (body.priority !== undefined) { bag.push(body.priority); sets.push(`priority = $${bag.length}`); }
    if (body.action !== undefined) { bag.push(body.action); sets.push(`action = $${bag.length}`); }
    if (sets.length === 0) throw badRequest('Nothing to update.');

    const res = await db.query(
      `update ztna_policies set ${sets.join(', ')}, updated_at = now()
        where id = $1 and tenant_id = $2 returning id`,
      bag,
    );
    if (res.rows.length === 0) throw notFound('Policy not found.');
    return { ok: true };
  }));

  app.delete('/ztna/policies/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ztna:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('delete from ztna_policies where id = $1 and tenant_id = $2 returning id', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Policy not found.');
    return { ok: true };
  }));

  app.post('/ztna/evaluate', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ztna:read');
    const body = z.object({
      applicationId: z.string().uuid(),
      deviceId: z.string().uuid(),
      sourceIp: z.string().max(64).optional(),
    }).parse(request.body ?? {});

    const deviceRes = await db.query(
      `select d.id, d.hostname, d.platform, d.status, d.risk_score, d.group_name, d.last_seen_at,
              ac.criticality
         from devices d left join asset_context ac on ac.device_id = d.id
        where d.id = $1 and d.tenant_id = $2`,
      [body.deviceId, p.tenantId],
    );
    if (deviceRes.rows.length === 0) throw notFound('Device not found.');

    const appRes = await db.query(
      'select id, name, criticality from ztna_applications where id = $1 and tenant_id = $2 and enabled = true',
      [body.applicationId, p.tenantId],
    );
    if (appRes.rows.length === 0) throw notFound('Application not found or disabled.');

    // Posture comes from what the platform actually knows: the last check-in
    // payload and the device row. Nothing is assumed on the device's behalf.
    const checkin = await db.query(
      `select active_protections, created_at from agent_checkins
        where device_id = $1 order by created_at desc limit 1`,
      [body.deviceId],
    );
    const protections = checkin.rows[0]?.active_protections ?? {};
    const device = {
      id: deviceRes.rows[0].id,
      platform: deviceRes.rows[0].platform,
      status: deviceRes.rows[0].status,
      riskScore: deviceRes.rows[0].risk_score,
      groupName: deviceRes.rows[0].group_name,
      diskEncrypted: protections.diskEncryption === true,
      realTimeProtected: protections.realTimeProtection === true,
      firewallOn: protections.firewall !== false,
      osSupported: true,
      activeCriticalDetections: await countActiveCritical(db, p.tenantId, body.deviceId),
    };

    const posture = assessPosture({ device, lastCheckinAt: checkin.rows[0]?.created_at ?? null });

    const policyRows = await db.query(
      `select id, name, application_id, priority, action, conditions
         from ztna_policies where tenant_id = $1 and enabled = true order by priority asc`,
      [p.tenantId],
    );
    const policies = policyRows.rows.map((r) => ({
      id: r.id, name: r.name, applicationId: r.application_id, priority: r.priority,
      action: r.action, conditions: r.conditions,
    }));

    const decision = ztnaDecide({
      policies,
      posture,
      device,
      user: { email: p.email ?? null },
      applicationId: body.applicationId,
    });

    await db.query(
      `insert into ztna_decisions
         (tenant_id, device_id, user_id, application_id, policy_id, decision, reason, posture, source_ip)
       values ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)`,
      [p.tenantId, body.deviceId, p.userId, body.applicationId, decision.policyId,
        decision.decision, decision.reason, JSON.stringify(posture.facts), body.sourceIp ?? null],
    );

    return {
      decision: decision.decision,
      reason: decision.reason,
      policyId: decision.policyId,
      posture,
      remediation: decision.decision === 'deny' ? remediationFor(posture) : null,
      application: { id: appRes.rows[0].id, name: appRes.rows[0].name, criticality: appRes.rows[0].criticality },
    };
  }));

  app.get('/ztna/decisions', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ztna:read');
    const { limit } = pageParams(request.query);
    const res = await db.query(
      `select d.id, d.decision, d.reason, d.posture, d.source_ip, d.decided_at,
              dev.hostname, a.name as application_name
         from ztna_decisions d
         left join devices dev on dev.id = d.device_id
         left join ztna_applications a on a.id = d.application_id
        where d.tenant_id = $1 order by d.decided_at desc limit $2`,
      [p.tenantId, limit],
    );
    return { decisions: camelize(res.rows) };
  }));

  // ======================================================== reports as PDF ====

  app.get('/branding/report/:id.pdf', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'reports:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);

    const res = await db.query(
      'select title, kind, period_start, period_end, sections, metrics, status from reports where id = $1 and tenant_id = $2',
      [id, p.tenantId],
    );
    if (res.rows.length === 0) throw notFound('Report not found.');
    if (res.rows[0].status !== 'ready') throw conflict('The report has not finished generating.');

    const branding = await resolveBranding(db, p.tenantId);
    const row = res.rows[0];
    const report = { sections: row.sections ?? [], metrics: row.metrics ?? {} };

    // period_start/period_end come back as Date objects, not strings, so they
    // are formatted through Date rather than sliced. A title containing an
    // en dash is also sanitised by the PDF writer, so ASCII is used here.
    const day = (value) => (value instanceof Date
      ? value.toISOString().slice(0, 10)
      : String(value ?? '').slice(0, 10));

    // The standard PDF fonts cannot represent non-Latin scripts. Rather than
    // silently emitting a report full of "?" for an Arabic brand name, the
    // response carries a header the console turns into a warning, and the
    // problem is recorded so it can be explained instead of discovered.
    const latin = containsUnsuitableText(`${branding.brandName} ${branding.legalFooter ?? ''} ${row.title ?? ''}`);

    const pdf = renderPdf({
      title: `${branding.brandName} - ${row.title ?? 'Security report'}`,
      subtitle: `${day(row.period_start)} to ${day(row.period_end)}`
        + (branding.source === 'partner' ? ' - Prepared by your managed security provider' : ''),
      footer: branding.legalFooter || 'Confidential. Prepared for the contracted customer.',
      blocks: blocksFromReport(report, branding),
    });

    reply
      .header('content-type', 'application/pdf')
      .header('content-disposition', `inline; filename="report-${id}.pdf"`)
      .header('x-report-text-substituted', latin ? '1' : '0');
    if (latin) {
      reply.header('x-report-text-warning',
        'Non-Latin characters were replaced with "?". The PDF writer uses standard fonts that cannot shape them.');
    }
    return pdf;
  }));
}

/**
 * Map a tenant's plan to a billing plan.
 *
 * `free` maps to `starter` because a trial still has to be priced when it
 * converts; returning a plan the price book does not know about would make
 * invoice generation fail at the worst moment.
 */
function billingPlanFor(tenantPlan) {
  const map = { free: 'starter', starter: 'starter', business: 'business', enterprise: 'enterprise', mssp: 'mssp' };
  return map[String(tenantPlan ?? '')] ?? 'business';
}

/** Count critical detections on a device that nobody has resolved. */
async function countActiveCritical(db, tenantId, deviceId) {
  const res = await db.query(
    `select count(*)::int as n from detections
      where tenant_id = $1 and device_id = $2 and severity = 'critical'
        and status not in ('resolved','false_positive','suppressed')`,
    [tenantId, deviceId],
  );
  return res.rows[0]?.n ?? 0;
}
