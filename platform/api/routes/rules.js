/**
 * Detection rule management.
 *
 * Built-in rules are versioned in code (`api/detection/builtin-rules.js`). This
 * API exposes them read-only, plus per-tenant overrides (enable/disable,
 * severity tuning) and fully custom rules, which are validated and can be
 * dry-run against historical telemetry before being enabled.
 *
 *   GET  /                     catalog + tenant overrides
 *   GET  /:ruleId              rule detail with effective configuration
 *   PUT  /:ruleId/override     enable/disable or retune a built-in rule
 *   POST /custom               create a custom rule
 *   POST /:ruleId/test         dry-run against recent telemetry
 */
import { z } from 'zod';
import { handler, badRequest, notFound, conflict } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { BUILTIN_RULES, BUILTIN_RULES_BY_ID } from '../detection/builtin-rules.js';
import { evaluateCondition, countPredicates } from '../detection/condition.js';
import { TECHNIQUES_BY_ID } from '../detection/mitre.js';

const CONDITION = z.any();
const TECH = z.enum(['info', 'low', 'medium', 'high', 'critical']);

/** Structural validation for custom rule conditions (depth + shape limited). */
export function validateCondition(condition, depth = 0) {
  if (depth > 6) throw badRequest('Condition nesting is too deep (max 6).');
  if (!condition || typeof condition !== 'object') throw badRequest('Condition must be an object.');
  if (Array.isArray(condition.all)) {
    if (condition.all.length === 0 || condition.all.length > 25) throw badRequest('"all" must contain 1-25 children.');
    condition.all.forEach((c) => validateCondition(c, depth + 1));
    return;
  }
  if (Array.isArray(condition.any)) {
    if (condition.any.length === 0 || condition.any.length > 25) throw badRequest('"any" must contain 1-25 children.');
    condition.any.forEach((c) => validateCondition(c, depth + 1));
    return;
  }
  if (condition.not !== undefined) {
    validateCondition(condition.not, depth + 1);
    return;
  }
  if (typeof condition.field === 'string') {
    if (condition.field.length > 120) throw badRequest('field path too long');
    const allowedOps = new Set(['eq', 'ne', 'contains', 'icontains', 'startsWith', 'endsWith', 'regex', 'in', 'notIn', 'exists', 'gt', 'gte', 'lt', 'lte', 'cidr', 'glob']);
    if (!allowedOps.has(condition.op ?? 'eq')) throw badRequest(`Unsupported operator: ${condition.op}`);
    if (condition.op === 'regex' && typeof condition.value === 'string' && condition.value.length > 512) {
      throw badRequest('regex pattern exceeds 512 characters');
    }
    return;
  }
  throw badRequest('Condition leaf must have a "field", or be all/any/not.');
}

export default async function ruleRoutes(app) {
  const { db } = app.deps;

  app.get('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'rules:read');
    const overrides = await db.query('select rule_id, severity_override, enabled, updated_at from detection_rules where tenant_id = $1', [p.tenantId]);
    const overrideMap = new Map(overrides.rows.map((r) => [r.rule_id, r]));
    const custom = await db.query(
      `select id, rule_id, name, description, severity, category, techniques, platforms, event_types, condition, correlation, suppression, enabled, created_at
       from detection_rules where tenant_id = $1 and source = 'custom' order by created_at desc`,
      [p.tenantId]
    );
    return {
      builtin: BUILTIN_RULES.map((r) => {
        const o = overrideMap.get(r.id);
        return {
          id: r.id, name: r.name, description: r.description, severity: o?.severity_override ?? r.severity,
          baseSeverity: r.severity, category: r.category, techniques: r.techniques, platforms: r.platforms,
          eventTypes: r.eventTypes, tags: r.tags, enabled: o ? o.enabled : true, hasOverride: Boolean(o),
          correlated: Boolean(r.correlation),
        };
      }),
      custom: custom.rows.map((r) => ({
        id: r.id, ruleId: r.rule_id, name: r.name, description: r.description, severity: r.severity,
        category: r.category, techniques: r.techniques, platforms: r.platforms, eventTypes: r.event_types,
        condition: r.condition, correlation: r.correlation, enabled: r.enabled, createdAt: r.created_at,
      })),
      counts: { builtin: BUILTIN_RULES.length, custom: custom.rows.length, overrides: overrides.rowCount },
    };
  }));

  app.get('/:ruleId', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'rules:read');
    const { ruleId } = z.object({ ruleId: z.string().min(3).max(120) }).parse(request.params);
    const builtin = BUILTIN_RULES_BY_ID.get(ruleId);
    if (!builtin) throw notFound('Rule not found.');
    const override = await db.query('select * from detection_rules where tenant_id = $1 and rule_id = $2', [p.tenantId, ruleId]);
    return {
      rule: builtin,
      override: override.rows[0] ?? null,
      mitre: (builtin.techniques ?? []).map((t) => TECHNIQUES_BY_ID.get(t)).filter(Boolean),
    };
  }));

  app.put('/:ruleId/override', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'rules:write');
    const { ruleId } = z.object({ ruleId: z.string().min(3).max(120) }).parse(request.params);
    const builtin = BUILTIN_RULES_BY_ID.get(ruleId);
    if (!builtin) throw notFound('Built-in rule not found.');
    const body = z.object({ enabled: z.boolean().optional(), severity: TECH.optional() }).parse(request.body ?? {});
    if (body.enabled === undefined && body.severity === undefined) throw badRequest('Nothing to update.');

    const res = await db.query(
      `insert into detection_rules (tenant_id, rule_id, source, name, description, severity, category, techniques,
                                    platforms, event_types, condition, enabled, severity_override)
       values ($1,$2,'builtin',$3,$4,$5,$6,$7::text[],$8::text[],$9::text[],$10::jsonb,$11,$12)
       on conflict (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), rule_id)
       do update set enabled = coalesce($11, detection_rules.enabled),
                     severity_override = coalesce($12, detection_rules.severity_override),
                     updated_at = now()
       returning rule_id, enabled, severity_override`,
      [p.tenantId, ruleId, builtin.name, builtin.description ?? null, builtin.severity, builtin.category,
       builtin.techniques ?? [], builtin.platforms ?? [], builtin.eventTypes ?? [], JSON.stringify(builtin.condition),
       body.enabled ?? null, body.severity ?? null]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'rule.overridden', resourceId: ruleId, detail: body, ...clientMeta(request) });
    return res.rows[0];
  }));

  app.delete('/:ruleId/override', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'rules:write');
    const { ruleId } = z.object({ ruleId: z.string().min(3).max(120) }).parse(request.params);
    await db.query("delete from detection_rules where tenant_id = $1 and rule_id = $2 and source = 'builtin'", [p.tenantId, ruleId]);
    return { reset: true };
  }));

  app.post('/custom', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'rules:write');
    const body = z.object({
      name: z.string().min(3).max(200),
      description: z.string().max(4000).optional(),
      severity: TECH,
      category: z.string().min(2).max(64),
      techniques: z.array(z.string().max(16)).max(20).optional(),
      platforms: z.array(z.enum(['windows', 'macos', 'linux'])).max(3).optional(),
      eventTypes: z.array(z.string().max(64)).min(1).max(20),
      condition: CONDITION,
      correlation: z.object({ windowSeconds: z.number().int().min(10).max(86400), threshold: z.number().int().min(2).max(10000), groupBy: z.string().max(120).optional() }).optional(),
      suppression: z.object({ seconds: z.number().int().min(0).max(86400), key: z.string().max(120).optional() }).optional(),
      enabled: z.boolean().default(true),
    }).parse(request.body ?? {});

    validateCondition(body.condition);
    if (countPredicates(body.condition) > 40) throw badRequest('A rule may contain at most 40 predicates.');
    for (const t of body.techniques ?? []) {
      if (!TECHNIQUES_BY_ID.has(t.toUpperCase())) throw badRequest(`Unknown MITRE technique: ${t}`);
    }
    const ruleId = `custom.${p.tenantId.slice(0, 8)}.${Date.now().toString(36)}`;
    const res = await db.query(
      `insert into detection_rules (tenant_id, rule_id, source, name, description, severity, category, techniques,
                                    platforms, event_types, condition, correlation, suppression, enabled, created_by)
       values ($1,$2,'custom',$3,$4,$5,$6,$7::text[],$8::text[],$9::text[],$10::jsonb,$11::jsonb,$12::jsonb,$13,$14)
       returning id, rule_id, created_at`,
      [p.tenantId, ruleId, body.name, body.description ?? null, body.severity, body.category,
       (body.techniques ?? []).map((t) => t.toUpperCase()), body.platforms ?? ['windows'],
       body.eventTypes, JSON.stringify(body.condition), body.correlation ? JSON.stringify(body.correlation) : null,
       body.suppression ? JSON.stringify(body.suppression) : null, body.enabled, p.userId]
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'rule.created', resourceId: ruleId, ...clientMeta(request) });
    reply.code(201);
    return res.rows[0];
  }));

  app.post('/:ruleId/test', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'rules:write');
    const { ruleId } = z.object({ ruleId: z.string().min(3).max(120) }).parse(request.params);
    const body = z.object({ hours: z.number().int().min(1).max(168).default(24), sample: z.number().int().min(10).max(1000).default(200) }).parse(request.body ?? {});

    let condition;
    if (BUILTIN_RULES_BY_ID.has(ruleId)) {
      condition = BUILTIN_RULES_BY_ID.get(ruleId).condition;
    } else {
      const custom = await db.query('select condition from detection_rules where tenant_id = $1 and rule_id = $2', [p.tenantId, ruleId]);
      if (custom.rows.length === 0) throw notFound('Rule not found.');
      condition = custom.rows[0].condition;
    }

    const rows = await db.query(
      `select e.id, e.event_type, e.severity, e.occurred_at, e.data, d.hostname
       from telemetry_events e join devices d on d.id = e.device_id
       where e.tenant_id = $1 and e.occurred_at >= now() - ($2::int * interval '1 hour')
       order by e.occurred_at desc limit $3`,
      [p.tenantId, body.hours, body.sample]
    );
    const matches = [];
    for (const row of rows.rows) {
      const ev = { event_type: row.event_type, severity: row.severity, occurred_at: row.occurred_at, ...row.data };
      if (evaluateCondition(condition, ev)) {
        matches.push({ eventId: Number(row.id), eventType: row.event_type, hostname: row.hostname, occurredAt: row.occurred_at });
      }
    }
    return {
      ruleId,
      sampledEvents: rows.rows.length,
      matches: matches.slice(0, 100),
      matchCount: matches.length,
      matchRate: rows.rows.length > 0 ? Math.round((matches.length / rows.rows.length) * 1000) / 10 : 0,
    };
  }));
}
