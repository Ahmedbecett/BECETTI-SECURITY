/**
 * Threat-hunting console.
 *
 * Hunt queries are declarative (never SQL from the client) and compiled
 * server-side into parameterized PostgreSQL. Supported query shape:
 *
 *   {
 *     "eventTypes": ["process.start"],
 *     "severity": ["high","critical"],
 *     "since": "2026-12-01T00:00:00Z",
 *     "where": [
 *       { "field": "process.name", "op": "eq", "value": "powershell.exe" }
 *     ],
 *     "groupBy": "host.hostname",
 *     "limit": 500
 *   }
 *
 * `field` paths address JSONB with an allow-listed mapping, so a malicious
 * "field" can never inject SQL; unknown paths are rejected.
 */
import { z } from 'zod';
import { translateQuestion, summariseResult } from '../services/nl-hunt-service.js';
import { handler, badRequest } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';

/** Allow-listed JSONB paths: API path → SQL expression over telemetry_events.data. */
const FIELD_MAP = {
  'process.name': `data #>> '{process,name}'`,
  'process.image': `data #>> '{process,image}'`,
  'process.command_line': `data #>> '{process,command_line}'`,
  'process.sha256': `data #>> '{process,sha256}'`,
  'process.parent.name': `data #>> '{process,parent,name}'`,
  'file.path': `data #>> '{file,path}'`,
  'file.extension': `data #>> '{file,extension}'`,
  'file.sha256': `data #>> '{file,sha256}'`,
  'network.destination.ip': `data #>> '{network,destination,ip}'`,
  'network.destination.host': `data #>> '{network,destination,host}'`,
  'network.destination.port': `data #>> '{network,destination,port}'`,
  'host.hostname': `data #>> '{host,hostname}'`,
  'user.name': `data #>> '{user,name}'`,
  'auth.user': `data #>> '{auth,user}'`,
  'registry.key': `data #>> '{registry,key}'`,
  'registry.value': `data #>> '{registry,value}'`,
  'service.name': `data #>> '{service,name}'`,
  'dns.query': `data #>> '{dns,query}'`,
  'dns.parent_domain': `data #>> '{dns,parent_domain}'`,
  event_type: 'event_type',
  severity: 'severity',
};

/** Field paths as used in detection conditions → API hunt paths. */
const OP_SQL = {
  eq: (expr, p) => `${expr} = ${p}`,
  ne: (expr, p) => `${expr} <> ${p}`,
  contains: (expr, p) => `${expr} ilike ${p}`,
  startsWith: (expr, p) => `${expr} ilike ${p}`,
  endsWith: (expr, p) => `${expr} ilike ${p}`,
  in: (expr, p) => `${expr} = any(${p}::text[])`,
  gt: (expr, p) => `(${expr})::numeric > ${p}::numeric`,
  gte: (expr, p) => `(${expr})::numeric >= ${p}::numeric`,
  lt: (expr, p) => `(${expr})::numeric < ${p}::numeric`,
  lte: (expr, p) => `(${expr})::numeric <= ${p}::numeric`,
  exists: (expr) => `(${expr}) is not null`,
};

const huntSchema = z.object({
  eventTypes: z.array(z.string().max(64)).max(20).optional(),
  severity: z.array(z.enum(['info', 'low', 'medium', 'high', 'critical'])).max(5).optional(),
  deviceIds: z.array(z.string().uuid()).max(100).optional(),
  techniques: z.array(z.string().max(16)).max(30).optional(),
  since: z.string().optional(),
  until: z.string().optional(),
  where: z
    .array(z.object({
      field: z.string().max(120),
      op: z.enum(['eq', 'ne', 'contains', 'startsWith', 'endsWith', 'in', 'gt', 'gte', 'lt', 'lte', 'exists']),
      value: z.union([z.string().max(2048), z.number(), z.array(z.string().max(2048)).max(100)]).optional(),
    }))
    .max(10)
    .optional(),
  groupBy: z.enum(['host.hostname', 'process.name', 'event_type', 'severity', 'network.destination.ip']).optional(),
  limit: z.number().int().min(1).max(1000).default(200),
  order: z.enum(['asc', 'desc']).default('desc'),
});

/**
 * Compile a hunt spec into safe SQL + parameters.
 * Exported for unit tests.
 */
export function compileHunt(spec, tenantId) {
  const where = ['e.tenant_id = $1'];
  const bag = [tenantId];
  if (spec.eventTypes?.length) {
    bag.push(spec.eventTypes);
    where.push(`e.event_type = any($${bag.length}::text[])`);
  }
  if (spec.severity?.length) {
    bag.push(spec.severity);
    where.push(`e.severity = any($${bag.length}::text[])`);
  }
  if (spec.deviceIds?.length) {
    bag.push(spec.deviceIds);
    where.push(`e.device_id = any($${bag.length}::uuid[])`);
  }
  if (spec.techniques?.length) {
    bag.push(spec.techniques.map((t) => t.toUpperCase()));
    where.push(`e.techniques && $${bag.length}::text[]`);
  }
  if (spec.since) {
    bag.push(new Date(spec.since).toISOString());
    where.push(`e.occurred_at >= $${bag.length}::timestamptz`);
  }
  if (spec.until) {
    bag.push(new Date(spec.until).toISOString());
    where.push(`e.occurred_at <= $${bag.length}::timestamptz`);
  }
  for (const clause of spec.where ?? []) {
    const expr = FIELD_MAP[clause.field];
    if (!expr) throw badRequest(`Unsupported hunt field: ${clause.field}`);
    const op = OP_SQL[clause.op];
    if (!op) throw badRequest(`Unsupported operator: ${clause.op}`);
    if (clause.op === 'exists') {
      where.push(op(expr));
      continue;
    }
    if (clause.value === undefined) throw badRequest(`Operator ${clause.op} requires a value.`);
    let value = clause.value;
    if (clause.op === 'contains' || clause.op === 'startsWith' || clause.op === 'endsWith') {
      const v = String(value);
      value = clause.op === 'contains' ? `%${v}%` : clause.op === 'startsWith' ? `${v}%` : `%${v}`;
    }
    bag.push(value);
    where.push(op(expr, `$${bag.length}`));
  }
  const groupExpr = spec.groupBy ? FIELD_MAP[spec.groupBy] : null;
  return { where: where.join(' and '), values: bag, groupExpr };
}

export default async function huntRoutes(app) {
  const { db, config } = app.deps;

  app.post('/', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'hunt:execute');
    const spec = huntSchema.parse(request.body ?? {});

    // Bound the time window (default 7 days, hard max from config).
    if (!spec.since) {
      spec.since = new Date(Date.now() - 7 * 86_400_000).toISOString();
    }
    const windowDays = (Date.now() - Date.parse(spec.since)) / 86_400_000;
    if (windowDays > config.limits.huntMaxWindowDays) {
      throw badRequest(`Hunt window exceeds ${config.limits.huntMaxWindowDays} days. Narrow the "since" timestamp.`);
    }

    const compiled = compileHunt(spec, p.tenantId);
    const started = Date.now();

    if (spec.groupBy) {
      const bag = [...compiled.values, spec.limit];
      const rows = await db.query(
        `select ${compiled.groupExpr} as bucket, count(*)::int as n,
                min(e.occurred_at) as first_seen, max(e.occurred_at) as last_seen,
                array_agg(distinct e.device_id)::text[] as devices
         from telemetry_events e where ${compiled.where}
         group by 1 order by 2 desc limit $${bag.length}`,
        bag
      );
      await recordHunt(db, p, spec, request, Date.now() - started);
      return {
        mode: 'aggregate',
        groupBy: spec.groupBy,
        results: rows.rows.map((r) => ({
          bucket: r.bucket, count: r.n, firstSeen: r.first_seen, lastSeen: r.last_seen, deviceCount: r.devices.length,
        })),
        elapsedMs: Date.now() - started,
      };
    }

    const bag = [...compiled.values, spec.limit];
    const rows = await db.query(
      `select e.id, e.device_id, d.hostname, e.event_type, e.severity, e.occurred_at, e.techniques, e.data
       from telemetry_events e join devices d on d.id = e.device_id
       where ${compiled.where}
       order by e.occurred_at ${spec.order} limit $${bag.length}`,
      bag
    );
    await recordHunt(db, p, spec, request, Date.now() - started);
    return {
      mode: 'events',
      results: rows.rows.map((r) => ({
        id: Number(r.id), deviceId: r.device_id, hostname: r.hostname, eventType: r.event_type,
        severity: r.severity, occurredAt: r.occurred_at, techniques: r.techniques, data: r.data,
      })),
      count: rows.rows.length,
      elapsedMs: Date.now() - started,
    };
  }));

  /**
   * Natural-language hunt.
   *
   * An analyst asks "which machines ran encoded PowerShell this week?" and the
   * translator produces a hunt spec, which is then run by the exact same engine
   * as the form-based hunt. That path matters: the natural-language layer must
   * never be able to query something the structured UI cannot, or it becomes a
   * privilege-escalation route that bypasses the field allowlist in compileHunt.
   *
   * The translator only ever emits a spec — it cannot emit SQL.
   */
  app.post('/ask', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'hunt:execute');
    const body = z.object({
      question: z.string().min(3).max(1000),
      execute: z.boolean().default(true),
      limit: z.number().int().min(1).max(500).default(100),
    }).parse(request.body ?? {});

    const translation = translateQuestion(body.question);

    // "show me the telemetry" is not a hunt. Saying so is more useful than
    // guessing and returning a misleading empty result.
    if (!translation.understood) {
      return {
        understood: false,
        question: body.question,
        clarification: translation.note,
        spec: null,
        results: null,
      };
    }

    // The translator speaks in relative hours; the hunt engine speaks in
    // absolute timestamps. Dropping sinceHours (as an earlier version did)
    // silently widened every question to the default 7 days.
    const { sinceHours, ...rest } = translation.spec;
    const absoluteSince = new Date(Date.now() - (sinceHours ?? 168) * 3_600_000).toISOString();
    const spec = huntSchema.parse({ ...rest, since: rest.since ?? absoluteSince, limit: body.limit });

    const windowDays = (Date.now() - Date.parse(spec.since)) / 86_400_000;
    if (windowDays > config.limits.huntMaxWindowDays) {
      throw badRequest(`Hunt window exceeds ${config.limits.huntMaxWindowDays} days. Ask about a shorter period.`);
    }

    if (!body.execute) {
      // Dry run: show the analyst exactly what will be asked before it runs.
      return { understood: true, question: body.question, spec, explanation: translation.matched, results: null };
    }

    const compiled = compileHunt(spec, p.tenantId);
    const started = Date.now();
    const bag = [...compiled.values, spec.limit];

    let response;
    if (spec.groupBy) {
      const rows = await db.query(
        `select ${compiled.groupExpr} as bucket, count(*)::int as n,
                min(e.occurred_at) as first_seen, max(e.occurred_at) as last_seen,
                array_agg(distinct e.device_id)::text[] as devices
           from telemetry_events e where ${compiled.where}
          group by 1 order by 2 desc limit $${bag.length}`,
        bag,
      );
      response = {
        mode: 'aggregate',
        groupBy: spec.groupBy,
        results: rows.rows.map((r) => ({ bucket: r.bucket, count: r.n, firstSeen: r.first_seen, lastSeen: r.last_seen, deviceCount: r.devices.length })),
      };
    } else {
      const rows = await db.query(
        `select e.id, e.device_id, d.hostname, e.event_type, e.severity, e.occurred_at, e.techniques, e.data
           from telemetry_events e join devices d on d.id = e.device_id
          where ${compiled.where}
          order by e.occurred_at ${spec.order} limit $${bag.length}`,
        bag,
      );
      response = {
        mode: 'events',
        results: rows.rows.map((r) => ({
          id: Number(r.id), deviceId: r.device_id, hostname: r.hostname, eventType: r.event_type,
          severity: r.severity, occurredAt: r.occurred_at, techniques: r.techniques, data: r.data,
        })),
        count: rows.rows.length,
      };
    }

    await recordHunt(db, p, spec, request, Date.now() - started);

    return {
      understood: true,
      question: body.question,
      spec,
      explanation: translation.matched,
      mode: response.mode,
      results: response.results,
      count: response.results.length,
      answer: summariseResult(spec, response),
      elapsedMs: Date.now() - started,
    };
  }));

  /** Saved hunts: analysts keep queries as reusable "hunt packs". */
  app.get('/saved', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'hunt:execute');
    const rows = await db.query(
      `select id, name, description, query, created_by, created_at from saved_hunts
       where tenant_id = $1 order by created_at desc`,
      [p.tenantId]
    );
    return { hunts: rows.rows.map((r) => ({ id: r.id, name: r.name, description: r.description, query: r.query, createdAt: r.created_at })) };
  }));

  app.post('/saved', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'hunt:execute');
    const body = z.object({
      name: z.string().min(2).max(200),
      description: z.string().max(2000).optional(),
      query: huntSchema,
    }).parse(request.body ?? {});
    const res = await db.query(
      `insert into saved_hunts (tenant_id, name, description, query, created_by) values ($1,$2,$3,$4::jsonb,$5) returning id`,
      [p.tenantId, body.name, body.description ?? null, JSON.stringify(body.query), p.userId]
    );
    reply.code(201);
    return { id: res.rows[0].id };
  }));

  app.delete('/saved/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'hunt:execute');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    await db.query('delete from saved_hunts where id = $1 and tenant_id = $2', [id, p.tenantId]);
    return { deleted: true };
  }));
}

async function recordHunt(db, p, spec, request, elapsedMs) {
  await audit(db, {
    tenantId: p.tenantId,
    actorId: p.userId,
    action: 'hunt.executed',
    detail: { spec: stripUndefined(spec), elapsedMs },
    ...clientMeta(request),
  }).catch(() => {});
}

function stripUndefined(obj) {
  return Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined));
}

export const __test__ = { FIELD_MAP, compileHunt };
