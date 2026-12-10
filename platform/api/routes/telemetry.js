/**
 * Telemetry API.
 *
 *   POST /ingest/agent        agent batch ingest (per-device key)
 *   GET  /telemetry           search/query events (analyst UI, CSV export)
 *   GET  /telemetry/aggregate time-bucket counts for dashboards
 *   GET  /telemetry/timeline  severity-over-time series
 *   GET  /telemetry/:id       single event with full payload
 *   POST /telemetry/rollup    trigger an hourly rollup (worker/ops use)
 */
import { z } from 'zod';
import { handler, badRequest, forbidden, notFound, payloadTooLarge } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { sha256 } from '../lib/password.js';
import { ingestBatch } from '../services/telemetry-service.js';
import { pageParams, camelize } from '../lib/repository.js';

const eventSchema = z.record(z.string(), z.unknown());

export default async function telemetryRoutes(app) {
  const { db, config } = app.deps;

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

  // ------------------------------------------------------------- ingest ----
  app.post('/ingest/agent', handler(async (request, reply) => {
    const device = await resolveAgent(request);
    const body = z
      .object({
        deviceKey: z.string().optional(),
        batchId: z.string().max(128).optional(),
        sentAt: z.string().optional(),
        events: z.array(eventSchema).min(1).max(config.limits.telemetryBatch),
      })
      .parse(request.body ?? {});

    if (body.events.length > config.limits.telemetryBatch) {
      throw payloadTooLarge(`A batch may contain at most ${config.limits.telemetryBatch} events.`);
    }

    const summary = await ingestBatch(app, { tenantId: device.tenant_id, device, rawEvents: body.events });

    // Daily per-device quota enforcement is advisory: we record when exceeded
    // rather than dropping evidence, and surface it to admins.
    const usage = await db.query(
      `insert into usage_counters (tenant_id, metric, period_start, value)
       values ($1, 'telemetry.events', current_date, $2)
       on conflict (tenant_id, metric, period_start) do update set value = usage_counters.value + excluded.value
       returning value`,
      [device.tenant_id, summary.accepted]
    );
    if (usage.rows[0].value > config.limits.telemetryEventsPerDayPerDevice * 10) {
      request.log?.warn({ tenantId: device.tenant_id }, 'telemetry quota exceeded');
    }

    reply.code(202);
    return { accepted: summary.accepted, detections: summary.detections, duplicates: summary.duplicates, intelMatches: summary.intelMatches };
  }));

  // ------------------------------------------------------------- search ----
  const buildEventFilters = (q, tenantId) => {
    const where = ['e.tenant_id = $1'];
    const bag = [tenantId];
    if (q.deviceId) {
      bag.push(q.deviceId);
      where.push(`e.device_id = $${bag.length}::uuid`);
    }
    if (q.eventType) {
      bag.push(q.eventType);
      where.push(`e.event_type = $${bag.length}`);
    }
    if (q.severity) {
      const list = String(q.severity).split(',').filter(Boolean);
      bag.push(list);
      where.push(`e.severity = any($${bag.length}::text[])`);
    }
    if (q.since) {
      bag.push(new Date(String(q.since)).toISOString());
      where.push(`e.occurred_at >= $${bag.length}::timestamptz`);
    }
    if (q.until) {
      bag.push(new Date(String(q.until)).toISOString());
      where.push(`e.occurred_at <= $${bag.length}::timestamptz`);
    }
    if (q.technique) {
      bag.push([String(q.technique).toUpperCase()]);
      where.push(`e.techniques && $${bag.length}::text[]`);
    }
    if (q.process) {
      bag.push(String(q.process).toLowerCase());
      where.push(`lower(e.data -> 'process' ->> 'name') = $${bag.length}`);
    }
    if (q.host) {
      bag.push(`%${String(q.host).toLowerCase()}%`);
      where.push(`lower(e.data -> 'host' ->> 'hostname') like $${bag.length}`);
    }
    if (q.ip) {
      bag.push(String(q.ip));
      where.push(`(e.data -> 'network' -> 'destination' ->> 'ip') = $${bag.length}`);
    }
    if (q.sha256) {
      bag.push(String(q.sha256).toLowerCase());
      where.push(`(lower(e.data -> 'file' ->> 'sha256') = $${bag.length} or lower(e.data -> 'process' ->> 'sha256') = $${bag.length})`);
    }
    return { where, bag };
  };

  app.get('/telemetry', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'telemetry:read');
    const { limit, offset } = pageParams(request.query, { defaultLimit: 100, maxLimit: 1000 });
    const { where, bag } = buildEventFilters(request.query, p.tenantId);
    bag.push(limit, offset);

    const rows = await db.query(
      `select e.id, e.device_id, d.hostname, e.event_type, e.severity, e.occurred_at, e.received_at,
              e.techniques, e.data, e.correlation_id
       from telemetry_events e join devices d on d.id = e.device_id
       where ${where.join(' and ')}
       order by e.occurred_at desc
       limit $${bag.length - 1} offset $${bag.length}`,
      bag
    );
    const total = await db.query(
      `select count(*)::int as n from telemetry_events e where ${where.join(' and ')}`,
      bag.slice(0, -2)
    );
    return {
      events: rows.rows.map((r) => ({
        id: Number(r.id),
        deviceId: r.device_id,
        hostname: r.hostname,
        eventType: r.event_type,
        severity: r.severity,
        occurredAt: r.occurred_at,
        receivedAt: r.received_at,
        techniques: r.techniques,
        correlationId: r.correlation_id,
        data: r.data,
      })),
      total: total.rows[0].n,
      limit,
      offset,
    };
  }));

  // ---------------------------------------------------------- aggregate ----
  app.get('/telemetry/aggregate', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'telemetry:read');
    const q = z
      .object({
        interval: z.enum(['hour', 'day']).default('hour'),
        since: z.string().optional(),
        until: z.string().optional(),
        eventType: z.string().optional(),
        deviceId: z.string().uuid().optional(),
      })
      .parse(request.query ?? {});
    const bag = [p.tenantId];
    let where = 'tenant_id = $1';
    if (q.since) { bag.push(new Date(q.since).toISOString()); where += ` and occurred_at >= $${bag.length}::timestamptz`; }
    if (q.until) { bag.push(new Date(q.until).toISOString()); where += ` and occurred_at <= $${bag.length}::timestamptz`; }
    if (q.eventType) { bag.push(q.eventType); where += ` and event_type = $${bag.length}`; }
    if (q.deviceId) { bag.push(q.deviceId); where += ` and device_id = $${bag.length}::uuid`; }

    const res = await db.query(
      `select date_trunc('${q.interval === 'day' ? 'day' : 'hour'}', occurred_at) as bucket,
              event_type, severity, count(*)::int as count, count(distinct device_id)::int as devices
       from telemetry_events where ${where}
       group by 1, 2, 3 order by 1 desc limit 5000`,
      bag
    );
    const buckets = new Map();
    for (const r of res.rows) {
      const key = new Date(r.bucket).toISOString();
      if (!buckets.has(key)) buckets.set(key, { bucket: key, total: 0, bySeverity: {}, byType: {} });
      const b = buckets.get(key);
      b.total += r.count;
      b.bySeverity[r.severity] = (b.bySeverity[r.severity] ?? 0) + r.count;
      b.byType[r.event_type] = (b.byType[r.event_type] ?? 0) + r.count;
    }
    return { interval: q.interval, series: [...buckets.values()].sort((a, b) => a.bucket.localeCompare(b.bucket)) };
  }));

  // ----------------------------------------------------------- timeline ----
  app.get('/telemetry/timeline', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'telemetry:read');
    const days = Math.min(Math.max(Number(request.query.days) || 7, 1), 90);
    const res = await db.query(
      `select date_trunc('day', occurred_at) as day,
              count(*)::int as events,
              count(*) filter (where severity in ('high','critical'))::int as high_severity,
              count(distinct device_id)::int as devices
       from telemetry_events
       where tenant_id = $1 and occurred_at >= now() - ($2::int * interval '1 day')
       group by 1 order by 1 asc`,
      [p.tenantId, days]
    );
    return { days, series: res.rows };
  }));

  // ------------------------------------------------------------- detail ----
  app.get('/telemetry/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'telemetry:read');
    const { id } = z.object({ id: z.coerce.number().int().positive() }).parse(request.params);
    const res = await db.query(
      `select e.*, d.hostname, d.platform from telemetry_events e join devices d on d.id = e.device_id
       where e.id = $1 and e.tenant_id = $2`,
      [id, p.tenantId]
    );
    if (res.rows.length === 0) throw notFound('Event not found.');
    const row = res.rows[0];
    // Related events sharing a correlation id (the causal chain).
    const chain = row.correlation_id
      ? await db.query(
          `select id, event_type, severity, occurred_at, data from telemetry_events
           where correlation_id = $1 and tenant_id = $2 order by occurred_at asc limit 100`,
          [row.correlation_id, p.tenantId]
        )
      : { rows: [] };
    return {
      event: camelize(row),
      correlation: chain.rows.map((r) => ({ id: Number(r.id), eventType: r.event_type, severity: r.severity, occurredAt: r.occurred_at, data: r.data })),
    };
  }));

  // ------------------------------------------------------------- rollup ----
  app.post('/telemetry/rollup', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const hours = Math.min(Math.max(Number(request.body?.hours) || 24, 1), 24 * 30);
    const res = await db.query(
      `insert into telemetry_rollups (tenant_id, bucket, granularity, event_type, severity, event_count, device_count)
       select tenant_id, date_trunc('hour', occurred_at), 'hour', event_type, severity, count(*), count(distinct device_id)
       from telemetry_events
       where tenant_id = $1 and occurred_at >= now() - ($2::int * interval '1 hour')
       group by 1,2,3,4,5
       on conflict (tenant_id, bucket, granularity, event_type, severity)
       do update set event_count = excluded.event_count, device_count = excluded.device_count`,
      [p.tenantId, hours]
    );
    return { rolledUpRows: res.rowCount, hours };
  }));

  // -------------------------------------------------------------- export ---
  app.get('/telemetry/export', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'reports:generate');
    const { where, bag } = buildEventFilters(request.query, p.tenantId);
    const rows = await db.query(
      `select e.id, d.hostname, e.event_type, e.severity, e.occurred_at, e.techniques, e.data
       from telemetry_events e join devices d on d.id = e.device_id
       where ${where.join(' and ')} order by e.occurred_at desc limit 50000`,
      bag
    );
    const header = 'id,hostname,event_type,severity,occurred_at,techniques,process,command_line,destination_ip\n';
    const body = rows.rows
      .map((r) => {
        const d = r.data ?? {};
        const csv = [
          r.id,
          r.hostname,
          r.event_type,
          r.severity,
          new Date(r.occurred_at).toISOString(),
          (r.techniques ?? []).join('|'),
          d.process?.name ?? '',
          d.process?.command_line ?? '',
          d.network?.destination?.ip ?? '',
        ]
          .map((v) => `"${String(v ?? '').replace(/"/g, '""').replace(/\n/g, ' ')}"`)
          .join(',');
        return csv;
      })
      .join('\n');
    reply.header('content-type', 'text/csv; charset=utf-8');
    reply.header('content-disposition', `attachment; filename="becetti-telemetry-${Date.now()}.csv"`);
    return header + body;
  }));
}
