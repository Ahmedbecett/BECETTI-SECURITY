/**
 * Rollup worker: precomputes hourly telemetry aggregates for every tenant that
 * has events in the last 48 hours. Uses INSERT ... ON CONFLICT so re-runs are
 * idempotent and late-arriving events are folded into existing buckets.
 */
export async function runRollups({ db, log }) {
  const tenants = await db.query(
    `select distinct tenant_id from telemetry_events where occurred_at >= now() - interval '48 hours'`
  );
  let buckets = 0;
  for (const t of tenants.rows) {
    const res = await db.query(
      `insert into telemetry_rollups (tenant_id, bucket, granularity, event_type, severity, event_count, device_count)
       select tenant_id, date_trunc('hour', occurred_at), 'hour', event_type, severity, count(*), count(distinct device_id)
       from telemetry_events
       where tenant_id = $1 and occurred_at >= now() - interval '48 hours'
       group by 1,2,3,4,5
       on conflict (tenant_id, bucket, granularity, event_type, severity)
       do update set event_count = excluded.event_count, device_count = excluded.device_count`,
      [t.tenant_id]
    );
    buckets += res.rowCount;
  }
  return { processed: tenants.rows.length, buckets };
}
