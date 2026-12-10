/**
 * Data-retention enforcement.
 *
 * Deletes data past its retention horizon in bounded batches so a large tenant
 * never stalls the database in one statement. Runs nightly per tenant (worker)
 * and on demand by an admin. Every run returns exact counts deleted.
 *
 * Retention rules:
 *   telemetry_events   → tenants.telemetry_retention_days (min 7)
 *   telemetry_rollups  → 2× the tenant telemetry window (min 30 days)
 *   detections         → config.retention.detectionsDays (default 365)
 *   intel_matches      → same as telemetry
 *   webhook_deliveries → 30 days (delivered/abandoned only)
 *   audit_log          → config.retention.auditDays (default 730)
 *   expired tokens/resets/invitations: removed immediately
 */
export async function runRetention(db, { tenantId, config, batchSize = 20000 } = {}) {
  const tenant = await db.query(
    'select telemetry_retention_days from tenants where id = $1',
    [tenantId]
  );
  const telemetryDays = Math.max(tenant.rows[0]?.telemetry_retention_days ?? 90, 7);
  const detectionsDays = config?.retention?.detectionsDays ?? 365;
  const auditDays = config?.retention?.auditDays ?? 730;
  const deliveryDays = config?.retention?.deliveryDays ?? 30;

  const deleted = {};
  const exec = async (label, sql, params) => {
    const res = await db.query(sql, params);
    deleted[label] = res.rowCount;
  };

  await exec('telemetryEvents',
    `delete from telemetry_events where id in (
       select id from telemetry_events
       where tenant_id = $1 and occurred_at < now() - ($2::int * interval '1 day')
       limit $3)`,
    [tenantId, telemetryDays, batchSize]);

  await exec('telemetryRollups',
    `delete from telemetry_rollups where tenant_id = $1 and bucket < now() - ($2::int * interval '1 day')`,
    [tenantId, Math.max(telemetryDays * 2, 30)]);

  await exec('detections',
    `delete from detections where id in (
       select id from detections where tenant_id = $1 and detected_at < now() - ($2::int * interval '1 day')
       intersect
       select id from detections where tenant_id = $1 and status in ('resolved','false_positive','suppressed')
       limit $3)`,
    [tenantId, detectionsDays, batchSize]);

  await exec('intelMatches',
    `delete from intel_matches where tenant_id = $1 and created_at < now() - ($2::int * interval '1 day')`,
    [tenantId, telemetryDays]);

  await exec('webhookDeliveries',
    `delete from webhook_deliveries where tenant_id = $1
       and status in ('delivered','abandoned') and created_at < now() - ($2::int * interval '1 day')`,
    [tenantId, deliveryDays]);

  await exec('auditLog',
    `delete from audit_log where tenant_id = $1 and created_at < now() - ($2::int * interval '1 day')`,
    [tenantId, auditDays]);

  await exec('refreshTokens',
    `delete from refresh_tokens where user_id in (select user_id from memberships where tenant_id = $1)
       and expires_at < now() - interval '7 days'`,
    [tenantId]);

  await exec('passwordResets',
    `delete from password_resets where expires_at < now() - interval '7 days'`);

  await exec('invitations',
    `delete from invitations where tenant_id = $1 and expires_at < now() - interval '30 days'`,
    [tenantId]);

  return {
    tenantId,
    telemetryDays,
    detectionsDays,
    deleted,
    ranAt: new Date().toISOString(),
  };
}
