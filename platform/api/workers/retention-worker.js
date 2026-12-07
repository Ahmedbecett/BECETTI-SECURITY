/**
 * Retention worker: runs the retention policy for every active tenant once per
 * cycle. Tenants are processed sequentially to keep database load predictable.
 */
import { runRetention } from '../services/retention-service.js';

export async function runRetentionSweep({ db, config, log }) {
  const tenants = await db.query("select id from tenants where status = 'active'");
  let deleted = 0;
  for (const t of tenants.rows) {
    try {
      const result = await runRetention(db, { tenantId: t.id, config });
      deleted += Object.values(result.deleted).reduce((a, b) => a + b, 0);
    } catch (err) {
      log?.error?.({ tenantId: t.id, err }, 'retention failed for tenant');
    }
  }
  return { processed: tenants.rows.length, deleted };
}
