/**
 * Playbook dispatcher: evaluates enabled playbooks with a `detection` trigger
 * against detections created since the last tick. Matches are executed through
 * the SOAR executor with the tenant's guardrails (dry-run, rate limits).
 *
 * Tick state is stored per worker instance; a cursor table would be needed for
 * multi-replica deployments, which is documented in docs/OPERATIONS.md.
 */
import { runPlaybook } from '../services/playbook-service.js';
import { SEVERITY_RANK } from '../services/severity.js';

export async function runPlaybookDispatcher({ db, app, log }) {
  const since = app.__playbookCursor ?? new Date(Date.now() - 60_000);
  const now = new Date();
  app.__playbookCursor = now;

  const detections = await db.query(
    `select x.id, x.tenant_id, x.rule_id, x.rule_name, x.severity, x.device_id, x.techniques, x.detected_at
     from detections x
     where x.detected_at > $1 and x.detected_at <= $2 and x.suppressed = false
     order by x.detected_at asc limit 500`,
    [since.toISOString(), now.toISOString()]
  );
  if (detections.rows.length === 0) return { processed: 0 };

  const books = await db.query(
    `select * from playbooks where enabled and trigger->>'kind' = 'detection'`
  );

  let executed = 0;
  for (const det of detections.rows) {
    for (const book of books.rows) {
      if (book.tenant_id !== det.tenant_id) continue;
      const trigger = book.trigger ?? {};
      if (trigger.severityAtLeast && SEVERITY_RANK[det.severity] < SEVERITY_RANK[trigger.severityAtLeast]) continue;
      if (Array.isArray(trigger.ruleIds) && trigger.ruleIds.length > 0 && !trigger.ruleIds.includes(det.rule_id)) continue;
      try {
        await runPlaybook({ db }, {
          tenantId: det.tenant_id,
          playbook: book,
          trigger: {
            detectionId: det.id, ruleId: det.rule_id, ruleName: det.rule_name,
            severity: det.severity, deviceId: det.device_id, techniques: det.techniques,
          },
          actorId: null,
        });
        executed++;
      } catch (err) {
        log?.warn?.({ playbookId: book.id, err: err.message }, 'playbook dispatch failed');
      }
    }
  }
  return { processed: detections.rows.length, executed };
}
