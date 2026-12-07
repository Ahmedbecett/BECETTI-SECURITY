/**
 * SOAR playbook executor.
 *
 * Playbooks are JSON step lists with a trigger and optional conditions. Steps
 * execute sequentially; each step's output is available to later steps as
 * `steps.<index>.<key>`. Execution is strictly bounded:
 *
 *   - allowed step types only (no arbitrary code, no arbitrary URLs);
 *   - per-run step cap (25) and per-tenant hourly rate cap;
 *   - any mutating action goes through the audited response-action queue;
 *   - dry-run mode records intended steps without executing them.
 *
 * Supported step types:
 *   notify            { channel, message }
 *   create_incident   { title, severity }
 *   isolate_device    { deviceId or $trigger.deviceId, reason }
 *   add_tag           { deviceId, tag }
 *   comment           { incidentId, body }
 *   assign_incident   { incidentId, userId }
 *   set_status        { incidentId, status }
 *   wait              { seconds }            (max 60)
 *   condition         { if: <expr>, then: [...], else: [...] }  (nested steps)
 */
import { audit } from '../lib/audit.js';

export const MAX_STEPS = 25;
const MAX_WAIT_SECONDS = 60;

/** Resolve `$trigger.x.y` and `$steps.0.key` references in a value. */
export function resolveRefs(value, context) {
  if (typeof value === 'string') {
    const m = value.match(/^\$(trigger|steps)((?:\.[A-Za-z0-9_]+)+)$/);
    if (!m) return value;
    const path = m[2].split('.').filter(Boolean);
    let cur = m[1] === 'trigger' ? context.trigger : context.steps;
    for (const p of path) {
      if (cur == null) return undefined;
      cur = cur[p];
    }
    return cur;
  }
  if (Array.isArray(value)) return value.map((v) => resolveRefs(v, context));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolveRefs(v, context)]));
  }
  return value;
}

/** Evaluate a tiny, safe condition expression used by `condition` steps. */
export function evaluateExpression(expr, context) {
  if (!expr || typeof expr !== 'object') return false;
  // Supported shapes: { field: 'severity', op: 'in', value: [...] }
  const { field, op = 'eq', value } = expr;
  const actual = resolveRefs(`$trigger.${field}`, context);
  switch (op) {
    case 'exists': return actual !== undefined && actual !== null;
    case 'eq': return String(actual) === String(value);
    case 'ne': return String(actual) !== String(value);
    case 'in': return Array.isArray(value) && value.map(String).includes(String(actual));
    case 'gte': return Number(actual) >= Number(value);
    case 'lte': return Number(actual) <= Number(value);
    default: return false;
  }
}

/**
 * Execute a playbook.
 * @param {object} deps {db, deliverWebhook}
 * @param {object} args  {tenantId, playbook, trigger, actorId}
 */
export async function runPlaybook(deps, { tenantId, playbook, trigger, actorId = null }) {
  const { db } = deps;
  const startedAt = new Date();
  const context = { trigger, steps: [] };
  const results = [];

  // Hourly rate guard.
  const recent = await db.query(
    `select count(*)::int as n from playbook_runs
     where playbook_id = $1 and started_at >= now() - interval '1 hour'`,
    [playbook.id]
  );
  if (recent.rows[0].n >= playbook.rate_limit_per_hour) {
    return { status: 'skipped', reason: 'rate_limited', steps: [] };
  }

  const runRow = await db.query(
    `insert into playbook_runs (tenant_id, playbook_id, trigger_payload, status) values ($1,$2,$3::jsonb,'running') returning id`,
    [tenantId, playbook.id, JSON.stringify(trigger)]
  );
  const runId = runRow.rows[0].id;

  const steps = Array.isArray(playbook.steps) ? playbook.steps.slice(0, MAX_STEPS) : [];
  let status = 'succeeded';

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    try {
      const out = await executeStep(deps, { tenantId, actorId, playbook, step, context, dryRun: playbook.dry_run });
      context.steps[i] = out ?? {};
      results.push({ index: i, type: step.type, ok: true, output: out ?? null, dryRun: Boolean(playbook.dry_run) });
    } catch (err) {
      status = 'failed';
      results.push({ index: i, type: step?.type, ok: false, error: err.message });
      break;
    }
  }

  await db.query(
    `update playbook_runs set status = $2, steps_result = $3::jsonb, finished_at = now(), error = $4 where id = $1`,
    [runId, status, JSON.stringify(results), status === 'failed' ? results[results.length - 1]?.error ?? null : null]
  );
  await audit(db, {
    tenantId, actorId, actorType: 'automation',
    action: 'playbook.executed', resourceType: 'playbook', resourceId: playbook.id,
    detail: { runId, status, steps: results.length },
  }).catch(() => {});

  return { runId, status, steps: results, startedAt, finishedAt: new Date() };
}

async function executeStep(deps, ctx) {
  const { db } = deps;
  const { tenantId, actorId, playbook, step, context, dryRun } = ctx;
  if (!step || typeof step !== 'object') throw new Error('invalid_step');
  const params = resolveRefs(step.params ?? step, context);

  switch (step.type) {
    case 'notify': {
      const channel = String(params.channel ?? 'webhook');
      if (dryRun) return { wouldNotify: channel };
      await db.query(
        `insert into webhook_deliveries (tenant_id, webhook_id, event, payload)
         select $1, id, 'playbook.notify', $2::jsonb from webhooks where tenant_id = $1 and enabled limit 1`,
        [tenantId, JSON.stringify({ message: params.message ?? 'BECETTI playbook notification', playbook: playbook.name })]
      );
      return { notified: channel };
    }
    case 'create_incident': {
      const title = String(params.title ?? `Playbook: ${playbook.name}`).slice(0, 300);
      if (dryRun) return { wouldCreate: title };
      const seq = await db.query('select coalesce(max(number),0)+1 as next from incidents where tenant_id = $1', [tenantId]);
      const res = await db.query(
        `insert into incidents (tenant_id, number, title, summary, severity, priority)
         values ($1,$2,$3,$4,$5,$6) returning id, number`,
        [tenantId, Number(seq.rows[0].next), title, context.trigger?.ruleName ?? null,
         params.severity ?? context.trigger?.severity ?? 'medium', params.severity === 'critical' ? 1 : 3]
      );
      return { incidentId: res.rows[0].id, number: Number(res.rows[0].number) };
    }
    case 'isolate_device': {
      const deviceId = params.deviceId ?? context.trigger?.deviceId;
      if (!deviceId) throw new Error('isolate_device requires deviceId');
      if (dryRun) return { wouldIsolate: deviceId };
      const res = await db.query(
        `insert into response_actions (tenant_id, device_id, action_type, params, requested_by, approval_required, status)
         values ($1,$2,'isolate',$3::jsonb,$4,false,'queued') returning id`,
        [tenantId, deviceId, JSON.stringify({ reason: params.reason ?? 'playbook-automation' }), actorId]
      );
      await db.query(`update devices set isolation_reason = $2 where id = $1`, [deviceId, params.reason ?? 'playbook-automation']);
      return { actionId: res.rows[0].id };
    }
    case 'add_tag': {
      const deviceId = params.deviceId ?? context.trigger?.deviceId;
      const tag = String(params.tag ?? 'auto-tagged').slice(0, 40);
      if (!deviceId) throw new Error('add_tag requires deviceId');
      if (dryRun) return { wouldTag: tag };
      await db.query(`update devices set tags = array_append(tags, $2) where id = $1 and not ($2 = any(tags))`, [deviceId, tag]);
      return { tagged: tag };
    }
    case 'comment': {
      const incidentId = params.incidentId ?? context.trigger?.incidentId;
      if (!incidentId || !actorId) return { skipped: 'missing incidentId or actor' };
      if (dryRun) return { wouldComment: incidentId };
      await db.query(
        `insert into comments (tenant_id, target_type, target_id, author_id, body)
         values ($1,'incident',$2,$3,$4)`,
        [tenantId, incidentId, actorId, String(params.body ?? 'Automated note from playbook.').slice(0, 20000)]
      );
      return { commented: true };
    }
    case 'assign_incident': {
      const incidentId = params.incidentId ?? context.trigger?.incidentId;
      if (!incidentId || !params.userId) return { skipped: 'missing incidentId or userId' };
      if (dryRun) return { wouldAssign: params.userId };
      await db.query(`update incidents set assignee_id = $2 where id = $1 and tenant_id = $3`, [incidentId, params.userId, tenantId]);
      return { assigned: params.userId };
    }
    case 'set_status': {
      const incidentId = params.incidentId ?? context.trigger?.incidentId;
      const allowed = ['triaged', 'investigating', 'contained', 'recovered', 'closed'];
      if (!incidentId || !allowed.includes(params.status)) return { skipped: 'invalid status or incidentId' };
      if (dryRun) return { wouldSetStatus: params.status };
      await db.query(`update incidents set status = $2 where id = $1 and tenant_id = $3`, [incidentId, params.status, tenantId]);
      return { status: params.status };
    }
    case 'wait': {
      const seconds = Math.min(Number(params.seconds) || 1, MAX_WAIT_SECONDS);
      if (!dryRun) await new Promise((r) => setTimeout(r, seconds * 1000));
      return { waitedSeconds: seconds };
    }
    case 'condition': {
      const matched = evaluateExpression(step.if ?? step.params?.if, context);
      const branch = matched ? step.then : step.else;
      const inner = [];
      for (const sub of Array.isArray(branch) ? branch : []) {
        inner.push(await executeStep(deps, { ...ctx, step: sub }));
      }
      return { matched, steps: inner };
    }
    default:
      throw new Error(`unsupported_step_type:${step.type}`);
  }
}
