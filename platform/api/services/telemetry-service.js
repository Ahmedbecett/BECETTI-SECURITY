/**
 * Telemetry ingest pipeline.
 *
 *   raw events ──▶ normalize ──▶ validate ──▶ intel annotate
 *              ──▶ detect (engine) ──▶ persist events + detections
 *              ──▶ emit webhook events ──▶ return ingest summary
 *
 * Design constraints:
 *   - Idempotent: events carrying an `event_uid` are stored once; retries are
 *     counted as duplicates, never double-alerted.
 *   - Bounded: a single batch is capped (config.limits.telemetryBatch).
 *   - Atomic per batch: events + detections commit together so a crash can
 *     never leave detections pointing at unstored events.
 *   - Fast: one INSERT for events, one INSERT for detections (no per-row WAL
 *     round-trips), intel matched in a single query.
 */
import { normalizeEvent, validateEvent, compactObject } from '../lib/normalize.js';
import { observablesOf, matchObservables, annotateEvent, recordMatches } from './intel-service.js';
import { detectionId } from '../detection/engine.js';
import { normalizeTechniqueId } from '../detection/mitre.js';

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/**
 * @param {object} app Fastify instance with deps
 * @param {{tenantId: string, device: object, rawEvents: object[]}} input
 */
export async function ingestBatch(app, { tenantId, device, rawEvents }) {
  const { db } = app.deps;
  const platform = device.platform;
  const startedAt = Date.now();
  if (!Array.isArray(rawEvents) || rawEvents.length === 0) {
    return emptySummary(startedAt);
  }

  // 1. Normalize + validate. Invalid events are reported, never silently dropped.
  const normalized = [];
  const rejected = [];
  for (const raw of rawEvents) {
    try {
      const ev = normalizeEvent(raw, { defaultPlatform: platform });
      const errors = validateEvent(ev);
      if (errors.length > 0) {
        rejected.push({ eventUid: ev.event_uid ?? null, errors });
        continue;
      }
      ev.device = { ...ev.device, id: device.id, platform };
      ev.host = { ...ev.host, hostname: ev.host.hostname ?? device.hostname };
      normalized.push(ev);
    } catch (err) {
      rejected.push({ eventUid: null, errors: [err.message] });
    }
  }
  if (normalized.length === 0) {
    return { ...emptySummary(startedAt), rejected: rejected.length, rejects: rejected.slice(0, 20) };
  }

  // 2. Intel enrichment (single query for the whole batch).
  const allObservables = normalized.flatMap((e) => observablesOf(e));
  let intelMap = new Map();
  try {
    intelMap = await matchObservables(db, tenantId, allObservables);
  } catch (err) {
    app.log?.warn({ err }, 'intel matching unavailable; continuing without enrichment');
  }
  const intelHits = [];
  for (const ev of normalized) {
    const { hits } = annotateEvent(ev, intelMap);
    for (const h of hits) intelHits.push({ ...h, eventUid: ev.event_uid });
  }

  // 3. Detection (in-process, side-effect free).
  const engine = app.deps.engine;
  const detections = [];
  for (const ev of normalized) {
    const produced = engine.evaluate(ev, { platform, deviceId: device.id, tenantId });
    for (const d of produced) detections.push({ ...d, _event: ev });
  }

  // 4. Persist atomically.
  const persist = await persistBatch(db, { tenantId, device, events: normalized, detections });

  // 5. Intel match records (best-effort; never blocks ingest).
  if (intelHits.length > 0) {
    const eventUidToDetection = new Map(detections.filter((d) => !d.suppressed).map((d) => [d._event.event_uid, d.persistedId]));
    const hitsForRecord = intelHits
      .filter((h) => h.indicatorId)
      .map((h) => ({ ...h, indicatorId: h.indicatorId, detectionDbId: eventUidToDetection.get(h.eventUid) }));
    recordMatches(db, {
      tenantId,
      deviceId: device.id,
      detectionId: null,
      hits: hitsForRecord,
      context: { source: 'ingest' },
    }).catch((err) => app.log?.warn({ err }, 'intel match recording failed'));
  }

  // 6. Notify webhooks about new detections (queue only; delivery is async).
  if (persist.newDetections.length > 0) {
    await queueWebhookEvents(db, tenantId, 'detection.created', persist.newDetections).catch((err) =>
      app.log?.warn({ err }, 'webhook queueing failed')
    );
  }

  // `accepted` must mean "stored", not "parsed". The agent uses it to decide
  // whether to drop a batch from its spool; reporting a duplicate as accepted
  // tells the agent its telemetry landed when the platform discarded it.
  return {
    accepted: normalized.length - persist.duplicates,
    rejected: rejected.length,
    rejects: rejected.slice(0, 20),
    duplicates: persist.duplicates,
    // Only detections this call actually created. `detections` also contains
    // ones that matched but were deduplicated away (same rule + same event uid),
    // and reporting those as new would make a retried batch look like a fresh
    // alert — the agent would re-notify the user for an incident already shown.
    detections: persist.newDetections.map((d) => ({
      ruleId: d.ruleId,
      ruleName: d.ruleName,
      severity: d.severity,
      suppressed: false,
      techniques: d.techniques,
      detectionId: d.id,
    })),
    intelMatches: intelHits.length,
    durationMs: Date.now() - startedAt,
  };
}

/**
 * Insert events + detections in one transaction using multi-row VALUES.
 * Returns the number of duplicate events skipped and the detections that were
 * newly created (used for webhooks).
 */
async function persistBatch(db, { tenantId, device, events, detections }) {
  const newDetections = [];
  let duplicates = 0;

  await db.tx(async (tx) => {
    // ---- events ----
    const eventParams = [];
    const eventTuples = [];
    const uidIndex = new Map();

    for (const ev of events) {
      const b = eventParams.length;
      eventTuples.push(
        `($${b + 1}::uuid, $${b + 2}::uuid, $${b + 3}, $${b + 4}, $${b + 5}::timestamptz, $${b + 6}::uuid, $${b + 7}::jsonb, $${b + 8}::text[], $${b + 9})`
      );
      eventParams.push(
        tenantId,
        device.id,
        ev.event_type,
        ev.severity,
        ev.occurred_at,
        ev.correlation_id ?? null,
        JSON.stringify(compactObject(stripEventOfDerived(ev))),
        ev.techniques ?? [],
        ev.event_uid ?? null
      );
    }

    const insertedEvents = await tx.query(
      `insert into telemetry_events
         (tenant_id, device_id, event_type, severity, occurred_at, correlation_id, data, techniques, event_uid)
       values ${eventTuples.join(', ')}
       on conflict (tenant_id, event_uid) where event_uid is not null do nothing
       returning id, event_uid`,
      eventParams
    );
    for (const row of insertedEvents.rows) {
      if (row.event_uid) uidIndex.set(row.event_uid, row.id);
    }
    duplicates = events.filter((e) => e.event_uid).length - insertedEvents.rows.length;

    // ---- detections ----
    if (detections.length === 0) return;
    const detParams = [];
    const detTuples = [];
    for (const d of detections) {
      // Detections referencing a duplicate event are skipped: the original event
      // already produced (or will produce) them.
      const eventDbId = d._event.event_uid ? uidIndex.get(d._event.event_uid) : null;
      if (d._event.event_uid && !eventDbId) continue;

      const b = detParams.length;
      detTuples.push(
        `($${b + 1}::uuid, $${b + 2}::uuid, $${b + 3}, $${b + 4}, $${b + 5}, $${b + 6}, $${b + 7}, $${b + 8}::text[], $${b + 9}::text[], $${b + 10}, $${b + 11}, $${b + 12}::timestamptz, $${b + 13}::jsonb, $${b + 14}, $${b + 15}::jsonb, $${b + 16}, $${b + 17}, $${b + 18})`
      );
      detParams.push(
        tenantId,
        device.id,
        d.rule_id,
        d.rule_name,
        d.severity,
        d.category,
        d.description,
        d.techniques ?? [],
        d.tags ?? [],
        d.event_type,
        d.event_uid,
        d.occurred_at,
        JSON.stringify(d.evidence ?? {}),
        d.correlated ?? false,
        d.correlation ? JSON.stringify(d.correlation) : null,
        d.suppressed ?? false,
        d.suppression_reason ?? null,
        d.id // dedupe_key (rule + event uid)
      );
    }
    if (detTuples.length === 0) return;

    const insertedDetections = await tx.query(
      `insert into detections
         (tenant_id, device_id, rule_id, rule_name, severity, category, description,
          techniques, tags, event_type, event_uid, occurred_at, evidence, correlated,
          correlation, suppressed, suppression_reason, dedupe_key)
       values ${detTuples.join(', ')}
       on conflict (tenant_id, dedupe_key) do nothing
       returning id, rule_id, rule_name, severity, techniques, device_id, occurred_at, evidence`,
      detParams
    );

    for (const row of insertedDetections.rows) {
      newDetections.push({
        id: row.id,
        ruleId: row.rule_id,
        ruleName: row.rule_name,
        severity: row.severity,
        techniques: row.techniques,
        deviceId: row.device_id,
        occurredAt: row.occurred_at,
        evidence: row.evidence,
      });
    }

    // Stamp detections back onto detection objects for intel linkage.
    const byRuleUid = new Map();
    for (const row of insertedDetections.rows) byRuleUid.set(`${row.rule_id}:${row.device_id}`, row.id);
    for (const d of detections) {
      d.persistedId = byRuleUid.get(`${d.rule_id}:${device.id}`) ?? null;
    }

    // ---- device activity counters ----
    const maxSeverityRank = events.reduce((acc, e) => Math.max(acc, SEVERITY_RANK[e.severity] ?? 0), 0);
    await tx.query(
      `update devices set last_seen_at = now(),
         status = case when status in ('pending','offline') then 'online' else status end
       where id = $1`,
      [device.id]
    );
    if (maxSeverityRank >= 3) {
      // High/critical telemetry nudges the device risk score upward (capped).
      const delta = maxSeverityRank >= 4 ? 8 : 4;
      await tx.query(
        `insert into risk_factors (tenant_id, device_id, factor, weight, detail, expires_at)
         values ($1, $2, 'high_severity_telemetry', $3, $4::jsonb, now() + interval '24 hours')`,
        [tenantId, device.id, delta, JSON.stringify({ events: events.length })]
      );
    }
  });

  return { duplicates, newDetections };
}

/** Remove normalized-only keys before persisting into the JSONB payload. */
function stripEventOfDerived(ev) {
  const { event_type, severity, occurred_at, correlation_id, event_uid, techniques, device, host, ...rest } = ev;
  return { device, host, ...rest };
}

async function queueWebhookEvents(db, tenantId, event, detections) {
  const hooks = await db.query(
    `select id from webhooks where tenant_id = $1 and enabled and ($2 = any(events))`,
    [tenantId, event]
  );
  if (hooks.rows.length === 0) return;
  const params = [];
  const tuples = [];
  for (const hook of hooks.rows) {
    const b = params.length;
    tuples.push(`($${b + 1}::uuid, $${b + 2}::uuid, $${b + 3}, $${b + 4}::jsonb)`);
    params.push(tenantId, hook.id, event, JSON.stringify({ event, detections }));
  }
  await db.query(
    `insert into webhook_deliveries (tenant_id, webhook_id, event, payload) values ${tuples.join(', ')}`,
    params
  );
}

function emptySummary(startedAt) {
  return { accepted: 0, rejected: 0, rejects: [], duplicates: 0, detections: [], intelMatches: 0, durationMs: Date.now() - startedAt };
}

/** Persist a correlation dedupe key check helper used by tests. */
export const __test__ = { detectionId, normalizeTechniqueId };
