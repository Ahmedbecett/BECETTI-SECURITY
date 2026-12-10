/**
 * Detection engine: turns a batch of telemetry events into deduplicated,
 * suppressions-aware, correlated detections.
 *
 * The engine is deliberately synchronous and side-effect free so it can run:
 *   - in the API request path (instant detections on ingest),
 *   - in a background worker replaying historical telemetry,
 *   - in unit tests against fixture corpora,
 * with identical results. Persistence happens in the caller.
 *
 * Key behaviours
 *   - Per-event rules evaluate immediately.
 *   - Correlation rules keep a bounded in-memory sliding window keyed by
 *     (rule, group value) and fire once when the threshold is crossed, then
 *     enter a cool-down so a 10,000-event burst produces one alert, not 10,000.
 *   - Suppression: a matching detection is annotated `suppressed` (not dropped)
 *     so analysts can still audit the raw events.
 *   - Every detection carries the techniques of the rule that produced it plus
 *     any techniques observed in the event payload.
 */

import { BUILTIN_RULES, rulesForEvent } from './builtin-rules.js';
import { evaluateCondition, getPath } from './condition.js';
import { normalizeTechniqueId } from './mitre.js';

const MAX_WINDOWS = 20_000;

/** Deterministic id for a detection so the same event never alerts twice. */
export function detectionId(ruleId, eventUid) {
  return `${ruleId}:${eventUid ?? 'unknown'}`;
}

export class DetectionEngine {
  /**
   * @param {{rules?: object[], clock?: () => number}} opts
   */
  constructor(opts = {}) {
    this.rules = opts.rules ?? BUILTIN_RULES;
    this.clock = opts.clock ?? (() => Date.now());
    /** Map<string, Map<groupValue, number[]>> — correlation windows. */
    this.windows = new Map();
    /** Map<ruleId, Map<groupValue, number>> — last fire timestamp (cool-down). */
    this.lastFired = new Map();
    this.stats = { eventsEvaluated: 0, detections: 0, correlations: 0, suppressed: 0 };
    this.index = buildIndex(this.rules);
  }

  /** Replace the rule set (hot reload from DB or tenant overrides). */
  setRules(rules) {
    this.rules = rules;
    this.index = buildIndex(rules);
    this.windows.clear();
    this.lastFired.clear();
  }

  /**
   * Evaluate one normalized event.
   * @param {object} event
   * @param {{platform?: string, deviceId?: string, tenantId?: string}} context
   * @returns {object[]} detections produced by this event
   */
  evaluate(event, context = {}) {
    this.stats.eventsEvaluated += 1;
    const platform = context.platform ?? event?.device?.platform ?? 'windows';
    const eventType = event?.event_type ?? 'unknown';
    const candidates = this.index.forEvent(eventType, platform);
    const now = this.clock();
    const out = [];

    for (const rule of candidates) {
      if (rule.correlation) {
        const d = this.#evaluateCorrelated(rule, event, now, context);
        if (d) out.push(d);
        continue;
      }
      if (!evaluateCondition(rule.condition, event)) continue;
      out.push(this.#materialize(rule, event, now, context, { correlated: false }));
    }

    for (const d of out) {
      const suppression = this.#isSuppressed(d, event, now);
      if (suppression) {
        d.suppressed = true;
        d.suppression_reason = suppression;
        this.stats.suppressed += 1;
      }
      if (!d.suppressed) this.stats.detections += 1;
    }
    return out;
  }

  #evaluateCorrelated(rule, event, now, context) {
    const { windowSeconds, threshold, groupBy, distinctBy } = rule.correlation;
    // The leaf condition still gates what counts toward the window.
    if (!evaluateCondition(rule.condition, event)) return null;

    // Two correlation shapes:
    //   count    — N occurrences of the same group value (e.g. 5 failed logons
    //              for one user). Group key = groupBy value.
    //   distinct — N *distinct* values inside one window anchored on the device
    //              (e.g. RDP to 5 different peers = lateral fan-out). Group key
    //              is the device, values are deduplicated.
    const mode = distinctBy ? 'distinct' : 'count';
    const groupValue = mode === 'distinct'
      ? (context.deviceId ?? 'any')
      : groupBy
        ? String(getPath(event, groupBy) ?? '∅')
        : '∅';
    const key = `${rule.id}|${context.deviceId ?? 'any'}|${groupValue}`;
    if (!this.windows.has(rule.id)) this.windows.set(rule.id, new Map());
    const perRule = this.windows.get(rule.id);
    const windowMs = windowSeconds * 1000;

    if (mode === 'distinct') {
      // Store [timestamp, value] pairs and count unique values inside the window.
      const existing = (perRule.get(key) ?? []).filter(([ts]) => now - ts <= windowMs);
      const seenValue = String(getPath(event, distinctBy) ?? '∅');
      if (!existing.some(([, v]) => v === seenValue)) existing.push([now, seenValue]);
      perRule.set(key, existing);
      if (this.windows.size > 2000) this.#prune(now);
      if (existing.length < threshold) return null;
      if (!this.lastFired.has(rule.id)) this.lastFired.set(rule.id, new Map());
      const firedDistinct = this.lastFired.get(rule.id);
      const lastD = firedDistinct.get(key) ?? 0;
      if (now - lastD < windowMs) return null;
      firedDistinct.set(key, now);
      this.stats.correlations += 1;
      const detection = this.#materialize(rule, event, now, context, { correlated: true });
      detection.correlation = {
        mode, distinct_by: distinctBy, window_seconds: windowSeconds, threshold, observed: existing.length,
      };
      return detection;
    }

    const stamps = (perRule.get(key) ?? []).filter((ts) => now - ts <= windowMs);
    stamps.push(now);
    perRule.set(key, stamps);

    // Bound memory: drop obsolete windows when the map grows large.
    if (this.windows.size > 2000) this.#prune(now);

    if (stamps.length < threshold) return null;

    // Cool-down equals the window: at most one alert per window per group.
    if (!this.lastFired.has(rule.id)) this.lastFired.set(rule.id, new Map());
    const fired = this.lastFired.get(rule.id);
    const last = fired.get(key) ?? 0;
    if (now - last < windowMs) return null;
    fired.set(key, now);

    this.stats.correlations += 1;
    const detection = this.#materialize(rule, event, now, context, { correlated: true });
    detection.correlation = {
      group_by: groupBy ?? null,
      group_value: groupValue,
      window_seconds: windowSeconds,
      threshold,
      observed: stamps.length,
    };
    return detection;
  }

  #materialize(rule, event, now, context, { correlated }) {
    const techniques = new Set((rule.techniques ?? []).map(normalizeTechniqueId).filter(Boolean));
    for (const t of event?.techniques ?? []) {
      const n = normalizeTechniqueId(t);
      if (n) techniques.add(n);
    }
    const eventUid = event?.event_uid ?? event?.id ?? `${event?.occurred_at ?? now}`;
    return {
      id: correlated ? `corr:${rule.id}:${context.deviceId ?? 'any'}:${now}` : detectionId(rule.id, eventUid),
      rule_id: rule.id,
      rule_name: rule.name,
      severity: rule.severity,
      category: rule.category,
      description: rule.description,
      techniques: [...techniques],
      event_type: event?.event_type,
      occurred_at: event?.occurred_at ?? new Date(now).toISOString(),
      detected_at: new Date(now).toISOString(),
      device_id: context.deviceId ?? event?.device?.id ?? null,
      host_hostname: event?.host?.hostname ?? event?.host?.name ?? null,
      event_uid: eventUid,
      evidence: summarizeEvidence(event),
      tags: rule.tags ?? [],
      correlated,
      suppressed: false,
    };
  }

  #isSuppressed(detection, event, now) {
    const rule = this.rules.find((r) => r.id === detection.rule_id);
    const s = rule?.suppression;
    if (!s) return null;
    const value = s.key ? String(getPath(event, s.key) ?? detection.rule_id) : detection.rule_id;
    const key = `${rule.id}|${value}`;
    if (!this.lastFired.has(`sup:${rule.id}`)) this.lastFired.set(`sup:${rule.id}`, new Map());
    const store = this.lastFired.get(`sup:${rule.id}`);
    const last = store.get(key) ?? 0;
    if (now - last < s.seconds * 1000) return `${rule.id} suppressed for ${s.seconds}s (key=${value})`;
    store.set(key, now);
    return null;
  }

  #prune(now) {
    for (const [ruleId, perRule] of this.windows) {
      for (const [key, stamps] of perRule) {
        if (stamps.length === 0 || now - stamps[stamps.length - 1] > 3_600_000) perRule.delete(key);
      }
      if (perRule.size === 0) this.windows.delete(ruleId);
    }
    if (this.windows.size > MAX_WINDOWS) this.windows.clear();
  }
}

/** Prefilter rules by (event type, platform) at construction time. */
function buildIndex(rules) {
  const byKey = new Map();
  const all = [];
  for (const rule of rules) {
    all.push(rule);
    for (const type of rule.eventTypes ?? ['*']) {
      for (const platform of rule.platforms ?? ['*']) {
        const key = `${type}|${platform}`;
        if (!byKey.has(key)) byKey.set(key, []);
        byKey.get(key).push(rule);
      }
    }
  }
  return {
    forEvent(eventType, platform) {
      const hit = new Set();
      for (const r of byKey.get(`${eventType}|${platform}`) ?? []) hit.add(r);
      for (const r of byKey.get(`${eventType}|*`) ?? []) hit.add(r);
      for (const r of byKey.get(`*|${platform}`) ?? []) hit.add(r);
      for (const r of byKey.get('*|*') ?? []) hit.add(r);
      // Legacy fallback for rules whose types were mutated post-construction.
      if (hit.size === 0) {
        for (const r of rulesForEvent(eventType, platform)) hit.add(r);
      }
      return [...hit];
    },
  };
}

/** Compact, human-readable evidence excerpt stored with each detection. */
export function summarizeEvidence(event) {
  const pick = (path) => getPath(event, path);
  const ev = {
    event_type: event?.event_type,
    severity: event?.severity,
    process: compact(pick('process.name'), pick('process.command_line')),
    parent: compact(pick('process.parent.name'), pick('process.parent.command_line')),
    file: compact(pick('file.path'), pick('file.extension')),
    network: compact(
      pick('network.destination.ip') ?? pick('network.destination.host'),
      pick('network.destination.port')
    ),
    registry: compact(pick('registry.key'), pick('registry.value')),
    user: pick('user.name') ?? pick('auth.user') ?? undefined,
  };
  return Object.fromEntries(Object.entries(ev).filter(([, v]) => v !== undefined && v !== null));
}

function compact(a, b) {
  if (a === undefined && b === undefined) return undefined;
  return [a, b].filter((x) => x !== undefined && x !== null && x !== '').join(' · ').slice(0, 512) || undefined;
}

/** Run a batch of events through the engine (convenience for workers/tests). */
export function runBatch(engine, events, context = {}) {
  const detections = [];
  for (const event of events) detections.push(...engine.evaluate(event, context));
  return detections;
}
