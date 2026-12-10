/**
 * Threat-intel matching service.
 *
 * Given an event, checks its observable values (SHA-256, IPs, domains, URLs)
 * against the intel store with a single round-trip, and returns the matches.
 * The service is deliberately write-free during ingest: hit counters are
 * incremented asynchronously so telemetry throughput is never coupled to intel
 * bookkeeping.
 */
import { parentDomain } from '../lib/normalize.js';

/** Collect the observables an event exposes to intel matching. */
export function observablesOf(event) {
  const o = [];
  const add = (kind, value) => {
    if (!value || typeof value !== 'string') return;
    const norm = kind === 'domain' ? value.toLowerCase() : kind === 'url' ? value.toLowerCase() : value.toLowerCase();
    o.push({ kind, value, value_norm: norm });
  };
  add('sha256', event?.process?.sha256);
  add('sha256', event?.file?.sha256);
  add('ip', event?.network?.destination?.ip);
  add('ip', event?.network?.source?.ip);
  add('ip', event?.auth?.source_ip);
  const host = event?.network?.destination?.host ?? event?.dns?.query;
  if (host) {
    add('domain', host);
    const pd = event?.dns?.parent_domain ?? parentDomain(host);
    if (pd && pd !== host) add('domain', pd);
  }
  const url = event?.network?.url ?? event?.raw?.url;
  if (typeof url === 'string') add('url', url);
  return dedupe(o);
}

function dedupe(list) {
  const seen = new Set();
  return list.filter((x) => {
    const k = `${x.kind}|${x.value_norm}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/**
 * Look up observables against the intel store for a tenant.
 * Tenant-local indicators and global (tenant_id is null) indicators both match;
 * when both exist, the higher-confidence one wins.
 *
 * @returns {Promise<Map<string, object>>} keyed by `${kind}|${value_norm}`
 */
export async function matchObservables(db, tenantId, observables) {
  if (observables.length === 0) return new Map();
  const kinds = [...new Set(observables.map((o) => o.kind))];
  const norms = observables.map((o) => o.value_norm);

  const res = await db.query(
    `select ii.id, ii.kind, ii.value_norm, ii.confidence, ii.severity, ii.family, ii.campaign,
            ii.score, ii.source, ii.tenant_id
     from intel_indicators ii
     where ii.kind = any($1::text[])
       and ii.value_norm = any($2::text[])
       and (ii.tenant_id is null or ii.tenant_id = $3::uuid)
       and (ii.expires_at is null or ii.expires_at > now())
     order by ii.confidence desc`,
    [kinds, norms, tenantId]
  );

  const map = new Map();
  for (const row of res.rows) {
    const key = `${row.kind}|${row.value_norm}`;
    const existing = map.get(key);
    // Prefer tenant-scoped over global, then higher confidence.
    if (!existing || (row.tenant_id && !existing.tenant_id) || row.confidence > existing.confidence) {
      map.set(key, row);
    }
  }
  return map;
}

/** Annotate an event with intel verdicts (mutates and returns it). */
export function annotateEvent(event, matchMap) {
  let matched = false;
  const hits = [];
  for (const obs of observablesOf(event)) {
    const hit = matchMap.get(`${obs.kind}|${obs.value_norm}`);
    if (!hit) continue;
    matched = true;
    hits.push({ indicatorId: Number(hit.id), kind: obs.kind, value: obs.value, family: hit.family });
  }
  if (matched) {
    if (!event.threat) event.threat = {};
    event.threat.intel_match = true;
    event.threat.hits = hits;
  }
  // Field-level markers used by detection rules.
  if (event.file && event.file.sha256 && matchMap.has(`sha256|${event.file.sha256}`)) {
    event.file.threat = { intel_match: true };
  }
  if (event.process?.sha256 && matchMap.has(`sha256|${event.process.sha256}`)) {
    event.file = event.file ?? {};
    event.file.threat = { intel_match: true };
  }
  if (event.network?.destination?.ip && matchMap.has(`ip|${event.network.destination.ip.toLowerCase()}`)) {
    event.network.destination.threat = { intel_match: true };
  }
  return { event, hits, matched };
}

/** Record intel matches + increment hit counters (fire-and-forget safe). */
export async function recordMatches(db, { tenantId, deviceId, detectionId, hits, context }) {
  if (!hits || hits.length === 0) return 0;

  const params = [];
  const tuples = [];
  for (const h of hits) {
    const base = params.length;
    tuples.push(`($${base + 1}::uuid, $${base + 2}::bigint, $${base + 3}::uuid, $${base + 4}::uuid, $${base + 5}::text, $${base + 6}::text, $${base + 7}::jsonb)`);
    params.push(tenantId, h.indicatorId, deviceId, detectionId ?? null, h.kind, h.value ?? '', JSON.stringify(context ?? {}));
  }

  await db.query(
    `insert into intel_matches (tenant_id, indicator_id, device_id, detection_id, matched_kind, matched_value, context)
     values ${tuples.join(', ')}`,
    params
  );

  const ids = [...new Set(hits.map((h) => h.indicatorId))];
  await db.query(
    `update intel_indicators set hit_count = hit_count + 1, last_seen_at = now() where id = any($1::bigint[])`,
    [ids]
  );
  return hits.length;
}
