/**
 * Threat intelligence API.
 *
 *   GET    /indicators           search/paginate indicators
 *   POST   /indicators           add indicators (single or bulk, deduped)
 *   DELETE /indicators/:kind/:value   expire one indicator
 *   POST   /lookup               check a value (hash/ip/domain/url) against intel
 *   GET    /feeds                list feeds (+ quality stats)
 *   POST   /feeds                register a feed
 *   POST   /feeds/:id/import     bulk import from a JSON/CSV payload
 *   GET    /feeds/:id/indicators indicators of one feed
 *   POST   /tor/exit-nodes       bulk-load a Tor exit node list (text)
 *   GET    /summary              tenant intel posture
 */
import { z } from 'zod';
import { handler, badRequest, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { pageParams, camelize } from '../lib/repository.js';
import { normalizeEvent, parentDomain } from '../lib/normalize.js';
import { matchObservables } from '../services/intel-service.js';
import { getMbClient } from '../lib/abusech.js';

const KIND = z.enum(['ip', 'domain', 'url', 'sha256', 'md5', 'email']);
const SEV = z.enum(['info', 'low', 'medium', 'high', 'critical']);

/** Canonicalise a value for the given indicator kind. */
export function normalizeIndicatorValue(kind, value) {
  const v = String(value).trim();
  switch (kind) {
    case 'ip':
      return v.toLowerCase();
    case 'domain':
      return parentDomain(v.replace(/^https?:\/\//, '').split('/')[0]);
    case 'url':
      return v.toLowerCase();
    case 'sha256':
      return v.toLowerCase().match(/^[0-9a-f]{64}$/)?.[0] ?? null;
    case 'md5':
      return v.toLowerCase().match(/^[0-9a-f]{32}$/)?.[0] ?? null;
    case 'email':
      return v.toLowerCase();
    default:
      return null;
  }
}

export default async function intelRoutes(app) {
  const { db, config } = app.deps;

  // --------------------------------------------------------- indicators ----
  app.get('/indicators', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const { limit, offset } = pageParams(request.query);
    const q = request.query;
    const where = ['(ii.tenant_id is null or ii.tenant_id = $1)'];
    const bag = [p.tenantId];
    if (q.kind) { bag.push(q.kind); where.push(`ii.kind = $${bag.length}`); }
    if (q.family) { bag.push(q.family); where.push(`ii.family = $${bag.length}`); }
    if (q.search) { bag.push(`%${String(q.search).toLowerCase()}%`); where.push(`ii.value_norm like $${bag.length}`); }
    if (q.minConfidence) { bag.push(Number(q.minConfidence)); where.push(`ii.confidence >= $${bag.length}`); }
    bag.push(limit, offset);
    const rows = await db.query(
      `select ii.*, f.name as feed_name from intel_indicators ii
       left join intel_feeds f on f.id = ii.feed_id
       where ${where.join(' and ')}
       order by ii.last_seen_at desc limit $${bag.length - 1} offset $${bag.length}`,
      bag
    );
    const total = await db.query(`select count(*)::int as n from intel_indicators ii where ${where.join(' and ')}`, bag.slice(0, -2));
    return {
      indicators: rows.rows.map((r) => ({
        id: Number(r.id), kind: r.kind, value: r.value, confidence: r.confidence, severity: r.severity,
        family: r.family, campaign: r.campaign, score: r.score, source: r.source, feed: r.feed_name,
        firstSeenAt: r.first_seen_at, lastSeenAt: r.last_seen_at, expiresAt: r.expires_at, hitCount: Number(r.hit_count),
      })),
      total: total.rows[0].n, limit, offset,
    };
  }));

  app.post('/indicators', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const body = z.object({
      indicators: z.array(z.object({
        kind: KIND,
        value: z.string().min(3).max(2048),
        confidence: z.number().int().min(0).max(100).default(70),
        severity: SEV.default('medium'),
        family: z.string().max(120).optional(),
        campaign: z.string().max(120).optional(),
        description: z.string().max(2000).optional(),
        score: z.number().int().min(0).max(100).default(50),
        expiresInDays: z.number().int().min(1).max(3650).optional(),
      })).min(1).max(10000),
      source: z.string().max(120).default('manual'),
    }).parse(request.body ?? {});

    const prepared = [];
    const errors = [];
    for (const ind of body.indicators) {
      const norm = normalizeIndicatorValue(ind.kind, ind.value);
      if (!norm) { errors.push({ value: ind.value, error: 'invalid_value_for_kind' }); continue; }
      prepared.push({ ...ind, value_norm: norm });
    }
    if (prepared.length === 0) throw badRequest('No valid indicators.', { errors });

    const params = [];
    const tuples = [];
    for (const ind of prepared) {
      const b = params.length;
      tuples.push(`($${b + 1}::uuid, $${b + 2}, $${b + 3}, $${b + 4}, $${b + 5}, $${b + 6}, $${b + 7}, $${b + 8}, $${b + 9}, $${b + 10}, $${b + 11}, case when $${b + 12}::int is null then null else now() + ($${b + 12}::int * interval '1 day') end)`);
      params.push(p.tenantId, ind.kind, ind.value.slice(0, 2048), ind.value_norm, ind.confidence, ind.severity,
        ind.family ?? null, ind.campaign ?? null, ind.description ?? null, ind.score, body.source, ind.expiresInDays ?? null);
    }
    const res = await db.query(
      `insert into intel_indicators (tenant_id, kind, value, value_norm, confidence, severity, family, campaign, description, score, source, expires_at)
       values ${tuples.join(', ')}
       on conflict (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, value_norm)
       do update set confidence = excluded.confidence, severity = excluded.severity, last_seen_at = now(),
         family = coalesce(excluded.family, intel_indicators.family), score = excluded.score
       returning id`,
      params
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'intel.ingested', detail: { count: res.rowCount, source: body.source }, ...clientMeta(request) });
    reply.code(201);
    return { ingested: res.rowCount, rejected: errors.length, errors: errors.slice(0, 50) };
  }));

  app.delete('/indicators/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const { id } = z.object({ id: z.coerce.number().int().positive() }).parse(request.params);
    const r = await db.query('delete from intel_indicators where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (r.rowCount === 0) throw notFound('Indicator not found (global indicators cannot be deleted by tenants).');
    return { deleted: true };
  }));

  // -------------------------------------------------------------- lookup ---
  app.post('/lookup', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const body = z.object({ value: z.string().min(1).max(2048), kind: KIND.optional() }).parse(request.body ?? {});
    const v = body.value.trim();
    const kind = body.kind ?? guessKind(v);
    if (!kind) throw badRequest('Could not infer indicator kind; pass "kind" explicitly.');
    const norm = normalizeIndicatorValue(kind, v);
    if (!norm) throw badRequest('Value does not match the requested kind.');

    const res = await db.query(
      `select ii.*, f.name as feed_name from intel_indicators ii left join intel_feeds f on f.id = ii.feed_id
       where ii.kind = $1 and ii.value_norm = $2 and (ii.tenant_id is null or ii.tenant_id = $3::uuid)
         and (ii.expires_at is null or ii.expires_at > now())
       order by ii.confidence desc limit 1`,
      [kind, norm, p.tenantId]
    );
    const hit = res.rows[0];
    const enrich = await db.query(
      `select payload, source, fetched_at from enrichment_cache
       where kind = $1 and value_norm = $2 and expires_at > now()`,
      [kind === 'ip' ? 'ip' : kind === 'domain' ? 'domain' : 'hash', norm]
    );
    return {
      value: v,
      kind,
      normalized: norm,
      verdict: hit ? (hit.severity === 'critical' || hit.severity === 'high' ? 'malicious' : 'suspicious') : 'unknown',
      indicator: hit
        ? { id: Number(hit.id), confidence: hit.confidence, severity: hit.severity, family: hit.family, source: hit.source, feed: hit.feed_name, hitCount: Number(hit.hit_count) }
        : null,
      enrichment: enrich.rows[0]?.payload ?? null,
      checkedAt: new Date().toISOString(),
    };
  }));

  // --------------------------------------------------------------- feeds ---
  app.get('/feeds', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const res = await db.query(
      `select f.*, (select count(*)::int from intel_indicators i where i.feed_id = f.id) as indicator_count
       from intel_feeds f where f.tenant_id is null or f.tenant_id = $1
       order by f.created_at asc`,
      [p.tenantId]
    );
    return {
      feeds: res.rows.map((r) => ({
        id: r.id, name: r.name, kind: r.kind, source: r.source, url: r.url, confidence: r.confidence,
        ttlHours: r.ttl_hours, enabled: r.enabled, lastFetchedAt: r.last_fetched_at, lastError: r.last_error,
        indicatorCount: r.indicator_count, tenantScoped: r.tenant_id !== null,
      })),
    };
  }));

  app.post('/feeds', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const body = z.object({
      name: z.string().min(2).max(120),
      kind: z.enum(['ip', 'domain', 'url', 'hash', 'mixed', 'yara', 'sigma']),
      source: z.string().min(2).max(120),
      url: z.string().url().max(2048).optional(),
      confidence: z.number().int().min(0).max(100).default(70),
      ttlHours: z.number().int().min(1).max(8760).default(168),
    }).parse(request.body ?? {});
    const res = await db.query(
      `insert into intel_feeds (tenant_id, name, kind, source, url, confidence, ttl_hours)
       values ($1,$2,$3,$4,$5,$6,$7) returning id, name, created_at`,
      [p.tenantId, body.name, body.kind, body.source, body.url ?? null, body.confidence, body.ttlHours]
    );
    reply.code(201);
    return res.rows[0];
  }));

  app.post('/feeds/:id/import', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      format: z.enum(['json', 'csv', 'lines']).default('lines'),
      content: z.string().min(1).max(5_000_000),
      defaultKind: KIND.default('ip'),
    }).parse(request.body ?? {});

    const feed = await db.query('select * from intel_feeds where id = $1 and (tenant_id is null or tenant_id = $2)', [id, p.tenantId]);
    if (feed.rows.length === 0) throw notFound('Feed not found.');
    const parsed = parseFeedContent(body.content, body.format, body.defaultKind);
    if (parsed.length === 0) throw badRequest('No indicators found in the payload.');

    const params = [];
    const tuples = [];
    for (const item of parsed.slice(0, 20000)) {
      const norm = normalizeIndicatorValue(item.kind, item.value);
      if (!norm) continue;
      const b = params.length;
      tuples.push(`($${b + 1}::uuid, $${b + 2}::uuid, $${b + 3}, $${b + 4}, $${b + 5}, $${b + 6}, $${b + 7}, $${b + 8}, now() + ($${b + 9}::int * interval '1 hour'))`);
      params.push(p.tenantId, id, item.kind, item.value.slice(0, 2048), norm, body.defaultKind === 'sha256' ? 'high' : 'medium',
        feed.rows[0].confidence, feed.rows[0].source, feed.rows[0].ttl_hours);
    }
    if (tuples.length === 0) throw badRequest('No valid indicators in the payload.');
    const res = await db.query(
      `insert into intel_indicators (tenant_id, feed_id, kind, value, value_norm, severity, confidence, source, expires_at)
       values ${tuples.join(', ')}
       on conflict (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, value_norm)
       do update set last_seen_at = now(), confidence = greatest(intel_indicators.confidence, excluded.confidence)`,
      params
    );
    await db.query('update intel_feeds set last_fetched_at = now(), last_error = null where id = $1', [id]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'intel.feed_imported', resourceId: id, detail: { count: res.rowCount }, ...clientMeta(request) });
    return { imported: res.rowCount, parsed: parsed.length };
  }));

  // ---------------------------------------------------------- tor nodes ----
  app.post('/tor/exit-nodes', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const body = z.object({ content: z.string().min(1).max(2_000_000) }).parse(request.body ?? {});
    const ips = body.content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => /^\d{1,3}(\.\d{1,3}){3}$/.test(l));
    if (ips.length === 0) throw badRequest('No IPv4 addresses found.');

    let feed = await db.query("select id from intel_feeds where name = 'Tor exit nodes' and tenant_id is null");
    if (feed.rows.length === 0) {
      feed = await db.query(
        `insert into intel_feeds (tenant_id, name, kind, source, confidence, ttl_hours)
         values (null, 'Tor exit nodes', 'ip', 'tor-project', 90, 24) returning id`
      );
    }
    const params = [];
    const tuples = [];
    for (const ip of ips) {
      const b = params.length;
      tuples.push(`(${b + 1}, ${b + 2}, 'tor_exit', now() + interval '48 hours')`);
      params.push(null, ip);
    }
    // Global indicators: tenant id null.
    const res = await db.query(
      `insert into intel_indicators (tenant_id, kind, value, value_norm, severity, confidence, source, family, score, expires_at)
       select null, 'ip', v.ip, lower(v.ip), 'high', 90, 'tor-project', 'tor_exit', 70, v.exp
       from (values ${params.map((_, i) => `($${i + 1}::text, $${i + 2}::timestamptz)`).join(', ')}) as v(ip, exp)
       on conflict (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, value_norm) do nothing`,
      params
    );
    return { loaded: ips.length, inserted: res.rowCount };
  }));

  // ------------------------------------------------------------- summary ---
  app.get('/summary', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const [byKind, bySeverity, matches24] = await Promise.all([
      db.query(
        `select kind, count(*)::int as n from intel_indicators
         where (tenant_id is null or tenant_id = $1) and (expires_at is null or expires_at > now()) group by 1`,
        [p.tenantId]
      ),
      db.query(
        `select severity, count(*)::int as n from intel_indicators
         where (tenant_id is null or tenant_id = $1) and (expires_at is null or expires_at > now()) group by 1`,
        [p.tenantId]
      ),
      db.query(
        `select count(*)::int as n, count(distinct matched_value)::int as unique_values
         from intel_matches where tenant_id = $1 and created_at > now() - interval '24 hours'`,
        [p.tenantId]
      ),
    ]);
    return {
      indicatorsByKind: Object.fromEntries(byKind.rows.map((r) => [r.kind, r.n])),
      indicatorsBySeverity: Object.fromEntries(bySeverity.rows.map((r) => [r.severity, r.n])),
      totalIndicators: byKind.rows.reduce((a, r) => a + r.n, 0),
      matches24h: matches24.rows[0],
    };
  }));

  // ----------------------------------------------------------- YARA rules ---
  //
  // YARA rules are authored by the customer for their own environment (their
  // tooling, their supplier's installer). The platform stores and validates
  // them and ships them to agents; it does not execute them server-side.
  //
  // `compile_status` records the server's structural verdict. A rule that fails
  // validation is still stored (so the author can see the error and fix it) but
  // is never sent to an agent as enabled.

  const yaraRule = z.object({
    name: z.string().min(1).max(128).regex(/^[A-Za-z_][A-Za-z0-9_]*$/, 'YARA identifiers must start with a letter or underscore'),
    namespace: z.string().min(1).max(64).default('becetti'),
    source: z.string().min(20).max(200_000),
    description: z.string().max(2000).optional(),
    tags: z.array(z.string().max(64)).max(32).default([]),
    severity: z.enum(['info', 'low', 'medium', 'high', 'critical']).default('medium'),
    enabled: z.boolean().default(true),
  });

  app.get('/yara', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const { limit, offset } = pageParams(request.query);
    const res = await db.query(
      `select id, name, namespace, description, tags, severity, enabled, version,
              compile_status, compile_error, compiled_at, created_at, updated_at,
              length(source) as source_bytes
       from yara_rules
       where tenant_id = $1
       order by name, version desc
       limit $2 offset $3`,
      [p.tenantId, limit, offset]
    );
    return { rules: res.rows };
  }));

  app.get('/yara/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('select * from yara_rules where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Rule not found.');
    return { rule: res.rows[0] };
  }));

  app.post('/yara', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const body = yaraRule.parse(request.body ?? {});
    const verdict = checkYaraSource(body.source, body.name);

    const version = await db.query(
      `select coalesce(max(version), 0) + 1 as next from yara_rules where tenant_id = $1 and name = $2`,
      [p.tenantId, body.name]
    );
    const res = await db.query(
      `insert into yara_rules
         (tenant_id, name, namespace, source, description, tags, severity, enabled, version,
          compile_status, compile_error, compiled_at, created_by)
       values ($1,$2,$3,$4,$5,$6::text[],$7,$8,$9,$10,$11, now(), $12)
       returning id, name, version, compile_status, compile_error`,
      [p.tenantId, body.name, body.namespace, body.source, body.description ?? null, body.tags,
       body.severity, body.enabled && verdict.valid, version.rows[0].next,
       verdict.valid ? 'valid' : 'invalid', verdict.valid ? null : verdict.error, p.userId]
    );
    await audit(db, {
      tenantId: p.tenantId, actorId: p.userId, action: 'yara.rule_created',
      resourceId: res.rows[0].id, detail: { name: body.name, valid: verdict.valid }, ...clientMeta(request),
    });
    reply.code(201);
    return { rule: res.rows[0], valid: verdict.valid, error: verdict.error ?? null };
  }));

  app.patch('/yara/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      enabled: z.boolean().optional(),
      severity: z.enum(['info', 'low', 'medium', 'high', 'critical']).optional(),
      description: z.string().max(2000).optional(),
      tags: z.array(z.string().max(64)).max(32).optional(),
    }).parse(request.body ?? {});

    const sets = [];
    const bag = [id, p.tenantId];
    const stamp = (col, v) => { bag.push(v); sets.push(`${col} = $${bag.length}`); };
    // Enabling a rule that failed validation would ship a broken rule to agents.
    if (body.enabled === true) {
      const cur = await db.query('select compile_status from yara_rules where id = $1 and tenant_id = $2', [id, p.tenantId]);
      if (cur.rows.length === 0) throw notFound('Rule not found.');
      if (cur.rows[0].compile_status !== 'valid') throw badRequest('Rule has not passed validation and cannot be enabled.');
    }
    if (body.enabled !== undefined) stamp('enabled', body.enabled);
    if (body.severity) stamp('severity', body.severity);
    if (body.description !== undefined) stamp('description', body.description);
    if (body.tags) stamp('tags', body.tags);
    if (sets.length === 0) throw badRequest('Nothing to update.');
    const res = await db.query(
      `update yara_rules set ${sets.join(', ')}, updated_at = now()
       where id = $1 and tenant_id = $2 returning id, enabled, severity`,
      bag
    );
    if (res.rowCount === 0) throw notFound('Rule not found.');
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'yara.rule_updated', resourceId: id, detail: body, ...clientMeta(request) });
    return { rule: res.rows[0] };
  }));

  app.delete('/yara/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('delete from yara_rules where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rowCount === 0) throw notFound('Rule not found.');
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'yara.rule_deleted', resourceId: id, ...clientMeta(request) });
    return { deleted: true };
  }));

  // Validate source without persisting: authors iterate before saving.
  app.post('/yara/validate', handler(async (request) => {
    requirePermission(request.principal, 'intel:read');
    const body = z.object({ name: z.string().max(128), source: z.string().min(1).max(200_000) }).parse(request.body ?? {});
    return checkYaraSource(body.source, body.name);
  }));

  // ------------------------------------------------- MalwareBazaar (abuse.ch)
  // VirusTotal-style hash reputation backed by the real MalwareBazaar
  // Community API. Metadata only — this integration never downloads samples.
  app.get('/malwarebazaar/status', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const configured = Boolean(config.abusech?.apiKey);
    const cached = await db.query(
      `select count(*)::int as n, max(fetched_at) as last_lookup
       from enrichment_cache where kind='hash' and expires_at > now()`, []);
    return {
      state: configured ? 'configured' : 'not-configured',
      source: 'MalwareBazaar (abuse.ch)',
      fairUse: 'Community API (free under abuse.ch fair-use; results cached 24h). Commercial use may require the paid enhanced API — not enabled.',
      sampleDownloads: 'disabled by design',
      cachedLookups: cached.rows[0].n,
      lastLookup: cached.rows[0].last_lookup,
      required: configured ? null : 'ABUSECH_API_KEY environment variable (free Auth-Key at https://auth.abuse.ch/)',
    };
  }));

  app.get('/malwarebazaar/:hash', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    const { hash } = z.object({ hash: z.string().min(32).max(64) }).parse(request.params);
    const value = hash.trim().toLowerCase();

    // Fresh cache hit wins (fair-use: never re-query what we already know).
    const cached = await db.query(
      `select payload, fetched_at from enrichment_cache
       where kind='hash' and value_norm=$1 and expires_at > now()`, [value]);
    if (cached.rows.length) {
      return { ...cached.rows[0].payload, cached: true, fetchedAt: cached.rows[0].fetched_at };
    }

    const verdict = await getMbClient(config).lookup(value);
    if (verdict.state === 'known' || verdict.state === 'unknown') {
      await db.query(
        `insert into enrichment_cache (kind, value_norm, payload, source, fetched_at, expires_at)
         values ('hash', $1, $2, 'malwarebazaar', now(), now() + interval '24 hours')
         on conflict (kind, value_norm)
         do update set payload = excluded.payload, source = excluded.source,
           fetched_at = excluded.fetched_at, expires_at = excluded.expires_at`,
        [value, JSON.stringify(verdict)]);
    }
    return { ...verdict, cached: false, indicatorLinked: false };
  }));

  // Link a confirmed-malicious hash into the tenant's real indicator table so
  // local detections can match it (explicit write action).
  app.post('/malwarebazaar/link', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'intel:read');
    requirePermission(p, 'intel:write');
    const body = z.object({ hash: z.string().min(32).max(64) }).parse(request.body ?? {});
    const value = body.hash.trim().toLowerCase();

    // Prefer the cached verdict (fair-use); only query on a miss.
    const cached = await db.query(
      `select payload from enrichment_cache
       where kind='hash' and value_norm=$1 and expires_at > now()`, [value]);
    const verdict = cached.rows.length
      ? cached.rows[0].payload
      : await getMbClient(config).lookup(value);
    if (verdict.state !== 'known') {
      throw badRequest('Only a hash confirmed by MalwareBazaar can be linked.', { verdict: verdict.state });
    }
    const sev = verdict.sample?.signature ? 'high' : 'medium';
    await db.query(
      `insert into intel_indicators (tenant_id, kind, value, value_norm, confidence, severity, family, description, score, source)
       values ($1, 'sha256', $2, $2, 85, $3, $4, $5, 80, 'malwarebazaar')
       on conflict (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, value_norm)
       do update set confidence = excluded.confidence, severity = excluded.severity, last_seen_at = now(),
         family = coalesce(excluded.family, intel_indicators.family)`,
      [p.tenantId, value, sev, verdict.sample?.signature ?? null,
        `Linked from MalwareBazaar lookup (${verdict.sample?.fileName ?? 'sample'})`]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'intel.ingested',
      detail: { source: 'malwarebazaar', hash: value }, ...clientMeta(request) });
    return { linked: true, hash: value, family: verdict.sample?.signature ?? null };
  }));
}

/**
 * Structural validation of YARA source.
 *
 * This is not a full YARA compiler — it cannot be, without shelling out to
 * `yarac` and shipping it. What it does enforce is everything that makes a rule
 * *safe to distribute*: it must parse into the expected sections, declare the
 * rule it claims to declare, close every brace and string, reference only
 * meta/strings/condition in order, and not contain the constructs that break
 * agents in practice.
 *
 * A rule that fails here is stored but never enabled, so the author can fix it
 * rather than losing their draft.
 */
export function checkYaraSource(source, expectedName) {
  const errors = [];
  const src = String(source ?? '');
  if (!src.trim()) return { valid: false, error: 'Rule source is empty.' };

  // Balanced braces, quotes and blocks.
  let depth = 0;
  let inString = false;
  let inComment = false;
  let inBlockComment = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    const next = src[i + 1];
    if (inComment) { if (c === '\n') inComment = false; continue; }
    if (inBlockComment) { if (c === '*' && next === '/') { inBlockComment = false; i++; } continue; }
    if (inString) {
      if (c === '\\') { i++; continue; }
      if (c === '"') inString = false;
      continue;
    }
    if (c === '/' && next === '/') { inComment = true; i++; continue; }
    if (c === '/' && next === '*') { inBlockComment = true; i++; continue; }
    if (c === '"') { inString = true; continue; }
    if (c === '{') depth++;
    if (c === '}') { depth--; if (depth < 0) break; }
  }
  if (inString) errors.push('Unterminated string literal.');
  if (inBlockComment) errors.push('Unterminated block comment.');
  if (depth !== 0) errors.push('Unbalanced braces.');

  // Rule declarations.
  const names = [...src.matchAll(/\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]*)?{/g)].map((m) => m[1]);
  if (names.length === 0) errors.push('No `rule <name> { … }` declaration found.');
  if (expectedName && names.length > 0 && !names.includes(expectedName)) {
    errors.push(`Declared rule names (${names.join(', ')}) do not include "${expectedName}".`);
  }
  if (new Set(names).size !== names.length) errors.push('Duplicate rule name in the same file.');

  // Section order: meta, strings, condition — condition is mandatory.
  // Bodies are taken by brace matching rather than a lazy regex, so a rule
  // written on a single line (or closed with "}" at column 0) is still checked.
  const bodies = [];
  for (const decl of src.matchAll(/rule\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*{/g)) {
    const start = decl.index + decl[0].length;
    let d = 1;
    let i = start;
    let inStr = false;
    for (; i < src.length && d > 0; i++) {
      const ch = src[i];
      if (inStr) { if (ch === '\\') i++; else if (ch === '"') inStr = false; continue; }
      if (ch === '"') inStr = true;
      else if (ch === '{') d++;
      else if (ch === '}') d--;
    }
    bodies.push({ name: decl[1], body: src.slice(start, i - 1) });
  }
  for (const { name, body } of bodies) {
    if (!/\bcondition\s*:/.test(body)) { errors.push(`Rule "${name}" has no condition block.`); continue; }
    const order = ['meta', 'strings', 'condition']
      .map((sec) => ({ sec, at: body.search(new RegExp(`\\b${sec}\\s*:`)) }))
      .filter((x) => x.at >= 0);
    for (let i = 1; i < order.length; i++) {
      if (order[i].at < order[i - 1].at) errors.push(`Rule "${name}": "${order[i].sec}" appears before "${order[i - 1].sec}".`);
    }
  }

  // Strings section must define at least one identifier when there is a strings block.
  for (const m of src.matchAll(/strings\s*:([\s\S]*?)condition\s*:/g)) {
    if (!/\$[A-Za-z0-9_]\w*\s*=/.test(m[1])) errors.push('A strings block defines no `$name =` pattern.');
  }

  // Constructs that silently misfire on real endpoints.
  if (/\b(include|import)\b/.test(src)) errors.push('`include`/`import` are not supported; inline the definitions.');
  if (src.length > 200_000) errors.push('Rule source exceeds 200 KB.');

  return { valid: errors.length === 0, errors, error: errors.length ? errors.join(' ') : null };
}

function guessKind(value) {
  if (/^[0-9a-f]{64}$/i.test(value)) return 'sha256';
  if (/^[0-9a-f]{32}$/i.test(value)) return 'md5';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return 'ip';
  if (/^https?:\/\//i.test(value)) return 'url';
  if (value.includes('@') && value.includes('.')) return 'email';
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(value)) return 'domain';
  return null;
}

/** Parse CSV / newline / JSON feed payloads into {kind, value} items. */
export function parseFeedContent(content, format, defaultKind) {
  const out = [];
  if (format === 'json') {
    let data;
    try { data = JSON.parse(content); } catch { throw badRequest('Invalid JSON payload.'); }
    const list = Array.isArray(data) ? data : Array.isArray(data?.indicators) ? data.indicators : [];
    for (const item of list) {
      if (typeof item === 'string') { out.push({ kind: defaultKind, value: item }); continue; }
      if (item && typeof item === 'object' && typeof item.value === 'string') {
        out.push({ kind: guessKind(item.value) ?? defaultKind, value: item.value });
      }
    }
    return out;
  }
  const lines = content.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (const line of lines) {
    if (line.startsWith('#')) continue;
    const first = format === 'csv' ? line.split(',')[0].trim().replace(/^"|"$/g, '') : line;
    if (!first) continue;
    out.push({ kind: guessKind(first) ?? defaultKind, value: first });
  }
  return out;
}

export const __test__ = { normalizeIndicatorValue, guessKind, parseFeedContent };
