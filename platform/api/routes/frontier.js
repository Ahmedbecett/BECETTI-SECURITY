/**
 * Frontier capabilities API (migration 013).
 *
 *   # AI-DLP (LLM firewall) -------------------------------------------------
 *   GET    /ai-dlp/rules             list rules (built-ins seeded on first read)
 *   POST   /ai-dlp/rules             add a tenant rule
 *   PATCH  /ai-dlp/rules/:id         enable/disable or change action
 *   DELETE /ai-dlp/rules/:id         remove a tenant rule
 *   POST   /ai-dlp/evaluate          evaluate a prompt server-side (for agents
 *                                    that cannot run the rules locally)
 *   POST   /ai-dlp/events            agent reports a finding
 *   GET    /ai-dlp/events            findings, newest first
 *   GET    /ai-dlp/summary           counts by category and top destinations
 *
 *   # Detonation sandbox ----------------------------------------------------
 *   POST   /sandbox/jobs             submit a sample for detonation
 *   GET    /sandbox/jobs             list jobs
 *   GET    /sandbox/jobs/:id         one job with behaviour and IOCs
 *   POST   /sandbox/jobs/:id/rule    generate a YARA rule from the behaviour
 *   GET    /sandbox/rules            generated rules awaiting review
 *   POST   /sandbox/rules/:id/review approve or reject a generated rule
 *
 *   # Red team / BAS --------------------------------------------------------
 *   GET    /redteam/scenarios        catalogue (platform + tenant)
 *   POST   /redteam/runs             run a scenario now
 *   GET    /redteam/runs             run history
 *   GET    /redteam/runs/:id         one run with path and findings
 *   GET    /redteam/posture          aggregated posture across recent runs
 *
 *   # Deepfake ---------------------------------------------------------------
 *   POST   /deepfake/events          agent reports a verdict
 *   GET    /deepfake/events          recent verdicts
 *
 *   # Post-quantum crypto ----------------------------------------------------
 *   GET    /pqc/keys                 list key metadata (never secret material)
 *   POST   /pqc/keys                 mint a key pair
 *   POST   /pqc/keys/:id/rotate      rotate a key
 *   POST   /pqc/keys/:id/encapsulate produce an envelope for that key
 *   POST   /pqc/envelopes/:id/open   decapsulate an envelope
 *   GET    /pqc/status               readiness summary for procurement
 *
 *   # XDR --------------------------------------------------------------------
 *   GET    /xdr/sources              list sources
 *   POST   /xdr/sources              register a source (returns its secret once)
 *   DELETE /xdr/sources/:id          remove a source
 *   POST   /xdr/events               ingest one normalised event
 *   GET    /xdr/events               list events
 *   POST   /xdr/correlate            run correlation over a window
 *   GET    /xdr/correlations         list correlations
 *   POST   /xdr/correlations/:id/promote  turn a correlation into an incident
 */
import { z } from 'zod';
import { handler, badRequest, notFound, conflict, forbidden, serviceUnavailable } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';
import { camelize, pageParams } from '../lib/repository.js';
import { generateToken } from '../lib/password.js';
import {
  BUILTIN_RULES, evaluatePrompt, validatePattern,
} from '../services/ai-dlp-service.js';
import {
  classify, extractIocs, generateYara, simulatedSandbox,
} from '../services/detonation-service.js';
import { validateSteps, executeScenario } from '../services/red-team-service.js';
import { scoreSample, guidanceFor } from '../services/deepfake-service.js';
import {
  generateKeyPair, encapsulate, decapsulate, fingerprint, ALGORITHM_INFO, DEFAULT_ALGORITHM,
} from '../services/pqc-service.js';
import { normalizeEvent, correlate } from '../services/xdr-service.js';

const SEV = z.enum(['info', 'low', 'medium', 'high', 'critical']);
const CATEGORY = z.enum(['credentials', 'personal_data', 'source_code', 'financial', 'trade_secret', 'patient_data', 'classified']);

export default async function frontierRoutes(app) {
  const { db, cryptoBox, config } = app.deps;

  // ============================================================ AI-DLP ======

  /** Seed the built-in rules for a tenant exactly once. */
  async function ensureBuiltinRules(tenantId) {
    const existing = await db.query(
      'select count(*)::int as n from ai_dlp_rules where tenant_id = $1 and builtin = true',
      [tenantId],
    );
    if (existing.rows[0].n > 0) return;

    for (const rule of BUILTIN_RULES) {
      await db.query(
        `insert into ai_dlp_rules (tenant_id, name, kind, pattern, category, severity, action, enabled, builtin)
         values ($1,$2,$3,$4,$5,$6,$7,true,true)`,
        [tenantId, rule.name, rule.kind, rule.pattern ?? '', rule.category, rule.severity, rule.action],
      );
    }
  }

  app.get('/ai-dlp/rules', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:read');
    await ensureBuiltinRules(p.tenantId);

    const res = await db.query(
      `select id, name, kind, pattern, category, severity, action, enabled, builtin, created_at, updated_at
         from ai_dlp_rules where tenant_id = $1 order by builtin desc, category asc, name asc`,
      [p.tenantId],
    );
    return {
      rules: camelize(res.rows).map((r) => ({
        ...r,
        // The description lives with the built-in definition, not the row.
        description: BUILTIN_RULES.find((b) => b.name === r.name)?.description ?? null,
      })),
    };
  }));

  app.post('/ai-dlp/rules', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:write');
    const body = z.object({
      name: z.string().min(3).max(120),
      kind: z.enum(['regex', 'keyword', 'entropy', 'card', 'iban', 'pii']),
      pattern: z.string().max(500).default(''),
      category: CATEGORY,
      severity: SEV.default('high'),
      action: z.enum(['alert', 'block']).default('alert'),
      enabled: z.boolean().default(true),
    }).parse(request.body ?? {});

    const valid = validatePattern(body.kind, body.pattern);
    if (!valid.valid) throw badRequest(valid.reason);

    const res = await db.query(
      `insert into ai_dlp_rules (tenant_id, name, kind, pattern, category, severity, action, enabled, builtin, created_by)
       values ($1,$2,$3,$4,$5,$6,$7,$8,false,$9) returning id, created_at`,
      [p.tenantId, body.name, body.kind, body.pattern, body.category, body.severity, body.action, body.enabled, p.userId],
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'ai_dlp.rule_created', resourceId: res.rows[0].id, ...clientMeta(request) });
    reply.code(201);
    return { id: res.rows[0].id };
  }));

  app.patch('/ai-dlp/rules/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      enabled: z.boolean().optional(),
      action: z.enum(['alert', 'block']).optional(),
      severity: SEV.optional(),
    }).parse(request.body ?? {});

    const sets = [];
    const bag = [id, p.tenantId];
    if (body.enabled !== undefined) { bag.push(body.enabled); sets.push(`enabled = $${bag.length}`); }
    if (body.action !== undefined) { bag.push(body.action); sets.push(`action = $${bag.length}`); }
    if (body.severity !== undefined) { bag.push(body.severity); sets.push(`severity = $${bag.length}`); }
    if (sets.length === 0) throw badRequest('Nothing to update.');

    const res = await db.query(
      `update ai_dlp_rules set ${sets.join(', ')}, updated_at = now()
        where id = $1 and tenant_id = $2 returning id`,
      bag,
    );
    if (res.rows.length === 0) throw notFound('Rule not found.');
    return { ok: true };
  }));

  app.delete('/ai-dlp/rules/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    // Built-in rules are disabled, never deleted: a tenant that deletes its
    // card-number rule and forgets why is worse off than one that turned it off.
    const res = await db.query(
      'delete from ai_dlp_rules where id = $1 and tenant_id = $2 and builtin = false returning id',
      [id, p.tenantId],
    );
    if (res.rows.length === 0) throw conflict('Built-in rules can be disabled but not deleted.');
    return { ok: true };
  }));

  app.post('/ai-dlp/evaluate', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:read');
    const body = z.object({
      prompt: z.string().min(1).max(100_000),
      destination: z.string().max(120).optional(),
    }).parse(request.body ?? {});

    await ensureBuiltinRules(p.tenantId);
    const rules = await db.query(
      'select * from ai_dlp_rules where tenant_id = $1 and enabled = true',
      [p.tenantId],
    );
    const result = evaluatePrompt(body.prompt, rules.rows);
    // Deliberately does NOT record an event: evaluation of a prompt must not
    // create a database row containing anything derived from the prompt unless
    // the caller chooses to report it.
    return {
      action: result.action,
      severity: result.severity,
      categories: result.categories,
      findings: result.findings.map((f) => ({ name: f.name, category: f.category, severity: f.severity, excerpt: f.excerpt, matchCount: f.matchCount })),
    };
  }));

  app.post('/ai-dlp/events', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:read');
    const body = z.object({
      deviceId: z.string().uuid().optional(),
      userName: z.string().max(200).optional(),
      destination: z.string().max(120).optional(),
      category: CATEGORY,
      severity: SEV,
      actionTaken: z.enum(['allowed', 'blocked', 'warned']),
      excerpt: z.string().max(400).optional(),
      matchCount: z.number().int().min(0).default(1),
      occurredAt: z.string().optional(),
    }).parse(request.body ?? {});

    if (body.deviceId) {
      const owned = await db.query('select 1 from devices where id = $1 and tenant_id = $2', [body.deviceId, p.tenantId]);
      if (owned.rows.length === 0) throw notFound('Device not found in this workspace.');
    }

    const res = await db.query(
      `insert into ai_dlp_events (tenant_id, device_id, user_name, destination, category, severity, action_taken, excerpt, match_count, occurred_at)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,coalesce($10::timestamptz, now())) returning id`,
      [p.tenantId, body.deviceId ?? null, body.userName ?? null, body.destination ?? null,
        body.category, body.severity, body.actionTaken, body.excerpt ?? null, body.matchCount,
        body.occurredAt ?? null],
    );
    reply.code(201);
    return { id: Number(res.rows[0].id) };
  }));

  app.get('/ai-dlp/events', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:read');
    const { limit, offset } = pageParams(request.query);
    const res = await db.query(
      `select e.id, e.user_name, e.destination, e.category, e.severity, e.action_taken, e.excerpt,
              e.match_count, e.occurred_at, d.hostname
         from ai_dlp_events e left join devices d on d.id = e.device_id
        where e.tenant_id = $1 order by e.occurred_at desc limit $2 offset $3`,
      [p.tenantId, limit, offset],
    );
    const total = await db.query('select count(*)::int as n from ai_dlp_events where tenant_id = $1', [p.tenantId]);
    return { items: camelize(res.rows), total: total.rows[0].n };
  }));

  app.get('/ai-dlp/summary', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'ai_dlp:read');
    const [byCategory, byDestination, blocked, trend] = await Promise.all([
      db.query(`select category, count(*)::int as n from ai_dlp_events where tenant_id = $1 group by 1 order by 2 desc`, [p.tenantId]),
      db.query(`select coalesce(destination,'unknown') as destination, count(*)::int as n from ai_dlp_events where tenant_id = $1 group by 1 order by 2 desc limit 10`, [p.tenantId]),
      db.query(`select count(*)::int as n from ai_dlp_events where tenant_id = $1 and action_taken = 'blocked'`, [p.tenantId]),
      db.query(
        `select date_trunc('day', occurred_at)::date as day, count(*)::int as n
           from ai_dlp_events where tenant_id = $1 and occurred_at > now() - interval '14 days'
          group by 1 order by 1`,
        [p.tenantId],
      ),
    ]);
    return {
      total: byCategory.rows.reduce((a, r) => a + r.n, 0),
      blocked: blocked.rows[0].n,
      byCategory: Object.fromEntries(byCategory.rows.map((r) => [r.category, r.n])),
      topDestinations: byDestination.rows,
      trend: trend.rows,
    };
  }));

  // ==================================================== detonation sandbox ====

  app.post('/sandbox/jobs', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'detonate:submit');
    const body = z.object({
      sha256: z.string().regex(/^[a-f0-9]{64}$/i, 'sha256 must be a 64-character hex digest'),
      fileName: z.string().max(260).optional(),
      fileSize: z.number().int().nonnegative().optional(),
      fileType: z.string().max(120).optional(),
      deviceId: z.string().uuid().optional(),
    }).parse(request.body ?? {});

    // The same hash is the same file: re-detonating it would waste the sandbox
    // and produce a second, possibly contradictory, verdict.
    const existing = await db.query(
      `select id, status, verdict from detonation_jobs where sha256 = $1 and status in ('queued','running','completed')
        order by created_at desc limit 1`,
      [body.sha256.toLowerCase()],
    );
    if (existing.rows.length > 0) {
      return { id: existing.rows[0].id, status: existing.rows[0].status, verdict: existing.rows[0].verdict, deduplicated: true };
    }

    const res = await db.query(
      `insert into detonation_jobs (tenant_id, device_id, sha256, file_name, file_size, file_type, status, requested_by)
       values ($1,$2,$3,$4,$5,$6,'queued',$7) returning id`,
      [p.tenantId, body.deviceId ?? null, body.sha256.toLowerCase(), body.fileName ?? null,
        body.fileSize ?? null, body.fileType ?? null, p.userId],
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'sandbox.submitted', resourceId: res.rows[0].id, detail: { sha256: body.sha256 }, ...clientMeta(request) });
    reply.code(202);
    return { id: res.rows[0].id, status: 'queued', deduplicated: false };
  }));

  app.get('/sandbox/jobs', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detonate:read');
    const { limit, offset } = pageParams(request.query);
    const res = await db.query(
      `select j.id, j.sha256, j.file_name, j.file_type, j.status, j.verdict, j.score, j.engine, j.created_at, j.completed_at
         from detonation_jobs j where j.tenant_id = $1 order by j.created_at desc limit $2 offset $3`,
      [p.tenantId, limit, offset],
    );
    const total = await db.query('select count(*)::int as n from detonation_jobs where tenant_id = $1', [p.tenantId]);
    return { items: camelize(res.rows), total: total.rows[0].n };
  }));

  app.get('/sandbox/jobs/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detonate:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('select * from detonation_jobs where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Job not found.');
    return camelize(res.rows[0]);
  }));

  /**
   * Execute a queued job. In a real deployment this is driven by the sandbox
   * worker against a Windows VM. The simulated engine exists for CI and local
   * development only (SANDBOX_ENGINE=simulated, refused in production); with
   * the default SANDBOX_ENGINE=none this endpoint reports honestly that no
   * analysis engine is connected instead of storing fabricated behaviour as
   * if it were a real detonation result.
   */
  app.post('/sandbox/jobs/:id/run', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detonate:submit');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ engine: z.enum(['simulated']).optional() }).parse(request.body ?? {});

    if (config.sandboxEngine === 'none') {
      throw serviceUnavailable(
        'No malware sandbox engine is connected to this deployment. Connect a detonation worker before submitting samples; local development may enable SANDBOX_ENGINE=simulated (never in production).',
      );
    }
    if (body.engine && body.engine !== config.sandboxEngine) {
      throw badRequest(`This deployment runs the '${config.sandboxEngine}' engine.`);
    }

    const job = await db.query('select * from detonation_jobs where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (job.rows.length === 0) throw notFound('Job not found.');
    if (['running', 'completed'].includes(job.rows[0].status)) throw conflict('Job has already run.');

    await db.query(`update detonation_jobs set status = 'running', started_at = now() where id = $1`, [id]);

    const run = simulatedSandbox({ sha256: job.rows[0].sha256, fileName: job.rows[0].file_name });
    const verdict = classify(run.behaviour);
    const iocs = extractIocs(run.behaviour);

    await db.query(
      `update detonation_jobs
          set status = 'completed', verdict = $2, score = $3, behaviour = $4::jsonb, iocs = $5::jsonb,
              engine = $6, os_version = $7, duration_ms = $8, completed_at = now()
        where id = $1`,
      [id, verdict.verdict, verdict.score, JSON.stringify({ ...run.behaviour, signals: verdict.signals }),
        JSON.stringify(iocs), run.engine, run.osVersion, run.durationMs],
    );

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'sandbox.detonated', resourceId: id, detail: { verdict: verdict.verdict, score: verdict.score, engine: run.engine }, ...clientMeta(request) });
    return { verdict: verdict.verdict, score: verdict.score, signals: verdict.signals, iocs, engine: run.engine };
  }));

  app.post('/sandbox/jobs/:id/rule', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'detonate:submit');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);

    const job = await db.query('select * from detonation_jobs where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (job.rows.length === 0) throw notFound('Job not found.');
    if (job.rows[0].status !== 'completed') throw conflict('The sample has not finished detonating.');
    if (!['malicious', 'suspicious'].includes(job.rows[0].verdict)) {
      throw conflict('A rule is only generated from a sample that behaved maliciously.');
    }

    const behaviour = job.rows[0].behaviour ?? {};
    const generated = generateYara(behaviour, { sha256: job.rows[0].sha256, fileName: job.rows[0].file_name });
    if (!generated) throw conflict('Not enough distinct behaviour to write a rule that would not over-match.');

    const res = await db.query(
      `insert into generated_rules (tenant_id, job_id, name, source, status, rationale, false_positive_risk)
       values ($1,$2,$3,$4,'pending_review',$5,$6) returning id, created_at`,
      [p.tenantId, id, generated.name, generated.source,
        `Built from ${generated.stringCount} distinct strings observed in the sample's behaviour.`, generated.falsePositiveRisk],
    );
    reply.code(201);
    return {
      id: res.rows[0].id,
      name: generated.name,
      source: generated.source,
      falsePositiveRisk: generated.falsePositiveRisk,
      status: 'pending_review',
    };
  }));

  app.get('/sandbox/rules', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detonate:read');
    const res = await db.query(
      `select id, name, source, status, rationale, false_positive_risk, reviewed_at, created_at
         from generated_rules where tenant_id = $1 order by created_at desc limit 200`,
      [p.tenantId],
    );
    return { rules: camelize(res.rows) };
  }));

  app.post('/sandbox/rules/:id/review', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'detonate:approve_rule');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({
      decision: z.enum(['approved', 'rejected']),
      note: z.string().max(2000).optional(),
    }).parse(request.body ?? {});

    const res = await db.query(
      `update generated_rules set status = $3, reviewed_by = $4, reviewed_at = now(), review_note = $5
        where id = $1 and tenant_id = $2 and status = 'pending_review' returning id`,
      [id, p.tenantId, body.decision, p.userId, body.note ?? null],
    );
    if (res.rows.length === 0) throw notFound('Rule not found or already reviewed.');

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: `sandbox.rule_${body.decision}`, resourceId: id, ...clientMeta(request) });
    return { ok: true, status: body.decision };
  }));

  // =========================================================== red team =======

  app.get('/redteam/scenarios', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'redteam:read');
    const res = await db.query(
      `select id, key, name, description, technique, category, steps, enabled
         from red_team_scenarios where tenant_id is null or tenant_id = $1 order by category, name`,
      [p.tenantId],
    );
    return { scenarios: camelize(res.rows) };
  }));

  app.post('/redteam/scenarios', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'redteam:run');
    const body = z.object({
      key: z.string().min(3).max(64).regex(/^[a-z0-9_]+$/),
      name: z.string().min(3).max(200),
      description: z.string().max(2000).optional(),
      technique: z.string().max(16).optional(),
      category: z.enum(['credential_access', 'lateral_movement', 'privilege_escalation', 'persistence', 'defense_evasion', 'discovery', 'exfiltration']),
      steps: z.array(z.object({ op: z.string(), target: z.string().optional(), expect: z.string().optional() })).max(20),
    }).parse(request.body ?? {});

    const valid = validateSteps(body.steps);
    if (!valid.valid) throw badRequest(valid.reason);

    const res = await db.query(
      `insert into red_team_scenarios (tenant_id, key, name, description, technique, category, steps)
       values ($1,$2,$3,$4,$5,$6,$7::jsonb) returning id`,
      [p.tenantId, body.key, body.name, body.description ?? null, body.technique ?? null, body.category, JSON.stringify(body.steps)],
    );
    reply.code(201);
    return { id: res.rows[0].id };
  }));

  app.post('/redteam/runs', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'redteam:run');
    const body = z.object({
      scenarioId: z.string().uuid().optional(),
      scenarioKey: z.string().max(64).optional(),
    }).parse(request.body ?? {});
    if (!body.scenarioId && !body.scenarioKey) throw badRequest('Provide scenarioId or scenarioKey.');

    const scenario = await db.query(
      `select * from red_team_scenarios
        where (tenant_id is null or tenant_id = $1) and (id = $2 or key = $3)
        order by tenant_id nulls last limit 1`,
      [p.tenantId, body.scenarioId ?? '00000000-0000-0000-0000-000000000000', body.scenarioKey ?? ''],
    );
    if (scenario.rows.length === 0) throw notFound('Scenario not found.');

    const result = await executeScenario({ db, tenantId: p.tenantId, scenario: scenario.rows[0] });

    const res = await db.query(
      `insert into red_team_runs
         (tenant_id, scenario_id, scenario_key, status, attack_succeeded, path, detections_fired, findings, severity, started_by, completed_at)
       values ($1,$2,$3,'completed',$4,$5::jsonb,$6,$7::jsonb,$8,$9, now()) returning id, started_at`,
      [p.tenantId, scenario.rows[0].id, scenario.rows[0].key, result.attackSucceeded,
        JSON.stringify(result.path), result.detectionsFired, JSON.stringify(result.findings),
        result.severity, p.userId],
    );

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'redteam.run', resourceId: res.rows[0].id, detail: { scenario: scenario.rows[0].key, attackSucceeded: result.attackSucceeded }, ...clientMeta(request) });
    reply.code(201);
    return {
      id: res.rows[0].id,
      scenario: scenario.rows[0].name,
      attackSucceeded: result.attackSucceeded,
      summary: result.summary,
      severity: result.severity,
      findings: result.findings,
      path: result.path,
    };
  }));

  app.get('/redteam/runs', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'redteam:read');
    const { limit, offset } = pageParams(request.query);
    const res = await db.query(
      `select id, scenario_key, status, attack_succeeded, detections_fired, severity, started_at, completed_at
         from red_team_runs where tenant_id = $1 order by started_at desc limit $2 offset $3`,
      [p.tenantId, limit, offset],
    );
    return { items: camelize(res.rows) };
  }));

  app.get('/redteam/runs/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'redteam:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('select * from red_team_runs where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Run not found.');
    return camelize(res.rows[0]);
  }));

  app.get('/redteam/posture', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'redteam:read');
    // Latest run per scenario: an old pass does not cancel a new failure.
    const res = await db.query(
      `select distinct on (scenario_key) scenario_key, attack_succeeded, severity, started_at
         from red_team_runs where tenant_id = $1 order by scenario_key, started_at desc`,
      [p.tenantId],
    );
    const rows = res.rows;
    const vulnerable = rows.filter((r) => r.attack_succeeded);
    return {
      tested: rows.length,
      vulnerable: vulnerable.length,
      defended: rows.length - vulnerable.length,
      // Only meaningful once something has been tested; null is honest.
      protectedPct: rows.length === 0 ? null : Math.round(((rows.length - vulnerable.length) / rows.length) * 100),
      gaps: vulnerable.map((r) => ({ scenario: r.scenario_key, severity: r.severity, lastTested: r.started_at })),
    };
  }));

  // ============================================================ deepfake ======

  app.post('/deepfake/events', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'deepfake:read');
    const body = z.object({
      deviceId: z.string().uuid().optional(),
      application: z.string().max(120).optional(),
      mediaKind: z.enum(['audio', 'video']),
      features: z.record(z.string(), z.unknown()).default({}),
      durationSeconds: z.number().int().nonnegative().optional(),
    }).parse(request.body ?? {});

    // The server scores from the feature vector rather than trusting a verdict
    // sent by the agent: a compromised endpoint must not be able to silence the
    // deepfake alarm by claiming every call is genuine.
    const result = scoreSample({ mediaKind: body.mediaKind, features: body.features });

    const res = await db.query(
      `insert into deepfake_events (tenant_id, device_id, application, media_kind, verdict, confidence, features, duration_seconds)
       values ($1,$2,$3,$4,$5,$6,$7::jsonb,$8) returning id, occurred_at`,
      [p.tenantId, body.deviceId ?? null, body.application ?? null, body.mediaKind,
        result.verdict, result.confidence, JSON.stringify(body.features), body.durationSeconds ?? null],
    );

    // A likely synthetic call is time-critical; record it in the audit trail so
    // it survives even if the event row is later pruned.
    if (result.verdict === 'likely_synthetic') {
      await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'deepfake.detected', resourceId: res.rows[0].id, detail: { application: body.application ?? null, confidence: result.confidence }, ...clientMeta(request) });
    }

    reply.code(201);
    return {
      id: Number(res.rows[0].id),
      verdict: result.verdict,
      confidence: result.confidence,
      reasons: result.reasons,
      guidance: guidanceFor(result.verdict),
    };
  }));

  app.get('/deepfake/events', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'deepfake:read');
    const { limit } = pageParams(request.query);
    const res = await db.query(
      `select e.id, e.application, e.media_kind, e.verdict, e.confidence, e.features, e.duration_seconds, e.occurred_at, d.hostname
         from deepfake_events e left join devices d on d.id = e.device_id
        where e.tenant_id = $1 order by e.occurred_at desc limit $2`,
      [p.tenantId, limit],
    );
    return { items: camelize(res.rows) };
  }));

  // ================================================================= PQC ======

  app.get('/pqc/status', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'pqc:read');
    const res = await db.query(
      `select purpose, algorithm, status, count(*)::int as n from pqc_keys
        where tenant_id = $1 group by 1,2,3`,
      [p.tenantId],
    );
    const active = res.rows.filter((r) => r.status === 'active').reduce((a, r) => a + r.n, 0);
    return {
      algorithms: ALGORITHM_INFO,
      defaultAlgorithm: DEFAULT_ALGORITHM,
      keyCounts: res.rows.map(camelize),
      activeKeys: active,
      // The procurement answer, stated plainly rather than as a marketing claim.
      postQuantumReady: active > 0,
      statement: active > 0
        ? `Protecting stored material with ${DEFAULT_ALGORITHM} (NIST FIPS 203).`
        : 'No post-quantum key has been provisioned for this workspace yet.',
    };
  }));

  app.get('/pqc/keys', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'pqc:read');
    // Never select secret_key_enc: nothing outside the service needs it.
    const res = await db.query(
      `select id, purpose, algorithm, public_key, status, created_at, rotated_at, expires_at
         from pqc_keys where tenant_id = $1 order by created_at desc`,
      [p.tenantId],
    );
    return {
      keys: res.rows.map((r) => ({
        id: r.id,
        purpose: r.purpose,
        algorithm: r.algorithm,
        fingerprint: fingerprint(r.public_key, r.algorithm),
        status: r.status,
        createdAt: r.created_at,
        rotatedAt: r.rotated_at,
        expiresAt: r.expires_at,
      })),
    };
  }));

  app.post('/pqc/keys', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'pqc:write');
    const body = z.object({
      purpose: z.enum(['vault', 'transport', 'enrollment', 'backup']),
      algorithm: z.enum(['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']).default(DEFAULT_ALGORITHM),
    }).parse(request.body ?? {});

    const pair = generateKeyPair({ cryptoBox, algorithm: body.algorithm });
    const res = await db.query(
      `insert into pqc_keys (tenant_id, algorithm, purpose, public_key, secret_key_enc)
       values ($1,$2,$3,$4,$5) returning id, created_at`,
      [p.tenantId, pair.algorithm, body.purpose, pair.publicKey, pair.secretKeyEnc],
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'pqc.key_created', resourceId: res.rows[0].id, detail: { algorithm: pair.algorithm, purpose: body.purpose }, ...clientMeta(request) });
    reply.code(201);
    return {
      id: res.rows[0].id,
      algorithm: pair.algorithm,
      purpose: body.purpose,
      publicKey: pair.publicKey,
      fingerprint: fingerprint(pair.publicKey, pair.algorithm),
    };
  }));

  app.post('/pqc/keys/:id/rotate', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'pqc:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);

    const current = await db.query(
      `select id, algorithm, purpose from pqc_keys where id = $1 and tenant_id = $2 and status = 'active'`,
      [id, p.tenantId],
    );
    if (current.rows.length === 0) throw notFound('Active key not found.');

    const pair = generateKeyPair({ cryptoBox, algorithm: current.rows[0].algorithm });
    const inserted = await db.query(
      `insert into pqc_keys (tenant_id, algorithm, purpose, public_key, secret_key_enc)
       values ($1,$2,$3,$4,$5) returning id`,
      [p.tenantId, pair.algorithm, current.rows[0].purpose, pair.publicKey, pair.secretKeyEnc],
    );
    // Old key is rotated, not deleted: envelopes already issued under it must
    // still be openable until they expire.
    await db.query(`update pqc_keys set status = 'rotated', rotated_at = now() where id = $1`, [id]);

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'pqc.key_rotated', resourceId: inserted.rows[0].id, detail: { replaced: id }, ...clientMeta(request) });
    return { id: inserted.rows[0].id, fingerprint: fingerprint(pair.publicKey, pair.algorithm) };
  }));

  app.post('/pqc/keys/:id/encapsulate', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'pqc:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z.object({ purpose: z.string().max(64).default('transport') }).parse(request.body ?? {});

    const key = await db.query('select id, algorithm, public_key from pqc_keys where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (key.rows.length === 0) throw notFound('Key not found.');

    const envelope = encapsulate({ publicKey: key.rows[0].public_key, algorithm: key.rows[0].algorithm });
    const res = await db.query(
      `insert into pqc_envelopes (tenant_id, key_id, cipher_text, purpose)
       values ($1,$2,$3,$4) returning id, expires_at`,
      [p.tenantId, id, envelope.cipherText, body.purpose],
    );
    reply.code(201);
    return {
      id: res.rows[0].id,
      cipherText: envelope.cipherText,
      // Returned once, to the caller that created the envelope. It is not
      // stored: storing it would defeat the point of encapsulation.
      sharedSecret: envelope.sharedSecret.toString('base64url'),
      expiresAt: res.rows[0].expires_at,
    };
  }));

  app.post('/pqc/envelopes/:id/open', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'pqc:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);

    const env = await db.query(
      `select e.id, e.cipher_text, e.consumed_at, e.expires_at, k.algorithm, k.secret_key_enc
         from pqc_envelopes e join pqc_keys k on k.id = e.key_id
        where e.id = $1 and e.tenant_id = $2`,
      [id, p.tenantId],
    );
    if (env.rows.length === 0) throw notFound('Envelope not found.');
    if (env.rows[0].consumed_at) throw conflict('Envelope has already been opened.');
    if (new Date(env.rows[0].expires_at) < new Date()) throw conflict('Envelope has expired.');

    const secret = decapsulate({
      cipherText: env.rows[0].cipher_text,
      secretKeyEnc: env.rows[0].secret_key_enc,
      cryptoBox,
      algorithm: env.rows[0].algorithm,
    });
    await db.query('update pqc_envelopes set consumed_at = now() where id = $1', [id]);

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'pqc.envelope_opened', resourceId: id, ...clientMeta(request) });
    return { sharedSecret: secret.toString('base64url') };
  }));

  // ================================================================= XDR ======

  app.get('/xdr/sources', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'xdr:read');
    const res = await db.query(
      `select id, kind, name, enabled, last_event_at, event_count, created_at
         from xdr_sources where tenant_id = $1 order by created_at asc`,
      [p.tenantId],
    );
    return { sources: camelize(res.rows) };
  }));

  app.post('/xdr/sources', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'xdr:write');
    const body = z.object({
      kind: z.enum(['microsoft365', 'google_workspace', 'linux_host', 'aws_cloudtrail', 'okta', 'generic_webhook']),
      name: z.string().min(2).max(120),
    }).parse(request.body ?? {});

    // The secret is returned exactly once. Losing it means registering again,
    // which is the correct trade for not being able to read it back.
    const secret = generateToken('xdr');
    const res = await db.query(
      `insert into xdr_sources (tenant_id, kind, name, secret_enc, created_by)
       values ($1,$2,$3,$4,$5) returning id, created_at`,
      [p.tenantId, body.kind, body.name, cryptoBox.encrypt(secret), p.userId],
    );
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'xdr.source_created', resourceId: res.rows[0].id, detail: { kind: body.kind }, ...clientMeta(request) });
    reply.code(201);
    return { id: res.rows[0].id, secret, note: 'Store this secret now; it cannot be shown again.' };
  }));

  app.delete('/xdr/sources/:id', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'xdr:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const res = await db.query('delete from xdr_sources where id = $1 and tenant_id = $2 returning id', [id, p.tenantId]);
    if (res.rows.length === 0) throw notFound('Source not found.');
    return { ok: true };
  }));

  app.post('/xdr/events', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'xdr:write');
    const body = z.object({
      sourceId: z.string().uuid(),
      payload: z.record(z.string(), z.unknown()).default({}),
    }).parse(request.body ?? {});

    const source = await db.query(
      'select id, kind from xdr_sources where id = $1 and tenant_id = $2 and enabled = true',
      [body.sourceId, p.tenantId],
    );
    if (source.rows.length === 0) throw notFound('Source not found or disabled.');

    const normalised = normalizeEvent(source.rows[0].kind, body.payload);
    const res = await db.query(
      `insert into xdr_events (tenant_id, source_id, category, severity, actor, target, hostname, user_email, source_ip, detail, occurred_at)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11) returning id`,
      [p.tenantId, source.rows[0].id, normalised.category, normalised.severity,
        normalised.actor ?? null, normalised.target ?? null, normalised.hostname ?? null,
        normalised.userEmail ?? null, normalised.sourceIp ?? null,
        JSON.stringify(normalised.detail ?? {}), normalised.occurredAt],
    );
    await db.query(
      'update xdr_sources set event_count = event_count + 1, last_event_at = now() where id = $1',
      [source.rows[0].id],
    );
    reply.code(201);
    return { id: Number(res.rows[0].id), category: normalised.category, severity: normalised.severity };
  }));

  app.get('/xdr/events', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'xdr:read');
    const { limit } = pageParams(request.query);
    const res = await db.query(
      `select id, category, severity, actor, target, hostname, user_email, source_ip, detail, occurred_at
         from xdr_events where tenant_id = $1 order by occurred_at desc limit $2`,
      [p.tenantId, limit],
    );
    return { items: camelize(res.rows) };
  }));

  app.post('/xdr/correlate', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'xdr:write');
    const body = z.object({
      hours: z.number().int().min(1).max(168).default(24),
      windowMinutes: z.number().int().min(5).max(1440).default(120),
    }).parse(request.body ?? {});

    const events = await db.query(
      `select id, category, severity, actor, target, hostname, user_email, source_ip, detail, occurred_at
         from xdr_events
        where tenant_id = $1 and occurred_at > now() - ($2::int * interval '1 hour')
        order by occurred_at asc`,
      [p.tenantId, body.hours],
    );

    const found = correlate(camelize(events.rows), { windowMinutes: body.windowMinutes });

    const created = [];
    for (const correlation of found) {
      // Skip a narrative that already exists — the same event ids mean the same
      // finding, and an analyst should not see it twice.
      const exists = await db.query(
        `select 1 from xdr_correlations where tenant_id = $1 and kind = $2 and event_ids && $3::bigint[] limit 1`,
        [p.tenantId, correlation.kind, correlation.eventIds],
      );
      if (exists.rows.length > 0) continue;

      const res = await db.query(
        `insert into xdr_correlations (tenant_id, kind, title, severity, story, event_ids, pivot)
         values ($1,$2,$3,$4,$5::jsonb,$6::bigint[],$7) returning id, created_at`,
        [p.tenantId, correlation.kind, correlation.title, correlation.severity,
          JSON.stringify(correlation.story), correlation.eventIds, correlation.pivot],
      );
      created.push({ id: res.rows[0].id, ...correlation, eventRefs: undefined });
    }

    return { examined: events.rows.length, correlations: created };
  }));

  app.get('/xdr/correlations', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'xdr:read');
    const res = await db.query(
      `select id, kind, title, severity, story, pivot, incident_id, status, created_at
         from xdr_correlations where tenant_id = $1 order by created_at desc limit 100`,
      [p.tenantId],
    );
    return { correlations: camelize(res.rows) };
  }));

  app.post('/xdr/correlations/:id/promote', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'xdr:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);

    const corr = await db.query('select * from xdr_correlations where id = $1 and tenant_id = $2', [id, p.tenantId]);
    if (corr.rows.length === 0) throw notFound('Correlation not found.');
    if (corr.rows[0].incident_id) throw conflict('This correlation is already linked to an incident.');

    const seq = await db.query('select coalesce(max(number),0)+1 as next from incidents where tenant_id = $1', [p.tenantId]);
    const number = Number(seq.rows[0].next);

    const incident = await db.query(
      `insert into incidents (tenant_id, number, title, summary, severity, affected_devices, techniques, priority, sla_response_due, sla_resolve_due)
       values ($1,$2,$3,$4,$5,'{}'::uuid[],'{}'::text[],$6, now() + ($7::int * interval '1 hour'), now() + ($8::int * interval '1 hour'))
       returning id`,
      [p.tenantId, number, corr.rows[0].title,
        JSON.stringify(corr.rows[0].story), corr.rows[0].severity,
        corr.rows[0].severity === 'critical' ? 1 : 2,
        corr.rows[0].severity === 'critical' ? 1 : 4, corr.rows[0].severity === 'critical' ? 4 : 16],
    );

    await db.query('update xdr_correlations set incident_id = $2, status = $3 where id = $1', [id, incident.rows[0].id, 'acknowledged']);
    await db.query(
      `insert into incident_events (tenant_id, incident_id, actor_id, kind, detail)
       values ($1,$2,$3,'xdr_correlation',$4::jsonb)`,
      [p.tenantId, incident.rows[0].id, p.userId, JSON.stringify({ correlationId: id, pivot: corr.rows[0].pivot })],
    );

    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'xdr.promoted', resourceId: incident.rows[0].id, detail: { correlationId: id }, ...clientMeta(request) });
    reply.code(201);
    return { incidentId: incident.rows[0].id, number };
  }));
}
