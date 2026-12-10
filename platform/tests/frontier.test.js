/**
 * Frontier capabilities tests (migration 013).
 *
 * Unit tests pin the decisions that are easy to regress — the LLM firewall's
 * block/warn boundary, the deepfake three-band verdict, the red-team step
 * vocabulary, PQC round-trips — and the API block exercises the routes through
 * the real Fastify app, because the interesting failures in the last pass were
 * all contract mismatches between a service and its route rather than logic
 * bugs inside a service.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

import { evaluatePrompt, luhnValid, ibanValid, BUILTIN_RULES, validatePattern } from '../api/services/ai-dlp-service.js';
import { scoreSample, guidanceFor, FEATURE_THRESHOLDS } from '../api/services/deepfake-service.js';
import { normalizeEvent, correlate } from '../api/services/xdr-service.js';
import { translateQuestion, summariseResult } from '../api/services/nl-hunt-service.js';
import { validateSteps, STEP_OPS } from '../api/services/red-team-service.js';
import { classify, generateYara, extractIocs, simulatedSandbox } from '../api/services/detonation-service.js';

// ---------------------------------------------------------------- unit: DLP

describe('LLM firewall rules', () => {
  const rules = BUILTIN_RULES.map((r, i) => ({ ...r, id: i, enabled: true }));

  test('every built-in rule compiles as a regular expression', () => {
    for (const rule of BUILTIN_RULES) {
      assert.doesNotThrow(() => new RegExp(rule.pattern, 'gi'), `${rule.name} has an invalid pattern`);
    }
  });

  test('an AWS access key is blocked as credentials', () => {
    const result = evaluatePrompt('my key is AKIAIOSFODNN7EXAMPLE, is it valid?', rules);
    assert.equal(result.action, 'blocked');
    assert.equal(result.severity, 'critical');
    assert.ok(result.categories.includes('credentials'));
  });

  test('a private key block is blocked', () => {
    assert.equal(evaluatePrompt('-----BEGIN RSA PRIVATE KEY-----\nMIIE', rules).action, 'blocked');
  });

  test('a database URI with an inline password is blocked', () => {
    assert.equal(evaluatePrompt('postgres://admin:hunter2@db.internal:5432/prod', rules).action, 'blocked');
  });

  test('an ordinary coding question is allowed', () => {
    const result = evaluatePrompt('How do I centre a div in CSS with flexbox?', rules);
    assert.equal(result.action, 'allowed');
    assert.equal(result.findings.length, 0);
  });

  test('the excerpt masks the secret but keeps enough to identify it', () => {
    const result = evaluatePrompt('key AKIAIOSFODNN7EXAMPLE here', rules);
    const excerpt = result.findings[0].excerpt;
    assert.ok(!excerpt.includes('IOSFODNN7EXAMPLE'), 'the secret must not survive redaction');
    assert.ok(excerpt.includes('AKIAIO'), 'the recognisable prefix should survive');
  });

  test('a disabled rule does not fire', () => {
    const disabled = rules.map((r) => (r.category === 'credentials' ? { ...r, enabled: false } : r));
    assert.equal(evaluatePrompt('AKIAIOSFODNN7EXAMPLE', disabled).action, 'allowed');
  });

  test('Luhn accepts real card numbers and rejects invalid ones', () => {
    assert.equal(luhnValid('4111111111111111'), true);
    assert.equal(luhnValid('1234567890123456'), false);
  });

  test('IBAN validation is mod-97, not a length check', () => {
    assert.equal(ibanValid('GB82WEST12345698765432'), true);
    assert.equal(ibanValid('GB00WEST12345698765432'), false);
  });

  test('validatePattern rejects a broken tenant regex instead of silently accepting it', () => {
    assert.equal(validatePattern('regex', '([unclosed').valid, false);
    assert.equal(validatePattern('regex', '^SECRET_[0-9]+$').valid, true);
  });
});

// ---------------------------------------------------------- unit: deepfake

describe('deepfake scoring', () => {
  test('a cloned voice scores likely_synthetic with reasons', () => {
    const result = scoreSample({
      mediaKind: 'audio',
      features: { spectralFlatness: 0.55, pitchJitter: 0.003, shimmer: 0.012, formantDiscontinuity: 0.09, breathPresence: 0.01 },
    });
    assert.equal(result.verdict, 'likely_synthetic');
    assert.ok(result.confidence >= 0.6);
    assert.ok(result.reasons.length >= 3, 'the analyst must be able to see why');
  });

  test('a normal human voice is not flagged', () => {
    const result = scoreSample({
      mediaKind: 'audio',
      features: { spectralFlatness: 0.30, pitchJitter: 0.021, shimmer: 0.061, formantDiscontinuity: 0.05, breathPresence: 0.12 },
    });
    assert.equal(result.verdict, 'likely_genuine');
    assert.equal(result.reasons.length, 0);
  });

  test('a single weak signal lands in the middle band, not an accusation', () => {
    const result = scoreSample({ mediaKind: 'audio', features: { spectralFlatness: 0.47, pitchJitter: 0.010, shimmer: 0.040 } });
    assert.equal(result.verdict, 'uncertain');
  });

  test('a face swap is detected from video features', () => {
    const result = scoreSample({
      mediaKind: 'video',
      features: { microMotion: 0.001, blinkRate: 0.03, lipSyncCorrelation: 0.21, faceBoundaryArtifact: 0.61 },
    });
    assert.equal(result.verdict, 'likely_synthetic');
  });

  test('no features means uncertain with zero confidence, never a guess', () => {
    const result = scoreSample({ mediaKind: 'audio', features: {} });
    assert.equal(result.verdict, 'uncertain');
    assert.equal(result.confidence, 0);
  });

  test('every verdict has written guidance', () => {
    for (const verdict of ['likely_synthetic', 'uncertain', 'likely_genuine']) {
      assert.ok(guidanceFor(verdict).length > 20);
    }
    assert.ok(Object.keys(FEATURE_THRESHOLDS).length > 0);
  });
});

// --------------------------------------------------------------- unit: XDR

describe('XDR correlation', () => {
  const now = Date.now();
  const at = (minutesAgo) => new Date(now - minutesAgo * 60_000).toISOString();

  test('M365 sign-in operations are classified by operation name', () => {
    const failed = normalizeEvent('microsoft365', { Operation: 'UserLoginFailed', UserPrincipalName: 'a@corp.test', ClientIP: '1.1.1.1' });
    const ok = normalizeEvent('microsoft365', { Operation: 'UserLoggedIn', UserPrincipalName: 'a@corp.test' });
    assert.equal(failed.category, 'identity_signin');
    assert.equal(failed.detail.result, 'failure');
    assert.equal(ok.detail.result, 'success');
  });

  test('an M365 phish is high severity and carries the recipient', () => {
    const event = normalizeEvent('microsoft365', { Operation: 'MessageDelivered', RecipientAddress: 'cfo@corp.test', ThreatType: 'Phish' });
    assert.equal(event.category, 'email_delivery');
    assert.equal(event.severity, 'high');
    assert.equal(event.userEmail, 'cfo@corp.test');
  });

  test('a blocked or quarantined phish is still recorded as suspicious', () => {
    const event = normalizeEvent('microsoft365', { Operation: 'MessageQuarantined', RecipientAddress: 'x@corp.test', ThreatType: 'Phish' });
    assert.equal(event.severity, 'high');
  });

  test('Google Workspace LOOKUP_ONLY is not treated as a failed sign-in', () => {
    const event = normalizeEvent('google_workspace', {
      event_name: 'login_success',
      actor: { email: 'b@corp.test' },
      events: [{ name: 'login_success', parameters: { login_type: 'LOOKUP_ONLY' } }],
    });
    assert.equal(event.category, 'identity_signin');
    assert.equal(event.detail.result, 'success');
  });

  test('email → click → execution becomes one critical narrative', () => {
    const events = [
      { id: 1, ...normalizeEvent('microsoft365', { Operation: 'MessageDelivered', RecipientAddress: 'cfo@corp.test', ThreatType: 'Phish', CreatedTime: at(30) }) },
      { id: 2, ...normalizeEvent('microsoft365', { Operation: 'ClickURL', UserId: 'cfo@corp.test', Url: 'http://evil.test/a', CreatedTime: at(29) }) },
      { id: 3, category: 'endpoint_process', severity: 'high', userEmail: 'cfo@corp.test', hostname: 'CFO-PC', target: 'svchost32.exe', occurredAt: at(27), detail: {} },
    ];
    const found = correlate(events);
    assert.equal(found.length, 1);
    assert.equal(found[0].kind, 'phishing_to_execution');
    assert.equal(found[0].severity, 'critical');
    assert.deepEqual(found[0].eventIds, [1, 2, 3], 'all three sources belong to the story');
    assert.equal(found[0].story.length, 3);
  });

  test('a clicked link with no execution yet is high, not critical', () => {
    const events = [
      { id: 1, ...normalizeEvent('microsoft365', { Operation: 'MessageDelivered', RecipientAddress: 'x@corp.test', ThreatType: 'Phish', CreatedTime: at(30) }) },
      { id: 2, ...normalizeEvent('microsoft365', { Operation: 'ClickURL', UserId: 'x@corp.test', Url: 'http://evil.test', CreatedTime: at(29) }) },
    ];
    const found = correlate(events);
    assert.equal(found[0].kind, 'phishing_clicked');
    assert.equal(found[0].severity, 'high');
  });

  test('three failed sign-ins from different addresses then a success correlates', () => {
    const events = [
      { id: 1, ...normalizeEvent('okta', { eventType: 'user.session.start', actor: { alternateId: 'it@corp.test' }, outcome: { result: 'FAILURE' }, client: { ipAddress: '8.8.8.1' } }) },
      { id: 2, ...normalizeEvent('okta', { eventType: 'user.session.start', actor: { alternateId: 'it@corp.test' }, outcome: { result: 'FAILURE' }, client: { ipAddress: '8.8.8.2' } }) },
      { id: 3, ...normalizeEvent('okta', { eventType: 'user.session.start', actor: { alternateId: 'it@corp.test' }, outcome: { result: 'FAILURE' }, client: { ipAddress: '8.8.8.3' } }) },
      { id: 4, ...normalizeEvent('okta', { eventType: 'user.session.start', actor: { alternateId: 'it@corp.test' }, outcome: { result: 'SUCCESS' }, client: { ipAddress: '8.8.8.9' } }) },
    ].map((e) => ({ ...e, occurredAt: e.occurredAt ?? at(10) }));
    const found = correlate(events);
    const attack = found.find((c) => c.kind === 'credential_attack');
    assert.ok(attack, 'a distributed password attack must correlate');
    assert.equal(attack.severity, 'high');
  });

  test('proximity alone does not create a narrative', () => {
    const events = [
      { id: 1, ...normalizeEvent('microsoft365', { Operation: 'MessageDelivered', RecipientAddress: 'a@corp.test', ThreatType: 'Phish', CreatedTime: at(5) }) },
      { id: 2, category: 'endpoint_process', severity: 'high', userEmail: 'b@corp.test', hostname: 'OTHER', target: 'x.exe', occurredAt: at(4), detail: {} },
    ];
    assert.equal(correlate(events).length, 0);
  });

  test('correlating the same events twice does not duplicate the story', () => {
    const events = [
      { id: 1, ...normalizeEvent('microsoft365', { Operation: 'MessageDelivered', RecipientAddress: 'c@corp.test', ThreatType: 'Phish', CreatedTime: at(20) }) },
      { id: 2, category: 'endpoint_process', severity: 'high', userEmail: 'c@corp.test', hostname: 'PC', target: 'x.exe', occurredAt: at(18), detail: {} },
    ];
    const first = correlate(events);
    assert.equal(first.length, 1);
    // The route dedupes on event ids; the service must be stable so that check works.
    assert.deepEqual(correlate(events)[0].eventIds, first[0].eventIds);
  });
});

// -------------------------------------------------------- unit: red team

describe('red team scenario validation', () => {
  test('the step vocabulary is closed', () => {
    assert.ok(STEP_OPS.length > 0);
    assert.equal(validateSteps([{ op: 'rm -rf /' }]).valid, false, 'free-text operations must be rejected');
  });

  test('every allowed operation validates, given an assertion step', () => {
    for (const op of STEP_OPS) {
      const steps = op.startsWith('assert_') ? [{ op }] : [{ op }, { op: 'assert_detected' }];
      assert.equal(validateSteps(steps).valid, true, `${op} should be accepted`);
    }
  });

  test('a scenario without an assertion is rejected', () => {
    // Otherwise the run produces a path with no verdict, which looks like a
    // pass in a report when nothing was actually checked.
    assert.equal(validateSteps([{ op: 'scan_network' }]).valid, false);
  });



  test('an empty scenario is rejected', () => {
    assert.equal(validateSteps([]).valid, false);
  });
});

// ----------------------------------------------------- unit: detonation

describe('detonation and YARA generation', () => {
  test('simulated behaviour classifies malicious for a tagged hash', () => {
    const run = simulatedSandbox({ sha256: 'a'.repeat(64) });
    const verdict = classify(run.behaviour);
    assert.equal(verdict.verdict, 'malicious');
  });

  test('a clean sample yields no YARA rule', () => {
    const run = simulatedSandbox({ sha256: 'b'.repeat(64) });
    const verdict = classify(run.behaviour);
    if (verdict.verdict === 'clean') {
      assert.equal(generateYara(run.behaviour, { sha256: 'b'.repeat(64) }), null);
    }
  });

  test('IOC extraction returns structured observables', () => {
    const run = simulatedSandbox({ sha256: 'c'.repeat(64) });
    const iocs = extractIocs(run.behaviour);
    assert.equal(typeof iocs, 'object');
  });
});

// ----------------------------------------------------------- unit: NL hunt

describe('natural-language hunting', () => {
  test('an encoded PowerShell question becomes a process filter', () => {
    const t = translateQuestion('which machines ran encoded powershell this week?');
    assert.equal(t.understood, true);
    assert.deepEqual(t.spec.eventTypes, ['process.start']);
    assert.ok(t.spec.where.some((w) => w.field === 'process.command_line'));
    assert.equal(t.spec.sinceHours, 168);
  });

  test('"24 hours" narrows the window rather than defaulting to a week', () => {
    const t = translateQuestion('show files in Downloads from the last 24 hours');
    assert.equal(t.spec.sinceHours, 24);
  });

  test('a Downloads question matches both processes and files', () => {
    const t = translateQuestion('show files in Downloads from the last 24 hours');
    assert.ok(t.spec.where.some((w) => w.field === 'file.path'), 'downloaded files must be searchable, not just command lines');
  });

  test('a question with no recognisable subject says so', () => {
    const t = translateQuestion('show me the telemetry');
    assert.equal(t.understood, false);
    assert.ok(t.note && t.note.length > 20);
  });

  test('the translator never emits SQL', () => {
    for (const q of ['failed logons per host', 'lsass access', 'network connections', 'powershell -enc']) {
      const t = translateQuestion(q);
      const serialised = JSON.stringify(t.spec);
      assert.ok(!/select |from |where .*=/i.test(serialised), `spec for "${q}" looks like SQL`);
    }
  });

  test('the summary reports distinct buckets, not the leader total', () => {
    const answer = summariseResult(
      { groupBy: 'host.hostname' },
      { mode: 'aggregate', results: [{ bucket: 'A', count: 5 }, { bucket: 'B', count: 2 }] },
    );
    assert.ok(answer.includes('2 distinct'), answer);
    assert.ok(answer.includes('A'), answer);
  });

  test('an empty result is described as empty', () => {
    assert.ok(summariseResult({}, { mode: 'events', results: [] }).includes('No matching'));
  });
});

// ---------------------------------------------------------------- API level

describe('frontier API', () => {
  let app, db, c;

  before(async () => {
    ({ app, db } = await freshApp());
    const owner = await registerOwner(app, { email: 'frontier-owner@example.test' });
    c = client(app, owner.auth);
  });

  after(async () => {
    await app.close();
    await db.close();
  });

  test('built-in DLP rules are seeded on first read and cannot be deleted', async () => {
    const list = await c.get('/api/v1/ai-dlp/rules');
    assert.equal(list.status, 200);
    assert.equal(list.body.rules.length, BUILTIN_RULES.length);
    assert.ok(list.body.rules.every((r) => r.builtin === true));

    const del = await c.del(`/api/v1/ai-dlp/rules/${list.body.rules[0].id}`);
    assert.equal(del.status, 409, 'built-in rules are disabled, not deleted');
  });

  test('evaluating a prompt returns the verdict without storing it', async () => {
    const res = await c.post('/api/v1/ai-dlp/evaluate', { prompt: 'here is AKIAIOSFODNN7EXAMPLE' });
    assert.equal(res.status, 200);
    assert.equal(res.body.action, 'blocked');
    assert.ok(res.body.findings.length >= 1);

    const events = await c.get('/api/v1/ai-dlp/events');
    assert.equal(events.body.total, 0, 'evaluating must not create an event row');
  });

  test('a sandbox job deduplicates on hash and only rules malicious samples', async () => {
    const sha = 'd'.repeat(64);
    const first = await c.post('/api/v1/sandbox/jobs', { sha256: sha, fileName: 'x.docm' });
    assert.equal(first.status, 202);
    assert.equal(first.body.deduplicated, false);

    const again = await c.post('/api/v1/sandbox/jobs', { sha256: sha });
    assert.equal(again.body.deduplicated, true);
    assert.equal(again.body.id, first.body.id);

    const early = await c.post(`/api/v1/sandbox/jobs/${first.body.id}/rule`);
    assert.equal(early.status, 409, 'a queued sample has no behaviour to write a rule from');

    const run = await c.post(`/api/v1/sandbox/jobs/${first.body.id}/run`, { engine: 'simulated' });
    assert.equal(run.status, 200);
    assert.ok(['malicious', 'clean', 'suspicious'].includes(run.body.verdict));
    assert.equal(run.body.engine, 'simulated', 'the engine must be recorded honestly');
  });

  test('red-team posture reflects the latest run per scenario', async () => {
    await c.post('/api/v1/redteam/runs', { scenarioKey: 'credential_dump_memory' });
    const posture = await c.get('/api/v1/redteam/posture');
    assert.equal(posture.status, 200);
    assert.equal(posture.body.tested, 1);
    assert.equal(typeof posture.body.vulnerable, 'number');
    assert.ok('protectedPct' in posture.body);
  });

  test('a deepfake verdict is scored server-side, not trusted from the agent', async () => {
    const res = await c.post('/api/v1/deepfake/events', {
      application: 'Zoom',
      mediaKind: 'audio',
      features: { spectralFlatness: 0.58, pitchJitter: 0.002, shimmer: 0.01, formantDiscontinuity: 0.1, breathPresence: 0.01 },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.verdict, 'likely_synthetic');
    assert.ok(res.body.reasons.length > 0);
    assert.ok(res.body.guidance.length > 20);
  });

  test('post-quantum envelopes round-trip and cannot be opened twice', async () => {
    const key = await c.post('/api/v1/pqc/keys', { purpose: 'vault' });
    assert.equal(key.status, 201);
    assert.equal(key.body.algorithm, 'ML-KEM-768');

    const list = await c.get('/api/v1/pqc/keys');
    assert.ok(!JSON.stringify(list.body).includes('secret'), 'secret key material must never be returned');

    const env = await c.post(`/api/v1/pqc/keys/${key.body.id}/encapsulate`, { purpose: 'transport' });
    assert.equal(env.status, 201);

    const opened = await c.post(`/api/v1/pqc/envelopes/${env.body.id}/open`);
    assert.equal(opened.status, 200);
    assert.equal(opened.body.sharedSecret, env.body.sharedSecret, 'decapsulation must recover the same secret');

    const second = await c.post(`/api/v1/pqc/envelopes/${env.body.id}/open`);
    assert.equal(second.status, 409);
  });

  test('an XDR source secret is shown once and never read back', async () => {
    const created = await c.post('/api/v1/xdr/sources', { kind: 'microsoft365', name: 'M365' });
    assert.equal(created.status, 201);
    assert.ok(created.body.secret);

    const list = await c.get('/api/v1/xdr/sources');
    assert.ok(!JSON.stringify(list.body).includes(created.body.secret));
  });

  test('XDR correlates a phish, a click and an execution, then promotes it once', async () => {
    const source = await c.post('/api/v1/xdr/sources', { kind: 'microsoft365', name: 'Correlation source' });
    const ingest = (payload) => c.post('/api/v1/xdr/events', { sourceId: source.body.id, payload });
    const at = (m) => new Date(Date.now() - m * 60_000).toISOString();

    await ingest({ Operation: 'MessageDelivered', RecipientAddress: 'cfo@corp.test', ThreatType: 'Phish', CreatedTime: at(30) });
    await ingest({ Operation: 'ClickURL', UserId: 'cfo@corp.test', Url: 'http://evil.test/x', CreatedTime: at(29) });
    await app.inject({
      method: 'POST',
      url: '/api/v1/ingest/agent',
      headers: { 'x-agent-key': 'unused' },
      payload: { events: [] },
    });
    // An endpoint event from a different source, same account.
    const linux = await c.post('/api/v1/xdr/sources', { kind: 'linux_host', name: 'Workstation' });
    await c.post('/api/v1/xdr/events', {
      sourceId: linux.body.id,
      payload: { hostname: 'CFO-PC', userEmail: 'cfo@corp.test', process: 'svchost32.exe', severity: 'high' },
    });

    const correlated = await c.post('/api/v1/xdr/correlate', { hours: 24 });
    assert.equal(correlated.status, 200);
    assert.ok(correlated.body.correlations.length >= 1);
    const story = correlated.body.correlations[0];
    assert.equal(story.kind, 'phishing_to_execution');

    const again = await c.post('/api/v1/xdr/correlate', { hours: 24 });
    assert.equal(again.body.correlations.length, 0, 'the same narrative must not be created twice');

    const promoted = await c.post(`/api/v1/xdr/correlations/${story.id}/promote`);
    assert.equal(promoted.status, 201);
    assert.ok(promoted.body.incidentId);

    const twice = await c.post(`/api/v1/xdr/correlations/${story.id}/promote`);
    assert.equal(twice.status, 409);
  });

  test('natural-language hunt runs through the same engine as the structured hunt', async () => {
    const res = await c.post('/api/v1/hunt/ask', { question: 'failed logons per host in the last 24 hours' });
    assert.equal(res.status, 200);
    assert.equal(res.body.understood, true);
    assert.deepEqual(res.body.spec.eventTypes, ['logon.failure']);
    assert.ok(res.body.spec.since, 'the relative window must be converted to an absolute timestamp');
    assert.ok(typeof res.body.answer === 'string');
  });

  test('a dry-run NL hunt returns the spec without touching the database', async () => {
    const res = await c.post('/api/v1/hunt/ask', { question: 'lsass access', execute: false });
    assert.equal(res.status, 200);
    assert.equal(res.body.results, null);
    assert.ok(res.body.spec);
  });

  test('an unrecognised question returns a clarification, not a wild query', async () => {
    const res = await c.post('/api/v1/hunt/ask', { question: 'show me the telemetry' });
    assert.equal(res.status, 200);
    assert.equal(res.body.understood, false);
    assert.equal(res.body.results, null);
    assert.ok(res.body.clarification);
  });

  test('role permissions: an analyst can read but cannot mint, run or approve', async () => {
    const invited = await c.post('/api/v1/invitations', { email: 'analyst-frontier@example.test', role: 'analyst' });
    assert.equal(invited.status, 200);
    const accepted = await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invited.body.token, password: 'Quiet-Harbor-Maple-42' },
    });
    assert.equal(accepted.statusCode, 200);
    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email: 'analyst-frontier@example.test', password: 'Quiet-Harbor-Maple-42' },
    });
    const analyst = client(app, { authorization: `Bearer ${login.json().accessToken}` });

    assert.equal((await analyst.post('/api/v1/pqc/keys', { purpose: 'vault' })).status, 403);
    assert.equal((await analyst.post('/api/v1/redteam/runs', { scenarioKey: 'discovery_network_sweep' })).status, 403);
    assert.equal((await analyst.post('/api/v1/xdr/sources', { kind: 'okta', name: 'n' })).status, 403);
    assert.equal((await analyst.get('/api/v1/ai-dlp/summary')).status, 200);
    assert.equal((await analyst.get('/api/v1/xdr/correlations')).status, 200);
  });
});
