/**
 * API integration tests.
 *
 * These boot the real Fastify app against a real (PGlite) PostgreSQL database
 * with all migrations applied, and drive it over HTTP injection — so routing,
 * auth hooks, RBAC, rate limits, SQL and migrations are all exercised.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

let app, db;

before(async () => {
  ({ app, db } = await freshApp());
});

after(async () => {
  await app.close();
  await db.close();
});

const phone = () => `user-${Math.random().toString(36).slice(2, 10)}@example.test`;

async function enrollDevice(c, overrides = {}) {
  const res = await c.post('/api/v1/devices/enroll', {
    deviceKey: `dev-${Math.random().toString(36).slice(2, 12)}`,
    hostname: 'TEST-WS-01',
    platform: 'windows',
    agentVersion: '2.4.1',
    ...overrides,
  });
  assert.equal(res.status, 201, JSON.stringify(res.body));
  return res.body;
}

async function ingestAgentKey(agentKey, events) {
  return app.inject({
    method: 'POST',
    url: '/api/v1/ingest/agent',
    headers: { 'x-agent-key': agentKey },
    payload: { events },
  });
}

describe('health & meta', () => {
  test('liveness, readiness and version', async () => {
    const h = await app.inject({ method: 'GET', url: '/health' });
    assert.equal(h.statusCode, 200);
    assert.equal(h.json().status, 'ok');
    const r = await app.inject({ method: 'GET', url: '/health/ready' });
    assert.equal(r.statusCode, 200);
    assert.equal(r.json().checks.database.status, 'ok');
    const v = await app.inject({ method: 'GET', url: '/api/v1/version' });
    assert.ok(v.json().capabilities.includes('multi-tenant'));
  });

  test('unknown routes return the JSON error contract', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/nope' });
    assert.equal(res.statusCode, 404);
    assert.equal(res.json().error.code, 'not_found');
  });
});

describe('authentication', () => {
  test('register → me → refresh → logout', async () => {
    const owner = await registerOwner(app, { email: phone() });
    assert.ok(owner.accessToken);
    assert.equal(owner.role, 'owner');

    const c = client(app, owner.auth);
    const me = await c.get('/api/v1/auth/me');
    assert.equal(me.status, 200);
    assert.equal(me.body.role, 'owner');
    assert.ok(me.body.permissions.includes('*'));

    const refreshed = await app.inject({
      method: 'POST', url: '/api/v1/auth/refresh', payload: { refreshToken: owner.refreshToken },
    });
    assert.equal(refreshed.statusCode, 200);
    assert.ok(refreshed.json().accessToken);

    // Old refresh token is now revoked; reusing it must fail and revoke family.
    const reuse = await app.inject({
      method: 'POST', url: '/api/v1/auth/refresh', payload: { refreshToken: owner.refreshToken },
    });
    assert.equal(reuse.statusCode, 401);
  });

  test('duplicate email is rejected', async () => {
    const email = phone();
    await registerOwner(app, { email });
    const res = await app.inject({
      method: 'POST', url: '/api/v1/auth/register',
      payload: { email, password: 'Another-Strong-1234', acceptTerms: true },
    });
    assert.equal(res.statusCode, 409);
  });

  test('weak password is rejected with a reason', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/v1/auth/register',
      payload: { email: phone(), password: 'password123', acceptTerms: true },
    });
    assert.equal(res.statusCode, 400);
    assert.ok(res.json().error.message.includes('Password rejected'));
  });

  test('wrong password and unknown user return the same 401', async () => {
    const email = phone();
    await registerOwner(app, { email });
    const wrong = await app.inject({
      method: 'POST', url: '/api/v1/auth/login', payload: { email, password: 'wrong-password-x' },
    });
    const unknown = await app.inject({
      method: 'POST', url: '/api/v1/auth/login', payload: { email: phone(), password: 'wrong-password-x' },
    });
    assert.equal(wrong.statusCode, 401);
    assert.equal(unknown.statusCode, 401);
    assert.equal(wrong.json().error.message, unknown.json().error.message);
  });

  test('register requires accepting terms', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/v1/auth/register',
      payload: { email: phone(), password: 'Strong-Password-123' },
    });
    assert.equal(res.statusCode, 400);
  });

  test('requests without credentials are rejected', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/devices' });
    assert.equal(res.statusCode, 401);
  });

  test('an invalid token is rejected', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/devices', headers: { authorization: 'Bearer not-a-jwt' } });
    assert.equal(res.statusCode, 401);
  });
});

describe('multi-tenant isolation', () => {
  test('a device enrolled by tenant A is invisible to tenant B', async () => {
    const a = await registerOwner(app, { email: phone() });
    const b = await registerOwner(app, { email: phone() });
    const ca = client(app, a.auth);
    const cb = client(app, b.auth);

    const dev = await enrollDevice(ca, { hostname: 'A-ONLY-HOST' });
    const listA = await ca.get('/api/v1/devices');
    assert.ok(listA.body.devices.some((d) => d.hostname === 'A-ONLY-HOST'));

    const listB = await cb.get('/api/v1/devices');
    assert.equal(listB.body.devices.some((d) => d.hostname === 'A-ONLY-HOST'), false);

    // Direct fetch by id must 404 for the other tenant (not 403: existence is hidden).
    const steal = await cb.get(`/api/v1/devices/${dev.device.id}`);
    assert.equal(steal.status, 404);
  });
});

describe('device lifecycle & agent auth', () => {
  test('enroll → heartbeat → isolate (four-eyes) → approve by another user', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const { device, agentKey } = await enrollDevice(c);

    // Agent check-in with its key
    const checkin = await app.inject({
      method: 'POST', url: `/api/v1/devices/${device.id}/checkin`,
      headers: { 'x-agent-key': agentKey },
      payload: { agentVersion: '2.4.2', activeProtections: { realTimeProtection: true } },
    });
    assert.equal(checkin.statusCode, 200);
    assert.equal(checkin.json().ok, true);

    // Isolation requests approval (requester cannot self-approve)
    const iso = await c.post(`/api/v1/devices/${device.id}/isolate`, { reason: 'suspected ransomware' });
    assert.equal(iso.status, 200);
    assert.equal(iso.body.status, 'awaiting_approval');
    const actionId = iso.body.action.id;

    const approve = await c.post(`/api/v1/admin/response-actions/${actionId}/approve`, {});
    assert.equal(approve.status, 403);
    assert.match(approve.body.error.message, /Four-eyes/);

    // A second admin can approve
    const invite = await c.post('/api/v1/invitations', { email: phone(), role: 'admin' });
    assert.equal(invite.status, 200);
    const accept = await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invite.body.token, password: 'Second-Admin-Pass-99' },
    });
    assert.equal(accept.statusCode, 200);
    const adminLogin = await app.inject({
      method: 'POST', url: '/api/v1/auth/login', payload: { email: invite.body.invitation.email, password: 'Second-Admin-Pass-99' },
    });
    assert.equal(adminLogin.statusCode, 200);
    const c2 = client(app, { authorization: `Bearer ${adminLogin.json().accessToken}` });
    const approved = await c2.post(`/api/v1/admin/response-actions/${actionId}/approve`, {});
    assert.equal(approved.status, 200);
    assert.equal(approved.body.status, 'queued');
  });

  test('an invalid agent key cannot ingest', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/v1/ingest/agent',
      headers: { 'x-agent-key': 'dk_not_a_real_key' },
      payload: { events: [{ event_type: 'process.start' }] },
    });
    assert.equal(res.statusCode, 403);
  });
});

describe('ingest → detect → triage → incident', () => {
  test('full SOC workflow on real telemetry', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const { device, agentKey } = await enrollDevice(c);

    const ingest = await ingestAgentKey(agentKey, [
      {
        event_type: 'process.start', severity: 'high', event_uid: 'e-1',
        occurred_at: new Date().toISOString(),
        process: { name: 'powershell.exe', command_line: 'powershell -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA', parent: { name: 'winword.exe' } },
      },
      {
        event_type: 'registry.set', severity: 'high', event_uid: 'e-2',
        occurred_at: new Date().toISOString(),
        registry: { key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', value: 'X', value_data: 'C:\\Users\\a\\AppData\\Roaming\\x.exe' },
      },
    ]);
    assert.equal(ingest.statusCode, 202);
    const summary = ingest.json();
    assert.equal(summary.accepted, 2);
    assert.ok(summary.detections.length >= 2);

    // Re-ingesting the same event uids must not double-store or double-alert.
    const dup = await ingestAgentKey(agentKey, [
      { event_type: 'process.start', severity: 'high', event_uid: 'e-1', occurred_at: new Date().toISOString(),
        process: { name: 'powershell.exe', command_line: 'powershell -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' } },
    ]);
    assert.equal(dup.json().duplicates, 1);

    const detections = await c.get('/api/v1/detections?limit=10');
    assert.equal(detections.status, 200);
    assert.ok(detections.body.detections.length >= 2);
    const critical = detections.body.detections.find((d) => d.severity === 'critical' || d.severity === 'high');

    const promote = await c.post(`/api/v1/detections/${critical.id}/promote`, {});
    assert.equal(promote.status, 201);
    const incidentId = promote.body.incidentId;

    const incident = await c.get(`/api/v1/incidents/${incidentId}`);
    assert.equal(incident.status, 200);
    assert.ok(incident.body.linkedDetections.length >= 1);

    const close = await c.post(`/api/v1/incidents/${incidentId}/close`, {
      resolution: 'Contained the host, removed the run key and reset credentials.',
      rootCause: 'Macro-enabled document delivered by phishing email.',
    });
    assert.equal(close.status, 200);
    assert.equal(close.body.status, 'closed');
  });

  test('hunt query returns matching events and rejects out-of-range windows', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const { agentKey } = await enrollDevice(c);
    await ingestAgentKey(agentKey, [{
      event_type: 'process.start', event_uid: 'h-1', occurred_at: new Date().toISOString(),
      process: { name: 'cmd.exe', command_line: 'cmd /c whoami' },
    }]);

    const hunt = await c.post('/api/v1/hunt', {
      eventTypes: ['process.start'],
      where: [{ field: 'process.name', op: 'eq', value: 'cmd.exe' }],
    });
    assert.equal(hunt.status, 200);
    assert.ok(hunt.body.results.some((r) => r.data.process.name === 'cmd.exe'));

    const tooWide = await c.post('/api/v1/hunt', { since: '2020-01-01T00:00:00Z' });
    assert.equal(tooWide.status, 400);

    const injection = await c.post('/api/v1/hunt', { where: [{ field: "x'; drop table users;--", op: 'eq', value: 'a' }] });
    assert.equal(injection.status, 400);
  });
});

describe('RBAC enforcement', () => {
  test('a viewer cannot write, and cannot mint api keys', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const invite = await c.post('/api/v1/invitations', { email: phone(), role: 'viewer' });
    await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invite.body.token, password: 'Viewer-Password-1234' },
    });
    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email: invite.body.invitation.email, password: 'Viewer-Password-1234' },
    });
    const viewer = client(app, { authorization: `Bearer ${login.json().accessToken}` });

    assert.equal((await viewer.get('/api/v1/detections')).status, 200);
    const write = await viewer.post('/api/v1/detections/bulk', { ids: [], status: 'resolved' });
    assert.equal(write.status, 403);
    const keys = await viewer.post('/api/v1/api-keys', { name: 'x' });
    assert.equal(keys.status, 403);
  });
});

describe('api keys', () => {
  test('a scoped key reads but cannot write', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const created = await c.post('/api/v1/api-keys', { name: 'read-only', scopes: ['read'] });
    assert.equal(created.status, 200);
    const key = created.body.apiKey;

    const read = await app.inject({ method: 'GET', url: '/api/v1/devices', headers: { 'x-api-key': key } });
    assert.equal(read.statusCode, 200);

    const write = await app.inject({
      method: 'POST', url: '/api/v1/devices/enroll', headers: { 'x-api-key': key },
      payload: { deviceKey: 'abcdefgh1', hostname: 'X', platform: 'windows' },
    });
    assert.equal(write.statusCode, 403);
  });
});

describe('audit chain', () => {
  test('is valid after a burst of actions', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    await enrollDevice(c);
    await enrollDevice(c, { hostname: 'SECOND' });

    const verify = await c.post('/api/v1/audit/verify', {});
    assert.equal(verify.status, 200);
    assert.equal(verify.body.valid, true, JSON.stringify(verify.body));
    assert.ok(verify.body.checked >= 3);
  });

  test('detects tampering (isolated database)', async () => {
    // This test writes a broken row on purpose, so it gets its own database —
    // otherwise the corruption would leak into every later test in this file.
    const own = await freshApp();
    try {
      const owner = await registerOwner(own.app, { email: phone() });
      const c = client(own.app, owner.auth);
      await enrollDevice(c);
      assert.equal((await c.post('/api/v1/audit/verify', {})).body.valid, true);

      await own.db.query("update audit_log set action = 'tampered' where action = 'device.enrolled'");
      const broken = await c.post('/api/v1/audit/verify', {});
      assert.equal(broken.body.valid, false);
      assert.ok(broken.body.brokenAtId);
      assert.match(broken.body.reason, /mismatch/);
    } finally {
      await own.app.close();
      await own.db.close();
    }
  });

  test('detects a deleted (skipped) row', async () => {
    const own = await freshApp();
    try {
      const owner = await registerOwner(own.app, { email: phone() });
      const c = client(own.app, owner.auth);
      await enrollDevice(c);
      await enrollDevice(c, { hostname: 'GAP-A' });
      await enrollDevice(c, { hostname: 'GAP-B' });
      // Delete a middle row: the next row's prev_hash no longer chains.
      const rows = await own.db.query('select id from audit_log order by id');
      assert.ok(rows.rows.length >= 4, `expected >=4 audit rows, saw ${rows.rows.length}`);
      await own.db.query('delete from audit_log where id = $1', [rows.rows[1].id]);
      const gap = await c.post('/api/v1/audit/verify', {});
      assert.equal(gap.body.valid, false);
    } finally {
      await own.app.close();
      await own.db.close();
    }
  });
});

describe('intel, rules, compliance, reports, playbooks', () => {
  test('intel ingest → lookup finds the indicator', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const ingest = await c.post('/api/v1/intel/indicators', {
      indicators: [{ kind: 'ip', value: '203.0.113.9', severity: 'critical', family: 'test_malware' }],
      source: 'test',
    });
    assert.equal(ingest.status, 201);
    const lookup = await c.post('/api/v1/intel/lookup', { value: '203.0.113.9' });
    assert.equal(lookup.body.verdict, 'malicious');
    assert.equal(lookup.body.indicator.family, 'test_malware');
  });

  test('unknown rule → 404; built-in catalog is served', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const all = await c.get('/api/v1/rules');
    assert.ok(all.body.builtin.length > 40);
    const missing = await c.get('/api/v1/rules/nope');
    assert.equal(missing.status, 404);
  });

  test('custom rule creation validates MITRE ids and conditions', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const bad = await c.post('/api/v1/rules/custom', {
      name: 'Bad rule', severity: 'high', category: 'test', eventTypes: ['process.start'],
      condition: { field: 'process.name', op: 'eq', value: 'x' }, techniques: ['T9999'],
    });
    assert.equal(bad.status, 400);

    const good = await c.post('/api/v1/rules/custom', {
      name: 'My rule', severity: 'medium', category: 'test', eventTypes: ['process.start'],
      condition: { field: 'process.name', op: 'eq', value: 'xy.exe' }, techniques: ['T1059'],
    });
    assert.equal(good.status, 201);
    assert.ok(good.body.rule_id.startsWith('custom.'));
  });

  test('compliance framework evaluates to a real score', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const res = await c.get('/api/v1/compliance/NIST%20CSF%202.0');
    assert.equal(res.status, 200);
    assert.ok(res.body.controls.length >= 8);
    assert.ok(res.body.score >= 0 && res.body.score <= 100);
    // A brand-new tenant with no devices must fail the device-dependent control.
    const asset = res.body.controls.find((ct) => ct.id === 'ID.AM');
    assert.equal(asset.status, 'fail');
  });

  test('report generation produces HTML with real metrics', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const gen = await c.post('/api/v1/reports', {
      kind: 'soc_summary', periodStart: new Date(Date.now() - 86400_000).toISOString(), periodEnd: new Date().toISOString(),
    });
    assert.equal(gen.status, 201);
    const html = await c.get(`/api/v1/reports/${gen.body.id}/html`);
    assert.equal(html.status, 200);
    assert.ok(html.text.includes('SOC Summary'));
    assert.ok(html.text.includes('BECETTI'));
  });

  test('playbook dry-run executes without side effects', async () => {
    const owner = await registerOwner(app, { email: phone() });
    const c = client(app, owner.auth);
    const pb = await c.post('/api/v1/playbooks', {
      name: 'Dry run test', trigger: { kind: 'manual' },
      steps: [{ type: 'create_incident', params: { title: 'Should not persist', severity: 'low' } }],
      dryRun: true,
    });
    assert.equal(pb.status, 201);
    const run = await c.post(`/api/v1/playbooks/${pb.body.id}/run`, { trigger: {} });
    assert.equal(run.status, 201);
    assert.equal(run.body.status, 'succeeded');
    assert.equal(run.body.steps[0].dryRun, true);
    const incidents = await c.get('/api/v1/incidents');
    assert.equal(incidents.body.incidents.length, 0);
  });
});

describe('rate limiting', () => {
  test('repeated auth attempts are throttled with the production policy', async () => {
    const strict = await freshApp({ rateLimit: 'strict' });
    try {
      const seen = [];
      for (let i = 0; i < 25; i++) {
        const res = await strict.app.inject({
          method: 'POST', url: '/api/v1/auth/login',
          payload: { email: 'nobody@example.test', password: 'whatever-1234' },
        });
        seen.push(res.statusCode);
        if (res.statusCode === 429) {
          assert.ok(res.headers['retry-after'], '429 must advertise retry-after');
          break;
        }
      }
      assert.ok(seen.includes(429), `expected a 429, saw ${seen.join(',')}`);
      // The password/login bucket is stricter than general traffic: it must trip
      // before 25 attempts, and legitimate traffic on other routes stays open.
      assert.ok((await strict.app.inject({ method: 'GET', url: '/health' })).statusCode === 200);
    } finally {
      await strict.app.close();
      await strict.db.close();
    }
  });
});
