/**
 * Background worker tests.
 *
 * Workers run unattended, so their failure mode is silence: a broken query logs
 * once and the queue quietly stops draining. These tests drive each worker
 * against a real database and assert on observable state.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';
import { runRetention } from '../api/services/retention-service.js';
import { evaluateFramework, FRAMEWORKS } from '../api/services/compliance-service.js';
import { runSlaSweep } from '../api/workers/sla-worker.js';

import { SEVERITY_RANK, atLeast, maxSeverity } from '../api/services/severity.js';

let app, db, config;

/** telemetry_events.device_id is NOT NULL, so fixtures need a real device. */
async function makeDevice(owner) {
  const res = await app.inject({
    method: 'POST', url: '/api/v1/devices/enroll',
    headers: owner.auth,
    payload: { deviceKey: `wk-${Math.random().toString(36).slice(2, 12)}`, hostname: 'W-1', platform: 'windows' },
  });
  assert.equal(res.statusCode, 201, res.body);
  return res.json().device.id;
}

before(async () => {
  ({ app, db, config } = await freshApp());
});
after(async () => {
  await app.close();
  await db.close();
});

describe('retention', () => {
  test('deletes expired telemetry, keeps fresh, reports counts', async () => {
    const owner = await registerOwner(app, { email: 'retention@example.test' });
    const tenantId = owner.tenantId;

    const deviceId = await makeDevice(owner);
    await db.query(
      `insert into telemetry_events (tenant_id, device_id, event_uid, event_type, severity, occurred_at, data)
       values ($1, $2, 'old-1', 'process.start', 'low', now() - interval '400 days', '{}'::jsonb),
              ($1, $2, 'new-1', 'process.start', 'low', now(), '{}'::jsonb)`,
      [tenantId, deviceId]
    );

    const deleted = await runRetention(db, { tenantId, config });
    assert.equal(typeof deleted.deleted, 'object');
    assert.ok(deleted.deleted.telemetryEvents >= 1, JSON.stringify(deleted));

    const left = await db.query(
      "select event_uid from telemetry_events where tenant_id = $1 order by event_uid",
      [tenantId]
    );
    assert.deepEqual(left.rows.map((r) => r.event_uid), ['new-1']);
  });

  test('never deletes telemetry inside the minimum window', async () => {
    const owner = await registerOwner(app, { email: 'retention2@example.test' });
    const deviceId = await makeDevice(owner);
    await db.query(
      `insert into telemetry_events (tenant_id, device_id, event_uid, event_type, severity, occurred_at, data)
       values ($1, $2, 'recent-1', 'process.start', 'low', now() - interval '5 days', '{}'::jsonb)`,
      [owner.tenantId, deviceId]
    );
    await runRetention(db, { tenantId: owner.tenantId, config });
    const still = await db.query(
      "select 1 from telemetry_events where tenant_id = $1 and event_uid = 'recent-1'",
      [owner.tenantId]
    );
    assert.equal(still.rows.length, 1);
  });

  test('expired delivered webhook receipts are pruned', async () => {
    const owner = await registerOwner(app, { email: 'retention3@example.test' });
    const hook = await db.query(
      `insert into webhooks (tenant_id, name, url, secret_hash, secret_enc, events, enabled)
       values ($1, 'test', 'https://example.test/hook', 'hash', 'enc', array['incident.created'], true)
       returning id`,
      [owner.tenantId]
    );
    await db.query(
      `insert into webhook_deliveries (tenant_id, webhook_id, event, status, created_at)
       values ($1, $2, 'incident.created', 'delivered', now() - interval '90 days')`,
      [owner.tenantId, hook.rows[0].id]
    );
    const deleted = await runRetention(db, { tenantId: owner.tenantId, config });
    assert.equal(deleted.deleted.webhookDeliveries, 1);
  });
});

describe('compliance evidence', () => {
  test('every framework evaluates to a bounded score with all controls', async () => {
    const owner = await registerOwner(app, { email: 'comply@example.test' });
    const c = client(app, owner.auth);
    await c.post('/api/v1/devices/enroll', { deviceKey: 'comply-key-1234', hostname: 'C1', platform: 'windows' });

    for (const name of Object.keys(FRAMEWORKS)) {
      const result = await evaluateFramework(db, owner.tenantId, name);
      assert.ok(result.controls.length >= 8, `${name} has too few controls`);
      assert.equal(
        result.controls.every((x) => ['pass', 'partial', 'fail'].includes(x.status)),
        true,
        `${name} produced an unknown control status`
      );
      assert.ok(result.score >= 0 && result.score <= 100, `${name} score out of range: ${result.score}`);
    }
  });

  test('a device present moves at least one control off "fail"', async () => {
    const owner = await registerOwner(app, { email: 'comply2@example.test' });
    const c = client(app, owner.auth);
    const before = await evaluateFramework(db, owner.tenantId, 'NIST CSF 2.0');
    await c.post('/api/v1/devices/enroll', { deviceKey: 'comply-key-5678', hostname: 'C2', platform: 'windows' });
    const after = await evaluateFramework(db, owner.tenantId, 'NIST CSF 2.0');
    assert.ok(after.score >= before.score, 'evidence should not regress when controls are satisfied');
    const asset = after.controls.find((x) => x.id === 'ID.AM');
    assert.notEqual(asset.status, 'fail');
  });
});

describe('severity helpers', () => {
  test('ranks and compares severities', () => {
    assert.equal(SEVERITY_RANK.critical > SEVERITY_RANK.low, true);
    assert.equal(atLeast('critical', 'high'), true);
    assert.equal(atLeast('low', 'high'), false);
    assert.equal(maxSeverity(['low', 'critical', 'medium']), 'critical');
    assert.equal(maxSeverity([]), 'info');
  });
});

describe('SLA sweep', () => {
  test('flags an overdue incident once and never re-flags it', async () => {
    const owner = await registerOwner(app, { email: 'sla@example.test' });
    const tenantId = owner.tenantId;

    const ins = await db.query(
      `insert into incidents (tenant_id, number, title, severity, status, sla_resolve_due)
       values ($1, 9001, 'late', 'critical', 'open', now() - interval '2 days'),
              ($1, 9002, 'fresh', 'low', 'open', now() + interval '5 days')
       returning id, title`,
      [tenantId]
    );
    const lateId = ins.rows.find((r) => r.title === 'late').id;

    const first = await runSlaSweep({ db });
    assert.ok(first.processed >= 1);

    const events = await db.query(
      "select 1 from incident_events where incident_id = $1 and kind = 'sla_breached'",
      [lateId]
    );
    assert.equal(events.rows.length, 1);

    // Second sweep must not duplicate the breach event.
    await runSlaSweep({ db });
    const again = await db.query(
      "select count(*)::int n from incident_events where incident_id = $1 and kind = 'sla_breached'",
      [lateId]
    );
    assert.equal(again.rows[0].n, 1, 'SLA breach must be idempotent');
  });
});
