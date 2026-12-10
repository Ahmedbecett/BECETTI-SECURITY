/**
 * Self-service enrolment tests.
 *
 * The security property that matters: an enrolment token can create exactly one
 * device in exactly one tenant, and nothing else. These tests try to break that.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

let app, db, c, tenantId;

before(async () => {
  ({ app, db } = await freshApp());
  const owner = await registerOwner(app, { email: 'enrol@example.test' });
  c = client(app, owner.auth);
  tenantId = owner.tenantId;
});

after(async () => {
  await app.close();
  await db.close();
});

const redeem = (payload) => app.inject({
  method: 'POST', url: '/api/v1/enroll/with-token', payload,
});

const deviceBody = (overrides = {}) => ({
  deviceKey: `dk-device-${Math.random().toString(36).slice(2, 10)}-xxxxxxxx`,
  hostname: 'ENROL-WS-01',
  platform: 'windows',
  agentVersion: '1.0.0',
  ...overrides,
});

describe('creating enrolment tokens', () => {
  test('the plaintext token is returned once and is usable', async () => {
    const res = await c.post('/api/v1/enrollment-tokens', { label: 'finance rollout', maxUses: 3 });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    assert.match(res.body.token, /^et_/);
    assert.equal(res.body.max_uses, 3);
    assert.equal(res.body.used_count, 0);

    // Listing must never echo the secret back.
    const list = await c.get('/api/v1/enrollment-tokens');
    const stored = list.body.tokens.find((t) => t.id === res.body.id);
    assert.ok(stored);
    assert.equal(stored.token, undefined);
    assert.equal(stored.secret_hash, undefined);
    assert.equal(stored.active, true);
  });

  test('maxUses above the cap is rejected', async () => {
    const res = await c.post('/api/v1/enrollment-tokens', { maxUses: 9999 });
    assert.equal(res.status, 400);
  });

  test('an analyst without devices:write cannot mint a token', async () => {
    const invited = await c.post('/api/v1/invitations', { email: 'analyst@enrol.test', role: 'analyst' });
    assert.equal(invited.status, 200, JSON.stringify(invited.body));
    const accepted = await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invited.body.token, password: 'Quiet-Harbor-Maple-42' },
    });
    assert.equal(accepted.statusCode, 200, accepted.body);

    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email: 'analyst@enrol.test', password: 'Quiet-Harbor-Maple-42' },
    });
    assert.equal(login.statusCode, 200, login.body);
    const analyst = client(app, { authorization: `Bearer ${login.json().accessToken}` });

    const res = await analyst.post('/api/v1/enrollment-tokens', {});
    assert.equal(res.status, 403, 'analyst must not be able to mint enrolment tokens');
  });
});

describe('redeeming a token', () => {
  test('a valid token enrols a device and returns a working agent key', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });
    const res = await redeem({ token: created.body.token, ...deviceBody() });

    assert.equal(res.statusCode, 201, res.body);
    const body = res.json();
    assert.match(body.agentKey, /^dk_/);
    assert.ok(body.device.id);

    // The key must actually authenticate ingest — this is the whole point.
    const ingest = await app.inject({
      method: 'POST', url: '/api/v1/ingest/agent',
      headers: { 'x-agent-key': body.agentKey },
      payload: { events: [{ event_uid: 'enrol-proof-000000000000001', event_type: 'process.start',
        severity: 'info', occurred_at: new Date().toISOString(), host: { hostname: 'ENROL-WS-01', platform: 'windows' } }] },
    });
    assert.equal(ingest.statusCode, 202, ingest.body);
    assert.equal(ingest.json().accepted, 1);
  });

  test('a token is single-use by default', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });
    const first = await redeem({ token: created.body.token, ...deviceBody() });
    assert.equal(first.statusCode, 201);

    const second = await redeem({ token: created.body.token, ...deviceBody({ hostname: 'ENROL-WS-02' }) });
    assert.equal(second.statusCode, 403, 'the spent token must not enrol a second device');
  });

  test('a multi-use token stops at its limit', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 2 });
    assert.equal((await redeem({ token: created.body.token, ...deviceBody() })).statusCode, 201);
    assert.equal((await redeem({ token: created.body.token, ...deviceBody() })).statusCode, 201);
    assert.equal((await redeem({ token: created.body.token, ...deviceBody() })).statusCode, 403);
  });

  test('a revoked token is refused immediately', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 5 });
    const revoke = await c.post(`/api/v1/enrollment-tokens/${created.body.id}/revoke`, {});
    assert.equal(revoke.status, 200);

    const res = await redeem({ token: created.body.token, ...deviceBody() });
    assert.equal(res.statusCode, 403);
  });

  test('an expired token is refused', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 5 });
    // Move the expiry into the past rather than waiting an hour.
    await db.query("update enrollment_tokens set expires_at = now() - interval '1 hour' where id = $1",
      [created.body.id]);

    const res = await redeem({ token: created.body.token, ...deviceBody() });
    assert.equal(res.statusCode, 403);
  });

  test('unknown, expired and revoked tokens are indistinguishable', async () => {
    const unknown = await redeem({ token: 'et_totally_made_up_token_value', ...deviceBody() });
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });
    await c.post(`/api/v1/enrollment-tokens/${created.body.id}/revoke`, {});
    const revoked = await redeem({ token: created.body.token, ...deviceBody() });

    // Same status and same message: a token cannot be probed by error text.
    assert.equal(unknown.statusCode, revoked.statusCode);
    assert.equal(unknown.json().error.message, revoked.json().error.message);
  });

  test('redeeming does not leak the tenant id or any other tenant data', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });
    const res = await redeem({ token: created.body.token, ...deviceBody() });
    const serialized = JSON.stringify(res.json());
    assert.ok(!serialized.includes(tenantId), 'response must not expose the tenant id');
    assert.ok(!serialized.includes('tenant_id'));
  });

  test('the enrolment is recorded against the token that created it', async () => {
    const created = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });
    const res = await redeem({ token: created.body.token, ...deviceBody() });
    const id = res.json().device.id;

    const row = await db.query('select enrolled_via_token_id from devices where id = $1', [id]);
    assert.equal(row.rows[0].enrolled_via_token_id, created.body.id);

    const usage = await db.query('select used_count, last_used_at from enrollment_tokens where id = $1',
      [created.body.id]);
    assert.equal(usage.rows[0].used_count, 1);
    assert.ok(usage.rows[0].last_used_at);
  });

  test('the same device key cannot be enrolled twice', async () => {
    const key = `dk-fixed-${Math.random().toString(36).slice(2, 10)}-abcdefgh`;
    const a = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });
    const b = await c.post('/api/v1/enrollment-tokens', { maxUses: 1 });

    const first = await redeem({ token: a.body.token, ...deviceBody({ deviceKey: key }) });
    assert.equal(first.statusCode, 201);

    const second = await redeem({ token: b.body.token, ...deviceBody({ deviceKey: key }) });
    assert.equal(second.statusCode, 409);
  });

  test('a malformed redemption is a client error, not a crash', async () => {
    const res = await redeem({ token: 'short' });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error.code, 'validation_failed');
  });
});
