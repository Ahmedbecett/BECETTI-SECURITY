/**
 * Feature tests for capabilities that exist in the schema and now have an API:
 * YARA rule management, email changes, and plan entitlements.
 *
 * These cover the paths a customer actually exercises on day one and that were
 * previously unreachable — a schema table with no route is a feature nobody can
 * buy.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';
import { checkYaraSource } from '../api/routes/intel.js';

let app, db, owner, c;

before(async () => {
  ({ app, db } = await freshApp());
  owner = await registerOwner(app, { email: 'features@example.test' });
  c = client(app, owner.auth);
});
after(async () => {
  await app.close();
  await db.close();
});

const GOOD_RULE = `rule becetti_test_marker {
  meta:
    author = "soc@example.test"
    description = "Detects the test marker string"
  strings:
    $m = "BECETTI_TEST_MARKER" ascii wide nocase
  condition:
    uint16(0) == 0x5A4D and $m
}`;

describe('YARA source validation', () => {
  test('accepts a well-formed rule', () => {
    const r = checkYaraSource(GOOD_RULE, 'becetti_test_marker');
    assert.equal(r.valid, true, r.error);
  });

  test('rejects a rule with no condition', () => {
    const r = checkYaraSource('rule x { strings: $a = "a" }', 'x');
    assert.equal(r.valid, false);
    assert.match(r.error, /condition/);
  });

  test('rejects unbalanced braces and unterminated strings', () => {
    assert.match(checkYaraSource('rule x { condition: true', 'x').error, /Unbalanced braces/);
    assert.match(checkYaraSource('rule x { condition: "open', 'x').error, /Unterminated string/);
  });

  test('rejects include/import, which are not supported', () => {
    assert.match(checkYaraSource('import "pe"\nrule x { condition: true }', 'x').error, /not supported/);
  });

  test('rejects a mismatched rule name and duplicate names', () => {
    assert.match(checkYaraSource('rule a { condition: true }', 'b').error, /do not include/);
    assert.match(checkYaraSource('rule a { condition: true }\nrule a { condition: true }', 'a').error, /Duplicate/);
  });

  test('rejects sections out of order', () => {
    const r = checkYaraSource('rule z { condition: true strings: $a = "p" }', 'z');
    assert.equal(r.valid, false);
    assert.match(r.error, /appears before/);
  });
});

describe('YARA rule API', () => {
  test('validate endpoint does not persist', async () => {
    const res = await c.post('/api/v1/intel/yara/validate', { name: 'becetti_test_marker', source: GOOD_RULE });
    assert.equal(res.status, 200);
    assert.equal(res.body.valid, true);
    const list = await c.get('/api/v1/intel/yara');
    assert.equal(list.status, 200);
    assert.equal(list.body.rules.length, 0);
  });

  test('create, list, fetch, disable and delete', async () => {
    const created = await c.post('/api/v1/intel/yara', {
      name: 'becetti_test_marker', source: GOOD_RULE,
      description: 'test marker', tags: ['test'], severity: 'high',
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    assert.equal(created.body.valid, true);
    assert.equal(created.body.rule.compile_status, 'valid');
    const id = created.body.rule.id;

    const list = await c.get('/api/v1/intel/yara');
    assert.equal(list.body.rules.length, 1);
    assert.equal(list.body.rules[0].name, 'becetti_test_marker');
    // The payload is not returned in the list view, only its size.
    assert.equal(list.body.rules[0].source, undefined);
    assert.ok(list.body.rules[0].source_bytes > 0);

    const one = await c.get(`/api/v1/intel/yara/${id}`);
    assert.equal(one.status, 200);
    assert.ok(one.body.rule.source.includes('BECETTI_TEST_MARKER'));

    const disabled = await c.patch(`/api/v1/intel/yara/${id}`, { enabled: false });
    assert.equal(disabled.status, 200);
    assert.equal(disabled.body.rule.enabled, false);

    const deleted = await c.delete(`/api/v1/intel/yara/${id}`);
    assert.equal(deleted.status, 200);
    assert.equal((await c.get(`/api/v1/intel/yara/${id}`)).status, 404);
  });

  test('an invalid rule is stored but never enabled', async () => {
    const created = await c.post('/api/v1/intel/yara', {
      name: 'broken_rule',
      source: 'rule broken_rule { strings: $a = "x" }',
      enabled: true,
    });
    assert.equal(created.status, 201);
    assert.equal(created.body.valid, false);
    assert.equal(created.body.rule.compile_status, 'invalid');
    assert.match(created.body.rule.compile_error, /condition/);

    const all = await c.get('/api/v1/intel/yara');
    const stored = all.body.rules.find((r) => r.name === 'broken_rule');
    assert.equal(stored.enabled, false, 'an invalid rule must not be enabled');

    // Enabling it explicitly is refused.
    const attempt = await c.patch(`/api/v1/intel/yara/${stored.id}`, { enabled: true });
    assert.equal(attempt.status, 400);
    assert.match(attempt.body.error.message, /validation/);
  });

  test('editing a rule creates a new version rather than overwriting', async () => {
    const v1 = await c.post('/api/v1/intel/yara', { name: 'versioned', source: GOOD_RULE.replace('becetti_test_marker', 'versioned') });
    assert.equal(v1.status, 201);
    const v2 = await c.post('/api/v1/intel/yara', { name: 'versioned', source: GOOD_RULE.replace('becetti_test_marker', 'versioned') + '\n// v2' });
    assert.equal(v2.status, 201);
    assert.equal(v2.body.rule.version, 2);
  });

  test('readers can list but not write', async () => {
    const invite = await c.post('/api/v1/invitations', { email: 'yara-viewer@example.test', role: 'viewer' });
    await app.inject({ method: 'POST', url: '/api/v1/invitations/accept', payload: { token: invite.body.token, password: 'Juniper-Lattice-Fern-04' } });
    const login = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email: 'yara-viewer@example.test', password: 'Juniper-Lattice-Fern-04' } });
    const viewer = client(app, { authorization: `Bearer ${login.json().accessToken}` });

    assert.equal((await viewer.get('/api/v1/intel/yara')).status, 200);
    const write = await viewer.post('/api/v1/intel/yara', { name: 'nope', source: GOOD_RULE.replace('becetti_test_marker', 'nope') });
    assert.equal(write.status, 403);
  });
});

describe('email change', () => {
  test('requires the current password', async () => {
    const res = await c.post('/api/v1/auth/email/change', {
      currentPassword: 'wrong-password-here', newEmail: 'changed@example.test',
    });
    assert.equal(res.status, 401);
  });

  test('changes the address, records it, and revokes other sessions', async () => {
    const fresh = await registerOwner(app, { email: 'emailchange@example.test' });
    const client2 = client(app, fresh.auth);

    const res = await client2.post('/api/v1/auth/email/change', {
      currentPassword: fresh.password, newEmail: 'emailchange-new@example.test',
    });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.email, 'emailchange-new@example.test');

    // The old address no longer logs in; the new one does.
    const oldLogin = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email: 'emailchange@example.test', password: fresh.password } });
    assert.equal(oldLogin.statusCode, 401);
    const newLogin = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email: 'emailchange-new@example.test', password: fresh.password } });
    assert.equal(newLogin.statusCode, 200);

    const history = await db.query(
      'select old_email, new_email from email_changes where user_id = $1',
      [fresh.user.id]
    );
    assert.equal(history.rows.length, 1);
    assert.equal(history.rows[0].old_email, 'emailchange@example.test');
    assert.equal(history.rows[0].new_email, 'emailchange-new@example.test');

    const events = await db.query(
      "select 1 from audit_log where tenant_id = $1 and action = 'auth.email_changed'",
      [fresh.tenantId]
    );
    assert.equal(events.rows.length, 1, 'email change must be audited');

    // The pre-change refresh token must no longer work.
    const refresh = await app.inject({ method: 'POST', url: '/api/v1/auth/refresh', payload: { refreshToken: fresh.refreshToken } });
    assert.equal(refresh.statusCode, 401);
  });

  test('refuses an address already in use', async () => {
    const a = await registerOwner(app, { email: 'taken-a@example.test' });
    const ca = client(app, a.auth);
    const res = await ca.post('/api/v1/auth/email/change', {
      currentPassword: a.password, newEmail: owner.email,
    });
    assert.equal(res.status, 409);
  });

  test('refuses a no-op change', async () => {
    const a = await registerOwner(app, { email: 'same@example.test' });
    const ca = client(app, a.auth);
    const res = await ca.post('/api/v1/auth/email/change', {
      currentPassword: a.password, newEmail: 'same@example.test',
    });
    assert.equal(res.status, 400);
  });
});

describe('plan entitlements', () => {
  test('reports limits with live usage', async () => {
    const res = await c.get('/api/v1/entitlements');
    assert.equal(res.status, 200);
    assert.equal(res.body.plan, 'free');
    assert.ok(res.body.limits.seats.limit >= 10, 'trial must allow a real team');
    assert.ok(res.body.limits.seats.used >= 1);
    assert.equal(res.body.limits.seats.used + res.body.limits.seats.remaining, res.body.limits.seats.limit);
    assert.ok(res.body.features.detections);
  });

  test('a full trial team can be assembled, then the limit holds (regression)', async () => {
    // The original default of 5 seats made it impossible to staff owner +
    // analyst + responder + auditor without hitting a paywall mid-evaluation.
    // Uses its own tenant so earlier tests cannot consume seats.
    const tenant = await registerOwner(app, { email: 'seat-plan@example.test' });
    const tc = client(app, tenant.auth);

    const ent = await tc.get('/api/v1/entitlements');
    const limit = ent.body.limits.seats.limit;
    assert.ok(limit >= 10, `trial must seat a real SOC team, got ${limit}`);
    const startUsed = ent.body.limits.seats.used;
    assert.equal(startUsed, 1, 'a fresh tenant has exactly one seat used');

    let invited = 0;
    for (let i = 0; i < limit; i++) {
      const res = await tc.post('/api/v1/invitations', { email: `seat-${i}@example.test`, role: 'analyst' });
      if (res.status === 409) {
        assert.match(res.body.error.message, /Seat limit/);
        assert.equal(res.body.error.details.limit, limit);
        break;
      }
      assert.equal(res.status, 200, `invite ${i} failed: ${JSON.stringify(res.body)}`);
      invited += 1;
    }
    assert.equal(invited, limit - startUsed, 'pending invitations must consume seats');

    // Pending invitations are counted, so the plan cannot be exceeded.
    const after = await tc.get('/api/v1/entitlements');
    assert.equal(after.body.limits.seats.remaining, 0);
  });

  test('plan catalogue is available and ordered', async () => {
    const res = await c.get('/api/v1/plans');
    assert.equal(res.status, 200);
    assert.equal(res.body.plans.length, 4);
    assert.deepEqual(res.body.plans.map((p) => p.plan), ['free', 'starter', 'business', 'enterprise']);
    const enterprise = res.body.plans.find((p) => p.plan === 'enterprise');
    assert.ok(enterprise.features.includes('sso'));
    assert.ok(enterprise.max_seats > res.body.plans[0].max_seats);
  });
});
