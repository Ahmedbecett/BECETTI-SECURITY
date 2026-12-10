/**
 * Multi-workspace (MSSP) tests.
 *
 * A consultant who can reach five customers must be able to move between them
 * without re-authenticating, and must never be able to reach a sixth. These tests
 * pin both halves — the convenience and the containment.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

let app, db, owner, secondTenantId;

before(async () => {
  ({ app, db } = await freshApp());
  owner = await registerOwner(app, { email: 'mssp@example.test' });
});

after(async () => {
  await app.close();
  await db.close();
});

/**
 * Give the owner a membership in a second tenant. Going through the invitation
 * flow would need a second email address; creating the membership directly keeps
 * the test focused on switching, not on invitations.
 */
async function addSecondWorkspace() {
  if (secondTenantId) return secondTenantId;
  const slug = `customer-${Math.random().toString(36).slice(2, 8)}`;
  const t = await db.query(
    `insert into tenants (slug, name, plan, max_devices, max_seats)
     values ($1, 'Second Customer', 'business', 100, 20) returning id`,
    [slug]
  );
  secondTenantId = t.rows[0].id;
  await db.query(
    `insert into memberships (tenant_id, user_id, role, status)
     values ($1, $2, 'analyst', 'active')`,
    [secondTenantId, owner.user.id]
  );
  return secondTenantId;
}

describe('listing workspaces', () => {
  test('a user with two memberships sees both, and knows which is current', async () => {
    const id = await addSecondWorkspace();
    const c = client(app, owner.auth);
    const res = await c.get('/api/v1/auth/workspaces');

    assert.equal(res.status, 200, JSON.stringify(res.body));
    const list = res.body.workspaces;
    assert.equal(list.length, 2);
    assert.equal(list.filter((w) => w.current).length, 1, 'exactly one workspace is current');
    assert.equal(list.find((w) => w.current).id, owner.tenantId);
    assert.ok(list.some((w) => w.id === id && w.role === 'analyst'));
  });

  test('the list never exposes secrets about a tenant', async () => {
    const c = client(app, owner.auth);
    const serialized = JSON.stringify((await c.get('/api/v1/auth/workspaces')).body);
    for (const forbidden of ['max_devices', 'settings', 'external_ref', 'password']) {
      assert.ok(!serialized.includes(forbidden), `response must not include ${forbidden}`);
    }
  });

  test('a suspended tenant does not appear', async () => {
    const id = await addSecondWorkspace();
    await db.query("update tenants set status = 'suspended' where id = $1", [id]);
    try {
      const c = client(app, owner.auth);
      const list = (await c.get('/api/v1/auth/workspaces')).body.workspaces;
      assert.ok(!list.some((w) => w.id === id), 'a suspended workspace must be hidden');
    } finally {
      await db.query("update tenants set status = 'active' where id = $1", [id]);
    }
  });

  test('workspace listing requires authentication', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/auth/workspaces' });
    assert.equal(res.statusCode, 401);
  });
});

describe('switching workspace', () => {
  test('a successful switch returns a token bound to the target tenant', async () => {
    const id = await addSecondWorkspace();
    const c = client(app, owner.auth);
    const res = await c.post(`/api/v1/auth/workspaces/${id}/switch`, {});

    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.tenant.id, id);
    assert.equal(res.body.tenant.role, 'analyst');
    assert.ok(res.body.accessToken);
    assert.ok(res.body.refreshToken);

    // The new token must actually resolve to the new tenant, with the new role.
    const me = await app.inject({
      method: 'GET', url: '/api/v1/auth/me',
      headers: { authorization: `Bearer ${res.body.accessToken}` },
    });
    assert.equal(me.statusCode, 200, me.body);
    assert.equal(me.json().currentTenant, id);
    assert.equal(me.json().role, 'analyst');
  });

  test('the switched role is enforced, not inherited', async () => {
    const id = await addSecondWorkspace();
    const c = client(app, owner.auth);
    const switched = await c.post(`/api/v1/auth/workspaces/${id}/switch`, {});
    const analyst = client(app, { authorization: `Bearer ${switched.body.accessToken}` });

    // Owner in the first workspace, analyst in the second: minting an enrolment
    // token needs devices:write, which an analyst does not have.
    const denied = await analyst.post('/api/v1/enrollment-tokens', {});
    assert.equal(denied.status, 403, 'the role from the new workspace must apply');
  });

  test('a user cannot switch into a tenant they do not belong to', async () => {
    const other = await db.query(
      `insert into tenants (slug, name, plan, max_devices, max_seats)
       values ($1, 'Someone Else', 'business', 100, 20) returning id`,
      [`stranger-${Math.random().toString(36).slice(2, 8)}`]
    );
    const strangerId = other.rows[0].id;

    const c = client(app, owner.auth);
    const res = await c.post(`/api/v1/auth/workspaces/${strangerId}/switch`, {});
    assert.equal(res.status, 403, 'must not be able to enter an unrelated tenant');
  });

  test('unknown and forbidden tenants are indistinguishable', async () => {
    const c = client(app, owner.auth);
    const unknown = await c.post(`/api/v1/auth/workspaces/${'00000000-0000-4000-8000-000000000000'}/switch`, {});

    const other = await db.query(
      `insert into tenants (slug, name, plan, max_devices, max_seats)
       values ($1, 'Hidden', 'business', 100, 20) returning id`,
      [`hidden-${Math.random().toString(36).slice(2, 8)}`]
    );
    const forbidden = await c.post(`/api/v1/auth/workspaces/${other.rows[0].id}/switch`, {});

    assert.equal(unknown.status, forbidden.status);
    assert.equal(unknown.body.error.message, forbidden.body.error.message);
  });

  test('a revoked membership cannot be carried in on an old token', async () => {
    const id = await addSecondWorkspace();

    // Give the owner a third workspace, switch into it, then revoke the access.
    const t = await db.query(
      `insert into tenants (slug, name, plan, max_devices, max_seats)
       values ($1, 'Revoked Co', 'business', 100, 20) returning id`,
      [`revoked-${Math.random().toString(36).slice(2, 8)}`]
    );
    const revokedTenant = t.rows[0].id;
    await db.query(
      `insert into memberships (tenant_id, user_id, role, status) values ($1, $2, 'admin', 'active')`,
      [revokedTenant, owner.user.id]
    );

    // Membership disappears between listing and switching.
    await db.query(
      "update memberships set status = 'suspended' where tenant_id = $1 and user_id = $2",
      [revokedTenant, owner.user.id]
    );

    const c = client(app, owner.auth);
    const res = await c.post(`/api/v1/auth/workspaces/${revokedTenant}/switch`, {});
    assert.equal(res.status, 403, 'a revoked membership must be refused at switch time');
  });

  test('switching to the current workspace is rejected clearly', async () => {
    const c = client(app, owner.auth);
    const res = await c.post(`/api/v1/auth/workspaces/${owner.tenantId}/switch`, {});
    assert.equal(res.status, 409);
    assert.match(res.body.error.message, /already working/i);
  });

  test('the switch revokes the old refresh token', async () => {
    const id = await addSecondWorkspace();
    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email: 'mssp@example.test', password: owner.password },
    });
    assert.equal(login.statusCode, 200, login.body);
    const session = login.json();

    const c = client(app, { authorization: `Bearer ${session.accessToken}` });
    const switched = await c.post(`/api/v1/auth/workspaces/${id}/switch`,
      { refreshToken: session.refreshToken });
    assert.equal(switched.status, 200, JSON.stringify(switched.body));

    // The old refresh token must no longer mint anything.
    const reuse = await app.inject({
      method: 'POST', url: '/api/v1/auth/refresh',
      payload: { refreshToken: session.refreshToken },
    });
    assert.equal(reuse.statusCode, 401, 'a rotated-out refresh token must be dead');
  });

  test('the switch is audited as a workspace change', async () => {
    const id = await addSecondWorkspace();
    const c = client(app, owner.auth);
    await c.post(`/api/v1/auth/workspaces/${id}/switch`, {});

    const row = await db.query(
      "select tenant_id, detail from audit_log where action = 'auth.workspace_switched' order by created_at desc limit 1"
    );
    assert.equal(row.rows.length, 1);
    assert.equal(row.rows[0].tenant_id, id, 'the event belongs to the tenant joined');
    assert.equal(row.rows[0].detail.to, id);
  });

  test('a malformed tenant id is a clean client error', async () => {
    const c = client(app, owner.auth);
    const res = await c.post('/api/v1/auth/workspaces/not-a-uuid/switch', {});
    assert.equal(res.status, 400);
  });
});
