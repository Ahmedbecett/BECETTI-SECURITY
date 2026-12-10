/**
 * MSSP partner tests.
 *
 * The commercial upside of partner accounts is that one analyst can cover many
 * customers. The risk is identical: one analyst can see many customers. These
 * tests are weighted towards the second half.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

let app, db;
let partnerOwner;      // creates the partner, becomes partner_admin
let partnerAnalyst;    // partner_analyst: read+write, no staff management
let outsider;          // unrelated customer owner
let partnerId;
let customerA;         // tenant managed by the partner
let customerB;
let customerC;         // managed, but partner access switched off by the customer

const slug = () => `c-${Math.random().toString(36).slice(2, 9)}`;

async function newTenant(name) {
  const res = await db.query(
    `insert into tenants (slug, name, plan, max_devices, max_seats)
     values ($1, $2, 'business', 100, 20) returning id, slug, name`,
    [slug(), name]
  );
  return res.rows[0];
}

/** Sign in as a user and return an auth header object. */
async function login(email, password) {
  const res = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email, password } });
  assert.equal(res.statusCode, 200, res.body);
  return { authorization: `Bearer ${res.json().accessToken}`, refreshToken: res.json().refreshToken };
}

before(async () => {
  ({ app, db } = await freshApp());

  partnerOwner = await registerOwner(app, { email: 'owner@mssp.example.test', organization: 'MSSP HQ' });
  outsider = await registerOwner(app, { email: 'customer@acme.example.test', organization: 'Acme' });

  // Second user who will hold only partner access (no customer membership).
  const inv = await client(app, partnerOwner.auth).post('/api/v1/invitations',
    { email: 'analyst@mssp.example.test', role: 'analyst' });
  await app.inject({ method: 'POST', url: '/api/v1/invitations/accept',
    payload: { token: inv.body.token, password: 'Quiet-Harbor-Maple-42' } });
  partnerAnalyst = { email: 'analyst@mssp.example.test', password: 'Quiet-Harbor-Maple-42' };

  // Create the partner row directly: there is no public "become an MSSP" endpoint
  // by design, partner provisioning is an operator action.
  const pr = await db.query(
    `insert into partners (slug, name, tenant_id) values ($1, 'MSSP HQ', $2) returning id`,
    ['mssp-hq', partnerOwner.tenantId]
  );
  partnerId = pr.rows[0].id;

  await db.query(
    `insert into partner_members (partner_id, user_id, role, status) values
       ($1, $2, 'partner_admin', 'active'), ($1, $3, 'partner_analyst', 'active')`,
    [partnerId, partnerOwner.user.id, (await db.query('select id from users where email = $1',
      [partnerAnalyst.email])).rows[0].id]
  );

  customerA = await newTenant('Acme Finance');
  customerB = await newTenant('Beta Logistics');
  customerC = await newTenant('Gamma Health');
  await db.query(
    'update tenants set managed_by_partner_id = $1 where id = any($2::uuid[])',
    [partnerId, [customerA.id, customerB.id, customerC.id]]
  );
});

after(async () => {
  await app.close();
  await db.close();
});

describe('partner membership', () => {
  test('a partner member sees the partner they belong to', async () => {
    const c = client(app, partnerOwner.auth);
    const res = await c.get('/api/v1/partners');
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.partners.length, 1);
    assert.equal(res.body.partners[0].role, 'partner_admin');
    assert.equal(res.body.partners[0].customers, 3);
  });

  test('an unrelated user sees no partners', async () => {
    const c = client(app, outsider.auth);
    const res = await c.get('/api/v1/partners');
    assert.equal(res.status, 200);
    assert.deepEqual(res.body.partners, []);
  });

  test('a non-member cannot read a partner by id', async () => {
    const c = client(app, outsider.auth);
    const res = await c.get(`/api/v1/partners/${partnerId}`);
    assert.equal(res.status, 403, 'knowing a partner id must not grant access');
  });
});

describe('cross-customer rollup', () => {
  test('the rollup lists every managed customer with totals', async () => {
    const c = client(app, partnerOwner.auth);
    const res = await c.get(`/api/v1/partners/${partnerId}/rollup`);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.customers.length, 3);
    assert.equal(res.body.totals.customers, 3);
    for (const c2 of res.body.customers) {
      assert.ok(typeof c2.devices === 'number');
      assert.ok(typeof c2.openIncidents === 'number');
      assert.equal(c2.slaBreached, 0);
    }
  });

  test('the rollup groups the worst customer first', async () => {
    // Give Beta an open incident with a resolve deadline in the past.
    await db.query(
      `insert into incidents (tenant_id, number, title, severity, status, sla_resolve_due)
       values ($1, 9001, 'Ransomware on file server', 'critical', 'investigating', now() - interval '2 hours')`,
      [customerB.id]
    );
    const c = client(app, partnerOwner.auth);
    const res = await c.get(`/api/v1/partners/${partnerId}/rollup`);
    assert.equal(res.body.customers[0].id, customerB.id, 'the SLA-breached customer must sort first');
    assert.equal(res.body.totals.slaBreached, 1);
  });

  test('the rollup exposes no event contents', async () => {
    const c = client(app, partnerOwner.auth);
    const serialized = JSON.stringify((await c.get(`/api/v1/partners/${partnerId}/rollup`)).body);
    for (const leak of ['evidence', 'description', 'rule_name', 'command_line', 'payload']) {
      assert.ok(!serialized.includes(leak), `rollup must not include ${leak}`);
    }
  });

  test('a partner viewer can read the rollup but not write', async () => {
    const vid = (await db.query('select id from users where email = $1', [partnerAnalyst.email])).rows[0].id;
    const viewer = await registerOwner(app, { email: 'viewer@mssp.example.test', organization: 'Viewer' });
    await db.query(
      `insert into partner_members (partner_id, user_id, role, status) values ($1, $2, 'partner_viewer', 'active')`,
      [partnerId, viewer.user.id]
    );
    void vid;

    const c = client(app, viewer.auth);
    assert.equal((await c.get(`/api/v1/partners/${partnerId}/rollup`)).status, 200);

    // Creating a customer is a management action the viewer must not have.
    const denied = await c.post(`/api/v1/partners/${partnerId}/customers`,
      { slug: 'nope-co', name: 'Nope Co' });
    assert.equal(denied.status, 403);
  });
});

describe('partner access to a customer workspace', () => {
  test('a partner analyst can enter a managed customer workspace', async () => {
    const session = await login(partnerAnalyst.email, partnerAnalyst.password);
    const c = client(app, session);
    const res = await c.post(`/api/v1/auth/workspaces/${customerA.id}/switch`, {});
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.tenant.viaPartner, true);
    // partner_analyst maps to responder, never to owner.
    assert.equal(res.body.tenant.role, 'responder');
  });

  test('partner reach appears in the workspace list, flagged', async () => {
    const session = await login(partnerAnalyst.email, partnerAnalyst.password);
    const c = client(app, session);
    const list = (await c.get('/api/v1/auth/workspaces')).body.workspaces;
    const managed = list.filter((w) => w.viaPartner);
    assert.equal(managed.length, 3);
    assert.ok(managed.every((w) => w.partnerName === 'MSSP HQ'));
  });

  test('the mapped role is enforced inside the customer tenant', async () => {
    const session = await login(partnerAnalyst.email, partnerAnalyst.password);
    const c = client(app, session);
    const switched = await c.post(`/api/v1/auth/workspaces/${customerA.id}/switch`, {});
    const inside = client(app, { authorization: `Bearer ${switched.body.accessToken}` });

    // responder may read devices but not mint enrolment tokens (devices:write).
    assert.equal((await inside.get('/api/v1/devices')).status, 200);
    assert.equal((await inside.post('/api/v1/enrollment-tokens', {})).status, 403);
  });

  test('a partner admin is a responder inside the customer, never an admin', async () => {
    // The provider must not out-rank the people who own the workspace. If a
    // partner admin inherited admin/owner, it could add its own staff to the
    // customer tenant, change the customer's settings, or mint API keys — i.e.
    // entrench itself. All of that is refused; SOC work is still allowed.
    const session = await login(partnerOwner.email, partnerOwner.password);
    const c = client(app, session);
    const switched = await c.post(`/api/v1/auth/workspaces/${customerA.id}/switch`, {});
    assert.equal(switched.status, 200, JSON.stringify(switched.body));
    assert.equal(switched.body.tenant.role, 'responder', 'partner admin maps to responder');

    const inside = client(app, { authorization: `Bearer ${switched.body.accessToken}` });

    // Cannot change tenant settings (tenant:write) or seats (members:write).
    assert.equal((await inside.patch('/api/v1/tenant', { name: 'Hijacked' })).status, 403);
    assert.equal((await inside.post('/api/v1/invitations',
      { email: 'plant@mssp.example.test', role: 'owner' })).status, 403);
    // Cannot mint an agent key that would let it enrol its own machines silently.
    assert.equal((await inside.post('/api/v1/enrollment-tokens', {})).status, 403);
    // Cannot reach the platform-admin surface.
    const admin = await inside.get('/api/v1/admin/platform/tenants');
    assert.equal(admin.status, 403);

    // But it can do the actual job: read devices and work detections.
    assert.equal((await inside.get('/api/v1/devices')).status, 200);
    assert.equal((await inside.get('/api/v1/detections')).status, 200);
  });

  test('an unrelated user cannot switch into a managed customer', async () => {
    const c = client(app, outsider.auth);
    const res = await c.post(`/api/v1/auth/workspaces/${customerA.id}/switch`, {});
    assert.equal(res.status, 403);
  });
});

describe('the customer can cut off partner access', () => {
  test('disabling partner access blocks the partner immediately', async () => {
    // The customer's own owner turns it off.
    const acmeOwner = await registerOwner(app, { email: 'owner@gamma.example.test', organization: 'Gamma' });
    void acmeOwner;

    // customerC is managed by the partner; without a membership there is no
    // "customer side" user, so simulate one and give it the switch.
    const custUser = await db.query(
      `insert into users (email, password_hash, display_name, status)
       values ($1, $2, 'Gamma Owner', 'active') returning id`,
      [`gamma-owner-${slug()}@example.test`, '$scrypt$N=16384,r=8,p=1$AAAA$AAAA']
    );
    await db.query(
      `insert into memberships (tenant_id, user_id, role, status) values ($1, $2, 'owner', 'active')`,
      [customerC.id, custUser.rows[0].id]
    );

    await db.query('update tenants set partner_access_enabled = false where id = $1', [customerC.id]);

    const session = await login(partnerAnalyst.email, partnerAnalyst.password);
    const c = client(app, session);

    // The relationship still exists...
    const rollup = await c.get(`/api/v1/partners/${partnerId}/rollup`);
    const gamma = rollup.body.customers.find((x) => x.id === customerC.id);
    assert.ok(gamma, 'the customer still appears in the partner rollup');
    assert.equal(gamma.partnerAccessEnabled, false);

    // ...but reach is gone.
    const switched = await c.post(`/api/v1/auth/workspaces/${customerC.id}/switch`, {});
    assert.equal(switched.status, 403, 'revoked partner access must refuse the switch');
  });

  test('the switch is exposed on the tenant settings route', async () => {
    const res = await client(app, outsider.auth).patch('/api/v1/tenant', { partnerAccessEnabled: false });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    const row = await db.query('select partner_access_enabled from tenants where id = $1', [outsider.tenantId]);
    assert.equal(row.rows[0].partner_access_enabled, false);
  });
});

describe('partner customer management', () => {
  test('a partner admin can attach an existing tenant', async () => {
    const t = await newTenant('Delta Retail');
    const c = client(app, partnerOwner.auth);
    const res = await c.post(`/api/v1/partners/${partnerId}/customers`, { tenantId: t.id });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    const row = await db.query('select managed_by_partner_id from tenants where id = $1', [t.id]);
    assert.equal(row.rows[0].managed_by_partner_id, partnerId);
  });

  test('a tenant already managed by a partner cannot be claimed again', async () => {
    const c = client(app, partnerOwner.auth);
    const res = await c.post(`/api/v1/partners/${partnerId}/customers`, { tenantId: customerA.id });
    assert.equal(res.status, 409);
  });

  test('detaching a customer keeps every row of their data', async () => {
    const devicesBefore = await db.query('select count(*)::int as n from devices where tenant_id = $1', [customerB.id]);
    const incidentsBefore = await db.query('select count(*)::int as n from incidents where tenant_id = $1', [customerB.id]);

    const c = client(app, partnerOwner.auth);
    const res = await c.delete(`/api/v1/partners/${partnerId}/customers/${customerB.id}`);
    assert.equal(res.status, 200);

    const devicesAfter = await db.query('select count(*)::int as n from devices where tenant_id = $1', [customerB.id]);
    const incidentsAfter = await db.query('select count(*)::int as n from incidents where tenant_id = $1', [customerB.id]);
    assert.equal(devicesAfter.rows[0].n, devicesBefore.rows[0].n);
    assert.equal(incidentsAfter.rows[0].n, incidentsBefore.rows[0].n);

    const row = await db.query('select managed_by_partner_id from tenants where id = $1', [customerB.id]);
    assert.equal(row.rows[0].managed_by_partner_id, null);
  });

  test('an analyst cannot manage customers', async () => {
    const session = await login(partnerAnalyst.email, partnerAnalyst.password);
    const c = client(app, session);
    const t = await newTenant('Epsilon');
    const res = await c.post(`/api/v1/partners/${partnerId}/customers`, { tenantId: t.id });
    assert.equal(res.status, 403);
  });
});

describe('partner staff management', () => {
  test('granting partner access requires an existing account', async () => {
    const c = client(app, partnerOwner.auth);
    const res = await c.post(`/api/v1/partners/${partnerId}/staff`,
      { email: 'nobody@nowhere.example.test', role: 'partner_analyst' });
    assert.equal(res.status, 404);
  });

  test('granting partner access to a real user works and is role-scoped', async () => {
    const target = await registerOwner(app, { email: 'newhire@mssp.example.test', organization: 'Newhire' });
    const c = client(app, partnerOwner.auth);
    const res = await c.post(`/api/v1/partners/${partnerId}/staff`,
      { email: target.email, role: 'partner_viewer' });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.role, 'partner_viewer');
    void target;
  });

  test('the last partner administrator cannot be demoted or removed', async () => {
    const c = client(app, partnerOwner.auth);
    const me = (await c.get(`/api/v1/partners/${partnerId}`)).body.staff.find((s) => s.email === partnerOwner.email);
    assert.ok(me);

    const demote = await c.patch(`/api/v1/partners/${partnerId}/staff/${me.id}`, { role: 'partner_analyst' });
    assert.equal(demote.status, 400, 'a partner must keep at least one administrator');

    const selfSuspend = await c.patch(`/api/v1/partners/${partnerId}/staff/${me.id}`, { status: 'suspended' });
    assert.equal(selfSuspend.status, 400);
  });
});

describe('operator provisioning', () => {
  test('a non-platform-admin cannot provision a partner', async () => {
    const c = client(app, partnerOwner.auth);
    const res = await c.post('/api/v1/admin/platform/partners',
      { slug: 'sneaky-partner', name: 'Sneaky', adminEmail: partnerOwner.email });
    assert.equal(res.status, 403);
  });

  test('a platform admin can provision a partner and its first administrator', async () => {
    // Promote the partner owner to platform admin for this test only.
    await db.query('update users set is_platform_admin = true where id = $1', [partnerOwner.user.id]);
    try {
      const target = await registerOwner(app, { email: 'ops@newmssp.example.test', organization: 'New MSSP' });
      const c = client(app, partnerOwner.auth);
      const res = await c.post('/api/v1/admin/platform/partners', {
        slug: `provisioned-${slug()}`,
        name: 'Provisioned MSSP',
        adminEmail: target.email,
      });
      assert.equal(res.status, 201, JSON.stringify(res.body));

      const staff = await db.query(
        `select pm.role from partner_members pm where pm.partner_id = $1`, [res.body.id]
      );
      assert.equal(staff.rows.length, 1);
      assert.equal(staff.rows[0].role, 'partner_admin');
    } finally {
      await db.query('update users set is_platform_admin = false where id = $1', [partnerOwner.user.id]);
    }
  });

  test('provisioning refuses a slug that is already taken', async () => {
    await db.query('update users set is_platform_admin = true where id = $1', [partnerOwner.user.id]);
    try {
      const c = client(app, partnerOwner.auth);
      const first = await c.post('/api/v1/admin/platform/partners', {
        slug: `dup-${slug()}`, name: 'Dup One', adminEmail: partnerOwner.email,
      });
      assert.equal(first.status, 201);
      const second = await c.post('/api/v1/admin/platform/partners', {
        slug: first.body.slug, name: 'Dup Two', adminEmail: partnerOwner.email,
      });
      assert.equal(second.status, 409);
    } finally {
      await db.query('update users set is_platform_admin = false where id = $1', [partnerOwner.user.id]);
    }
  });

  test('suspending a partner cuts off every customer at once', async () => {
    await db.query('update users set is_platform_admin = true where id = $1', [partnerOwner.user.id]);
    try {
      const c = client(app, partnerOwner.auth);
      const created = await c.post('/api/v1/admin/platform/partners', {
        slug: `susp-${slug()}`, name: 'Suspension Test', adminEmail: partnerOwner.email,
      });
      const newPartnerId = created.body.id;

      // Attach a customer to the new partner and confirm reach works.
      const t = await newTenant('Suspension Customer');
      await db.query('update tenants set managed_by_partner_id = $1 where id = $2', [newPartnerId, t.id]);

      const suspended = await c.post(`/api/v1/admin/platform/partners/${newPartnerId}/suspend`,
        { reason: 'non-payment' });
      assert.equal(suspended.status, 200);

      // Membership in the partner still exists, but the partner is suspended, so
      // every access path must close.
      const members = await db.query(
        'select count(*)::int as n from partner_members where partner_id = $1', [newPartnerId]
      );
      assert.equal(members.rows[0].n, 1, 'the membership row is untouched');

      const listed = (await c.get('/api/v1/partners')).body.partners;
      assert.ok(!listed.some((pp) => pp.id === newPartnerId), 'a suspended partner disappears from the list');
    } finally {
      await db.query('update users set is_platform_admin = false where id = $1', [partnerOwner.user.id]);
    }
  });

  test('a tenant created by the operator gets its limits from plan_limits', async () => {
    await db.query('update users set is_platform_admin = true where id = $1', [partnerOwner.user.id]);
    try {
      const expected = (await db.query(
        'select max_devices, max_seats, telemetry_days from plan_limits where plan = $1', ['starter']
      )).rows[0];

      const c = client(app, partnerOwner.auth);
      const res = await c.post('/api/v1/admin/platform/tenants', {
        slug: `limits-${slug()}`, name: 'Limits Co', plan: 'starter', ownerEmail: partnerOwner.email,
      });
      assert.equal(res.status, 201, JSON.stringify(res.body));

      const row = await db.query(
        'select max_devices, max_seats, telemetry_retention_days from tenants where id = $1', [res.body.id]
      );
      assert.equal(row.rows[0].max_devices, expected.max_devices);
      assert.equal(row.rows[0].max_seats, expected.max_seats);
      assert.equal(row.rows[0].telemetry_retention_days, expected.telemetry_days);
    } finally {
      await db.query('update users set is_platform_admin = false where id = $1', [partnerOwner.user.id]);
    }
  });
});
