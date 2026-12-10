/**
 * RBAC integration tests.
 *
 * The role table is easy to get subtly wrong, and a wrong entry fails open:
 * a viewer who can isolate a device is a security incident, not a bug. These
 * tests drive every role against the real API and assert both that permitted
 * actions succeed and that forbidden ones are refused with 403.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';
import { ROLE_PERMISSIONS, roleHasPermission } from '../api/lib/auth.js';

let app, db;
const roles = ['owner', 'admin', 'analyst', 'responder', 'viewer', 'auditor'];
const sessions = {};

/** Create one user per role inside a single tenant and log each in. */
async function bootstrap() {
  const owner = await registerOwner(app, { email: 'rbac-owner@example.test' });
  sessions.owner = client(app, owner.auth);
  const tenantId = owner.tenantId;

  for (const role of roles.filter((r) => r !== 'owner')) {
    const email = `rbac-${role}@example.test`;
    const invite = await sessions.owner.post('/api/v1/invitations', { email, role });
    assert.equal(invite.status, 200, `invite ${role}: ${JSON.stringify(invite.body)}`);
    const password = PASSWORDS[role];
    const accept = await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invite.body.token, password },
    });
    assert.equal(accept.statusCode, 200, `accept ${role}: ${accept.body}`);
    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email, password },
    });
    assert.equal(login.statusCode, 200, `login ${role}: ${login.body}`);
    sessions[role] = client(app, { authorization: `Bearer ${login.json().accessToken}` });
  }
  return tenantId;
}

let tenantId, deviceId;

// Deliberately unrelated to the email local-part, which the password policy
// rejects (a real control worth not tripping in fixtures).
const PASSWORDS = {
  admin: 'Quiet-Harbor-Maple-42',
  analyst: 'Velvet-Canyon-Birch-87',
  responder: 'Copper-Meadow-Larch-19',
  viewer: 'Amber-Thicket-Cedar-63',
  auditor: 'Silver-Ravine-Willow-58',
};

before(async () => {
  ({ app, db } = await freshApp());
  tenantId = await bootstrap();
  const enrolled = await sessions.owner.post('/api/v1/devices/enroll', {
    deviceKey: 'rbac-device-key-01', hostname: 'RBAC-WS-01', platform: 'windows',
  });
  assert.equal(enrolled.status, 201, JSON.stringify(enrolled.body));
  deviceId = enrolled.body.device.id;
});

after(async () => {
  await app.close();
  await db.close();
});

describe('role matrix (static)', () => {
  test('only owner holds the wildcard', () => {
    assert.deepEqual(ROLE_PERMISSIONS.owner, ['*']);
    for (const role of roles.filter((r) => r !== 'owner')) {
      assert.ok(!ROLE_PERMISSIONS[role].includes('*'), `${role} must not hold '*'`);
    }
  });

  test('no read-only role can change security state', () => {
    const mutating = ['devices:write', 'devices:isolate', 'detections:write',
      'respond:execute', 'respond:approve', 'members:write', 'integrations:write',
      'reports:delete', 'incidents:close'];
    for (const role of ['viewer', 'auditor']) {
      for (const perm of mutating) {
        assert.equal(roleHasPermission(role, perm), false, `${role} must not have ${perm}`);
      }
    }
  });

  test('responder can respond but cannot approve its own response', () => {
    assert.equal(roleHasPermission('responder', 'respond:execute'), true);
    assert.equal(roleHasPermission('responder', 'devices:isolate'), true);
    assert.equal(roleHasPermission('responder', 'respond:approve'), false);
  });

  test('analyst cannot execute or approve response actions', () => {
    assert.equal(roleHasPermission('analyst', 'respond:execute'), false);
    assert.equal(roleHasPermission('analyst', 'respond:approve'), false);
    assert.equal(roleHasPermission('analyst', 'detections:write'), true);
  });

  test('auditor can produce evidence but not alter it', () => {
    assert.equal(roleHasPermission('auditor', 'audit:read'), true);
    assert.equal(roleHasPermission('auditor', 'compliance:read'), true);
    assert.equal(roleHasPermission('auditor', 'reports:generate'), true, 'auditors must be able to export evidence');
    assert.equal(roleHasPermission('auditor', 'reports:delete'), false);
    assert.equal(roleHasPermission('auditor', 'detections:write'), false);
  });
});

describe('read access', () => {
  test('every role can read the fleet and detections', async () => {
    for (const role of roles) {
      const devices = await sessions[role].get('/api/v1/devices');
      assert.equal(devices.status, 200, `${role} should read devices`);
      const detections = await sessions[role].get('/api/v1/detections');
      assert.equal(detections.status, 200, `${role} should read detections`);
    }
  });

  test('every role can read the dashboard overview', async () => {
    for (const role of roles) {
      const res = await sessions[role].get('/api/v1/dashboard/overview');
      assert.equal(res.status, 200, `${role} should read the dashboard`);
    }
  });
});

describe('write denial', () => {
  test('viewer is refused on every mutating endpoint it should not reach', async () => {
    const attempts = [
      ['post', '/api/v1/devices/enroll', { deviceKey: 'viewer-attempt-01', hostname: 'X', platform: 'windows' }],
      ['post', `/api/v1/devices/${deviceId}/isolate`, { reason: 'test' }],
      ['patch', `/api/v1/devices/${deviceId}`, { tags: ['x'] }],
      ['post', '/api/v1/rules/custom', { name: 'n', severity: 'low', category: 'c', eventTypes: ['process.start'], condition: { field: 'process.name', op: 'eq', value: 'x' } }],
      ['post', '/api/v1/intel/indicators', { indicators: [{ kind: 'ip', value: '198.51.100.7' }] }],
      ['post', '/api/v1/playbooks', { name: 'p', trigger: { kind: 'manual' }, steps: [] }],
      ['post', '/api/v1/api-keys', { name: 'k' }],
      ['post', '/api/v1/integrations/webhooks', { name: 'w', url: 'https://example.test/h', events: ['detection.created'] }],
      ['post', '/api/v1/reports', { kind: 'soc_summary', periodStart: new Date(Date.now() - 86400000).toISOString(), periodEnd: new Date().toISOString() }],
      ['post', '/api/v1/hunt', { eventTypes: ['process.start'] }],
    ];
    for (const [method, url, body] of attempts) {
      const res = await sessions.viewer[method](url, body);
      assert.equal(res.status, 403, `viewer ${method.toUpperCase()} ${url} should be 403, got ${res.status}`);
    }
  });

  test('auditor is refused on state-changing endpoints but can export evidence', async () => {
    const refused = [
      ['post', `/api/v1/devices/${deviceId}/isolate`, { reason: 'test' }],
      ['post', '/api/v1/integrations/webhooks', { name: 'w', url: 'https://example.test/h', events: ['detection.created'] }],
      ['post', '/api/v1/api-keys', { name: 'k' }],
    ];
    for (const [method, url, body] of refused) {
      const res = await sessions.auditor[method](url, body);
      assert.equal(res.status, 403, `auditor ${method.toUpperCase()} ${url} should be 403, got ${res.status}`);
    }

    const evidence = await sessions.auditor.post('/api/v1/compliance/evidence', {
      frameworks: ['ISO 27001:2022'],
    });
    assert.equal(evidence.status, 200, `auditor must be able to export evidence: ${JSON.stringify(evidence.body).slice(0, 200)}`);
    assert.ok(evidence.body.frameworks.length >= 1);
    assert.ok(evidence.body.auditChain, 'evidence pack must include the chain verdict');

    const report = await sessions.auditor.post('/api/v1/reports', {
      kind: 'compliance',
      periodStart: new Date(Date.now() - 30 * 86400000).toISOString(),
      periodEnd: new Date().toISOString(),
    });
    assert.equal(report.status, 201, 'auditor must be able to generate a compliance report');
  });

  test('analyst cannot isolate a device, responder can', async () => {
    const denied = await sessions.analyst.post(`/api/v1/devices/${deviceId}/isolate`, { reason: 'test' });
    assert.equal(denied.status, 403);

    const allowed = await sessions.responder.post(`/api/v1/devices/${deviceId}/isolate`, { reason: 'containment test' });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body.status, 'awaiting_approval');
  });

  test('responder cannot approve; a different admin can', async () => {
    const queue = await sessions.owner.get('/api/v1/admin/response-actions');
    assert.equal(queue.status, 200);
    const pending = queue.body.actions.find((a) => a.status === 'awaiting_approval');
    assert.ok(pending, 'expected a queued action to approve');

    const denied = await sessions.responder.post(`/api/v1/admin/response-actions/${pending.id}/approve`, {});
    assert.equal(denied.status, 403);

    const approved = await sessions.admin.post(`/api/v1/admin/response-actions/${pending.id}/approve`, {});
    assert.equal(approved.status, 200);
    assert.equal(approved.body.status, 'queued');
  });

  test('analyst can reassign an incident, viewer cannot', async () => {
    // A responder sees the queue (it is their workspace) but line staff must not:
    // the queue exposes pending containment across the estate.
    assert.equal((await sessions.responder.get('/api/v1/admin/response-actions')).status, 200);
    for (const role of ['analyst', 'viewer', 'auditor']) {
      const deniedQueue = await sessions[role].get('/api/v1/admin/response-actions');
      assert.equal(deniedQueue.status, 403, `${role} must not read the response queue`);
    }

    // Promote a detection into an incident using analyst credentials.
    const enroll = await sessions.owner.post('/api/v1/devices/enroll', {
      deviceKey: 'rbac-detect-key-01', hostname: 'RBAC-WS-02', platform: 'windows',
    });
    const ingest = await app.inject({
      method: 'POST', url: '/api/v1/ingest/agent',
      headers: { 'x-agent-key': enroll.body.agentKey },
      payload: { events: [{
        event_type: 'process.start', severity: 'high', event_uid: 'rbac-e1',
        occurred_at: new Date().toISOString(),
        process: { name: 'powershell.exe', command_line: 'powershell -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA', parent: { name: 'winword.exe' } },
      }] },
    });
    assert.equal(ingest.statusCode, 202, ingest.body);
    const detectionId = ingest.json().detections[0].detectionId;
    assert.ok(detectionId, 'ingest must return the persisted detection id so clients can act on it');

    const promoted = await sessions.analyst.post(`/api/v1/detections/${detectionId}/promote`, {});
    assert.equal(promoted.status, 201, JSON.stringify(promoted.body));
    const incidentId = promoted.body.incidentId;

    const members = await sessions.owner.get('/api/v1/members');
    const analyst = members.body.members.find((m) => m.role === 'analyst');
    assert.ok(analyst);

    const assigned = await sessions.analyst.patch(`/api/v1/incidents/${incidentId}`, { assigneeId: analyst.userId });
    assert.equal(assigned.status, 200, JSON.stringify(assigned.body));

    const viewerDenied = await sessions.viewer.patch(`/api/v1/incidents/${incidentId}`, { assigneeId: analyst.userId });
    assert.equal(viewerDenied.status, 403);
  });

  test('only owner and admin can read api key metadata', async () => {
    assert.equal((await sessions.admin.get('/api/v1/api-keys')).status, 200);
    for (const role of ['analyst', 'responder', 'viewer', 'auditor']) {
      const res = await sessions[role].get('/api/v1/api-keys');
      assert.equal(res.status, 403, `${role} must not list api keys`);
    }
  });

  test('the audit log is readable by the roles that own governance', async () => {
    // Reading the audit trail is the auditor's entire purpose, and admins
    // investigate with it. Line staff do not need every colleague's actions.
    for (const role of ['owner', 'admin', 'auditor']) {
      const res = await sessions[role].get('/api/v1/audit');
      assert.equal(res.status, 200, `${role} should read the audit log`);
    }
    for (const role of ['analyst', 'responder', 'viewer']) {
      const res = await sessions[role].get('/api/v1/audit');
      assert.equal(res.status, 403, `${role} must not read the raw audit log`);
    }
  });
});

describe('cross-tenant isolation per role', () => {
  test('a second tenant cannot reach the first tenant device as any role', async () => {
    const other = await registerOwner(app, { email: 'rbac-other@example.test' });
    const otherOwner = client(app, other.auth);
    const res = await otherOwner.get(`/api/v1/devices/${deviceId}`);
    assert.equal(res.status, 404, 'cross-tenant access must look like absence');

    // A cross-tenant isolate must report absence, not a validation complaint —
    // otherwise the response tells an attacker that the id exists.
    const isolate = await otherOwner.post(`/api/v1/devices/${deviceId}/isolate`, { reason: 'attempting another tenant' });
    assert.equal(isolate.status, 404, `expected 404 for another tenant's device, got ${isolate.status}`);
    assert.equal(isolate.body.error.code, 'not_found');
  });
});
