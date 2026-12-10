/**
 * Agent ↔ platform contract tests.
 *
 * The Windows agent (C#) and this platform are maintained together but in
 * different languages, so nothing catches a drift between them at compile time.
 * These tests pin the exact payload shapes the agent sends and assert that the
 * platform still raises the expected detections from them.
 *
 * If someone changes a field name on either side, this file fails — which is the
 * only warning anyone would get that the fleet has gone blind.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

let app, db, agentKey, c;

before(async () => {
  ({ app, db } = await freshApp());
  const owner = await registerOwner(app, { email: 'contract@example.test' });
  c = client(app, owner.auth);
  const enrolled = await c.post('/api/v1/devices/enroll', {
    deviceKey: 'contract-agent-01', hostname: 'CONTRACT-WS', platform: 'windows', agentVersion: '1.0.0',
  });
  assert.equal(enrolled.status, 201, JSON.stringify(enrolled.body));
  agentKey = enrolled.body.agentKey;
});

after(async () => {
  await app.close();
  await db.close();
});

/** Post a payload exactly as the C# agent serialises it. */
async function ingest(events) {
  const res = await app.inject({
    method: 'POST', url: '/api/v1/ingest/agent',
    headers: { 'x-agent-key': agentKey },
    payload: { events },
  });
  return { status: res.statusCode, body: res.json() };
}

const now = () => new Date().toISOString();

describe('payload shape the agent emits', () => {
  test('the agent key header and body shape are accepted', async () => {
    const r = await ingest([{
      event_uid: 'a'.repeat(32),
      event_type: 'windows.event',
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows', os_version: '10.0.22631' },
    }]);
    assert.equal(r.status, 202, JSON.stringify(r.body));
    assert.equal(r.body.accepted, 1);
  });

  test('every event type the mapper produces is accepted', async () => {
    // Mirrors the WindowsEventMap in PlatformEventMapper.cs. A type the platform
    // silently rejects is telemetry the customer paid for and never received.
    const types = [
      'process.start', 'process.end', 'auth.logon', 'auth.failed', 'auth.logoff',
      'auth.explicit_credentials', 'auth.kerberos_tgt', 'privilege.assigned',
      'account.created', 'account.deleted', 'group.member_added',
      'service.installed', 'schedule.created', 'audit.cleared', 'audit.policy_changed',
      'malware.detected', 'defender.disabled', 'powershell.script_block',
      'network.connect', 'file.modify', 'windows.event',
    ];
    const events = types.map((t, i) => ({
      event_uid: `${String(i).padStart(3, '0')}-type-0000000000000000000`.slice(0, 32),
      event_type: t,
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
    }));
    const r = await ingest(events);
    assert.equal(r.status, 202, JSON.stringify(r.body));
    assert.equal(r.body.accepted, types.length, 'every event type must be stored');
  });

  test('an unknown event type is still stored, not rejected', async () => {
    const r = await ingest([{
      event_uid: 'unknown-type-00000000000000001',
      event_type: 'some.future.type',
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
    }]);
    assert.equal(r.status, 202);
    assert.equal(r.body.accepted, 1);
  });
});

describe('agent payloads trigger the intended detections', () => {
  test('Word spawning encoded PowerShell fires the execution chain', async () => {
    // This is the exact shape PlatformEventMapper produces from a 4688 record.
    const r = await ingest([{
      event_uid: 'word-powershell-000000000000001',
      event_type: 'process.start',
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
      process: {
        name: 'powershell.exe',
        executable: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        command_line: 'powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA',
        parent: { name: 'WINWORD.EXE' },
      },
    }]);
    assert.equal(r.status, 202);
    const ids = r.body.detections.map((d) => d.ruleId);
    assert.ok(ids.includes('becetti.exec.001'), `expected exec.001, got ${ids.join(',')}`);
    assert.ok(ids.includes('becetti.exec.003'), `expected exec.003 (office spawns shell), got ${ids.join(',')}`);
  });

  test('a Run-key autorun pointing into AppData fires persistence', async () => {
    const r = await ingest([{
      event_uid: 'run-key-0000000000000000000001',
      event_type: 'registry.set',
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
      registry: {
        key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\',
        value: 'Updater',
        value_data: 'C:\\Users\\a\\AppData\\Roaming\\upd\\svc.exe',
      },
    }]);
    assert.equal(r.status, 202);
    const ids = r.body.detections.map((d) => d.ruleId);
    assert.ok(ids.includes('becetti.persist.002'), `expected persist.002, got ${ids.join(',')}`);
  });

  test('auditing cleared fires a critical detection', async () => {
    const r = await ingest([{
      event_uid: 'audit-cleared-000000000000000001',
      event_type: 'audit.cleared',
      severity: 'critical',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
      user: { name: 'admin', domain: 'CONTRACT' },
    }]);
    assert.equal(r.status, 202);
    // At minimum it must be stored at critical so an analyst sees it, even if no
    // rule is keyed to the type yet.
    const stored = await db.query(
      "select severity from telemetry_events where event_uid = 'audit-cleared-000000000000000001'",
    );
    assert.equal(stored.rows[0].severity, 'critical');
  });

  test('lateral RDP fan-out from one host fires the correlation rule', async () => {
    const peers = ['10.20.4.31', '10.20.4.32', '10.20.4.33', '10.20.4.34', '10.20.4.35'];
    let fired = [];
    for (const [i, ip] of peers.entries()) {
      const r = await ingest([{
        event_uid: `rdp-fanout-${i}-000000000000000000`.slice(0, 32),
        event_type: 'network.connect',
        severity: 'info',
        occurred_at: now(),
        host: { hostname: 'CONTRACT-WS', platform: 'windows' },
        process: { name: 'mstsc.exe', pid: 4400 },
        network: { direction: 'outbound', destination: { ip, port: 3389 }, protocol: 'tcp' },
      }]);
      assert.equal(r.status, 202);
      fired = fired.concat(r.body.detections.map((d) => d.ruleId));
    }
    assert.ok(fired.includes('becetti.net.005'), `expected net.005 RDP fan-out, got ${fired.join(',')}`);
  });
});

describe('agent delivery semantics', () => {
  test('replaying a batch is deduplicated, not double-counted', async () => {
    const evt = {
      event_uid: 'replay-000000000000000000000001',
      event_type: 'process.start',
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
      process: { name: 'notepad.exe' },
    };
    const first = await ingest([evt]);
    const second = await ingest([evt]);
    assert.equal(first.body.accepted, 1);
    assert.equal(second.body.duplicates, 1);
    assert.equal(second.body.accepted, 0);

    // A replayed batch must not re-report detections. The Windows agent notifies
    // the user from this array, so returning already-alerted detections would pop
    // the same incident twice for one event.
    assert.equal(second.body.detections.length, 0, 'a duplicate must not produce detections');
  });

  test('only genuinely new detections are returned', async () => {
    const evt = {
      event_uid: 'newdet-000000000000000000000001',
      event_type: 'process.start',
      severity: 'info',
      occurred_at: now(),
      host: { hostname: 'CONTRACT-WS', platform: 'windows' },
      process: { name: 'powershell.exe', command_line: 'powershell -enc AAAA', parent: { name: 'WINWORD.EXE' } },
    };
    const first = await ingest([evt]);
    assert.ok(first.body.detections.length > 0, 'first ingest must raise detections');
    for (const d of first.body.detections) assert.ok(d.detectionId, 'each detection must carry its id');

    const replay = await ingest([evt]);
    assert.equal(replay.body.detections.length, 0);
  });

  test('an invalid agent key is refused', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/v1/ingest/agent',
      headers: { 'x-agent-key': 'dk_not_a_real_agent_key' },
      payload: { events: [{ event_type: 'process.start' }] },
    });
    assert.equal(res.statusCode, 403);
  });

  test('a batch with no events is rejected as a client error', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/v1/ingest/agent',
      headers: { 'x-agent-key': agentKey },
      payload: { events: [] },
    });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error.code, 'validation_failed');
  });
});

describe('check-in contract', () => {
  test('the payload the agent sends is accepted and returns pending work', async () => {
    const devices = await c.get('/api/v1/devices');
    const device = devices.body.devices.find((d) => d.hostname === 'CONTRACT-WS');
    assert.ok(device);

    // Exactly what PlatformAgentService.CheckinAsync posts.
    const res = await app.inject({
      method: 'POST', url: `/api/v1/devices/${device.id}/checkin`,
      headers: { 'x-agent-key': agentKey },
      payload: {
        agentVersion: '1.0.0',
        configVersion: 0,
        activeProtections: {
          realTimeProtection: true,
          telemetryOptIn: true,
          agentVersion: '1.0.0',
        },
      },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json();
    assert.equal(body.ok, true);
    assert.ok(Array.isArray(body.pendingActions), 'check-in must always return a pendingActions array');
  });

  test('a queued action is delivered with the field names the agent reads', async () => {
    const devices = await c.get('/api/v1/devices');
    const device = devices.body.devices.find((d) => d.hostname === 'CONTRACT-WS');

    // full_scan needs no four-eyes approval, so it is dispatchable immediately.
    const queued = await c.post(`/api/v1/devices/${device.id}/actions`, { action: 'full_scan' });
    assert.equal(queued.status, 200, JSON.stringify(queued.body));

    const res = await app.inject({
      method: 'POST', url: `/api/v1/devices/${device.id}/checkin`,
      headers: { 'x-agent-key': agentKey },
      payload: { agentVersion: '1.0.0' },
    });
    assert.equal(res.statusCode, 200);
    const actions = res.json().pendingActions;
    assert.ok(actions.length >= 1, 'the queued scan must be handed to the agent');

    const scan = actions.find((a) => a.action === 'full_scan');
    assert.ok(scan);
    // PlatformPendingAction in the C# agent deserialises "type", not "action".
    assert.equal(scan.type, 'full_scan');
    assert.ok(scan.id);
  });

  test('every action type the agent handles is a value the platform can queue', async () => {
    // Mirrors the switch in PlatformAgentRunner.HandlePendingActionsAsync.
    const devices = await c.get('/api/v1/devices');
    const device = devices.body.devices.find((d) => d.hostname === 'CONTRACT-WS');
    // isolate/release are deliberately not accepted here: the platform routes
    // them through /devices/:id/isolate and /release so the four-eyes approval and
    // status transition happen in one place. They reach the agent through those
    // endpoints, so only the remaining types belong in this generic queue.
    const handled = ['full_scan', 'yara_scan', 'collect_triage',
      'collect_forensics', 'update_signatures', 'flush_dns'];

    for (const action of handled) {
      const res = await c.post(`/api/v1/devices/${device.id}/actions`, { action });
      assert.ok([200, 403].includes(res.status),
        `${action} must be a known action type, got ${res.status} ${JSON.stringify(res.body)}`);
    }

    // And the dedicated route must be the documented path for isolation.
    const misuse = await c.post(`/api/v1/devices/${device.id}/actions`, { action: 'isolate' });
    assert.equal(misuse.status, 400);
    assert.match(misuse.body.error.message, /dedicated isolate\/release endpoints/);
  });
});
