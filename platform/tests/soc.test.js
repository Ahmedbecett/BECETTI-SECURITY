/**
 * SOC command-centre data layer — the six KPI cards and the analytic panels
 * must be real aggregates with honest zeros on a clean tenant, and modules
 * without a backing integration must report their connection status instead
 * of inventing findings.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

test('SOC command centre data layer', async (t) => {
  const { app, db } = await freshApp();
  const auth = await registerOwner(app, { email: 'soc-centre@example.test' });
  const c = client(app, auth.auth);
  try {
    await t.test('status reports the engine host honestly', async () => {
      const res = await c.get('/api/v1/soc/status');
      assert.equal(res.status, 200);
      assert.ok(['not-configured', 'connected', 'disconnected'].includes(res.body.engineHost.state));
      assert.equal(typeof res.body.rules.builtin, 'number');
    });

    await t.test('kpis expose the six reference cards with real zeros', async () => {
      const res = await c.get('/api/v1/soc/kpis');
      assert.equal(res.status, 200);
      for (const key of ['newDetections', 'preventedAttacks', 'leadsGenerated',
        'leadsInvestigated', 'remediated', 'crowdScore']) {
        assert.ok(res.body.cards[key], `card ${key} missing`);
        assert.equal(typeof res.body.cards[key].total, 'number');
      }
      // Clean tenant: no detections means no fabricated pressure.
      assert.equal(res.body.cards.newDetections.total, 0);
      assert.ok(res.body.cards.crowdScore.total >= 0 && res.body.cards.crowdScore.total <= 100);
      assert.ok(res.body.definitions.crowdScore.includes('Label preserved'));
    });

    await t.test('panels bundle every image-1 analytic section', async () => {
      const res = await c.get('/api/v1/soc/panels');
      assert.equal(res.status, 200);
      for (const key of ['hosts', 'activity', 'severity', 'byName', 'servers',
        'identity', 'vulnerabilities', 'cloud', 'traffic']) {
        assert.ok(res.body[key], `panel ${key} missing`);
      }
      // Unconnected modules must say so, not fake numbers.
      assert.equal(res.body.cloud.connection.state, 'inventory-only');
      assert.equal(res.body.traffic.awareness.state, 'not-connected');
    });

    await t.test('panel detail endpoints return row sets', async () => {
      for (const panel of ['hosts', 'detections', 'identity', 'vulns', 'servers', 'byName', 'devices', 'remediation']) {
        const res = await c.get(`/api/v1/soc/panels/${panel}`);
        assert.equal(res.status, 200, panel);
        assert.ok(Array.isArray(res.body.rows), panel);
      }
    });

    await t.test('network origins never fabricate countries', async () => {
      const res = await c.get('/api/v1/soc/network/origins');
      assert.equal(res.status, 200);
      for (const o of res.body.origins) {
        assert.ok(o.ip);
        assert.equal(typeof o.c2Match, 'boolean');
      }
      assert.match(res.body.note, /estimated geolocation/);
    });

    await t.test('analytics exposes all 15 security domains with real metrics', async () => {
      const res = await c.get('/api/v1/soc/analytics');
      assert.equal(res.status, 200);
      const ids = res.body.features.map((f) => f.id);
      for (const id of ['ai', 'malware', 'realtime', 'firewall', 'network', 'ransomware',
        'vuln', 'privacy', 'web', 'intel', 'forensics', 'incident', 'email', 'system', 'enterprise']) {
        assert.ok(ids.includes(id), `feature ${id} missing`);
      }
      for (const f of res.body.features) {
        assert.ok(f.label && f.labelAr, `${f.id} needs both languages`);
        assert.ok(Array.isArray(f.metrics) && f.metrics.length > 0, `${f.id} needs metrics`);
        for (const m of f.metrics) {
          // Real values or explicit null (engine-host-sourced), never fabricated.
          assert.ok(m.value === null || typeof m.value === 'number', `${f.id}.${m.key}`);
        }
      }
      // A clean tenant shows real zeros, not invented numbers.
      const enterprise = res.body.features.find((f) => f.id === 'enterprise');
      assert.equal(enterprise.metrics.find((m) => m.key === 'devices').value, 0);
    });

    await t.test('SOC routes require authentication', async () => {
      const res = await app.inject({ method: 'GET', url: '/api/v1/soc/kpis' });
      assert.equal(res.statusCode, 401);
    });
  } finally {
    await app.close();
    await db.close();
  }
});
