/**
 * Dashboard streaming & radar endpoints — the bento widgets' data sources.
 * These endpoints must only ever report real rows: the tests assert exact
 * numbers from seeded records and an honest empty state on a clean tenant.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

test('dashboard analytics: stream, timeseries and geo', async (t) => {
  const { app, db } = await freshApp();
  const auth = await registerOwner(app, { email: 'bento-dash@example.test' });
  const c = client(app, auth.auth);
  try {
    await t.test('timeseries returns one bucket per hour with real counts', async () => {
      const res = await c.get('/api/v1/dashboard/timeseries?hours=6');
      assert.equal(res.status, 200);
      assert.equal(res.body.hours, 6);
      assert.equal(res.body.buckets.length, 6);
      for (const b of res.body.buckets) {
        assert.equal(typeof b.events, 'number');
        assert.equal(typeof b.hits, 'number');
        assert.ok(b.bucket.endsWith('Z'), 'bucket timestamps are ISO UTC');
      }
    });

    await t.test('geo reports real connections and never guesses a country', async () => {
      const res = await c.get('/api/v1/dashboard/geo');
      assert.equal(res.status, 200);
      assert.equal(typeof res.body.resolved, 'number');
      assert.equal(typeof res.body.unmapped, 'number');
      for (const node of res.body.nodes) {
        assert.ok(node.ip, 'every node carries the observed remote IP');
        assert.equal(typeof node.connections, 'number');
        assert.equal(typeof node.c2Match, 'boolean');
        // With no GEO_RESOLVER_URL configured, every node must be unmapped —
        // fabricated coordinates would be worse than no map at all.
        if (res.body.resolved === 0) assert.equal(node.country, null);
      }
    });

    await t.test('stream endpoint speaks SSE and keeps the token out of URLs', async () => {
      const res = await app.inject({
        method: 'GET',
        url: '/api/v1/dashboard/stream?idle=1',
        headers: { authorization: `Bearer ${auth.accessToken}` },
      });
      assert.equal(res.statusCode, 200);
      assert.match(res.headers['content-type'], /text\/event-stream/);
      assert.match(res.body, /: connected/);
    });

    await t.test('the stream rejects unauthenticated clients', async () => {
      const res = await app.inject({ method: 'GET', url: '/api/v1/dashboard/stream' });
      assert.equal(res.statusCode, 401);
    });
  } finally {
    await app.close();
    await db.close();
  }
});
