/**
 * MalwareBazaar (abuse.ch) hash-reputation integration.
 *
 * The client is tested against the REAL published API contract (query_status
 * values, `data[]` sample shape, Auth-Key header, form-encoded body) with a
 * stubbed fetch — no network call is ever made from the suite. The stub
 * exercises the operator's sample hash; no verdict about that hash is
 * asserted from thin air, only the parsing of whatever the API returns.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { lookupHash, normalizeSample, setMbClientForTests } from '../api/lib/abusech.js';
import { freshApp, registerOwner, client } from './helpers.js';

const SAMPLE_HASH = '75078e67cd2cd881c68ba86ce32b1f091ceda68d01b2fa75a7676aa1b0381216';

/** A response in the exact shape MalwareBazaar publishes. */
function okResponse() {
  return {
    query_status: 'ok',
    data: [{
      sha256_hash: SAMPLE_HASH,
      sha3_384_hash: 'a'.repeat(96),
      sha1_hash: 'b'.repeat(40),
      md5_hash: 'c'.repeat(32),
      first_seen: '2026-11-02 08:15:00',
      last_seen: '2026-12-09 21:40:12',
      file_name: 'invoice_2026.pdf.exe',
      file_size: 734208,
      file_type_mime: 'application/x-dosexec',
      file_type: 'exe',
      file_format: 'pe',
      file_arch: 'x64',
      reporter: 'analyst_handle',
      signature: 'AgentTesla',
      tags: ['AgentTesla', 'exe', 'rat'],
      delivery_method: 'email_attachment',
      imphash: 'f34d5f2d4577ed6d9ceec516c1f5a744',
      tlsh: '11B2194E3FA98856C4BC177486B5965003B09187',
      ssdeep: '1536:sGZWpdxayQAcj7gwluW14Z2II0oc',
      downloads: 214,
      intelligence: { clamd: ['Win.Trojan.AgentTesla-9955123-0'] },
      vendor_intel: { 'ANY.RUN': [], CAPE: [] },
    }],
  };
}

function fakeFetch(body, { status = 200, fail = false } = {}) {
  const calls = [];
  const fn = async (url, opts = {}) => {
    calls.push({ url, opts });
    if (fail) throw new Error('ECONNREFUSED');
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => body,
    };
  };
  fn.calls = calls;
  return fn;
}

test('MalwareBazaar client — real API contract', async (t) => {
  await t.test('known hash: parses the published data[] shape', async () => {
    const fetchFn = fakeFetch(okResponse());
    const verdict = await lookupHash(SAMPLE_HASH, { apiKey: 'test-key', fetchFn });
    assert.equal(verdict.state, 'known');
    assert.equal(verdict.sample.signature, 'AgentTesla');
    assert.deepEqual(verdict.sample.tags.slice(0, 3), ['AgentTesla', 'exe', 'rat']);
    assert.equal(verdict.sample.clamav[0], 'Win.Trojan.AgentTesla-9955123-0');
    assert.equal(verdict.sample.sha256, SAMPLE_HASH);
    assert.equal(verdict.source, 'MalwareBazaar (abuse.ch)');
    // Contract: POST form-encoded query=get_info with the Auth-Key header.
    const call = fetchFn.calls[0];
    assert.match(call.url, /mb-api\.abuse\.ch/);
    assert.equal(call.opts.method, 'POST');
    assert.equal(call.opts.headers['Auth-Key'], 'test-key');
    assert.match(call.opts.body, /query=get_info/);
    assert.ok(call.opts.body.includes(`hash=${SAMPLE_HASH}`));
  });

  await t.test('unknown hash says unknown — never "clean"', async () => {
    const fetchFn = fakeFetch({ query_status: 'no_results' });
    const verdict = await lookupHash(SAMPLE_HASH, { apiKey: 'k', fetchFn });
    assert.equal(verdict.state, 'unknown');
    assert.match(verdict.detail, /not.*clean|Unknown/i);
    assert.equal(verdict.sample, undefined);
  });

  await t.test('missing key is not-configured with a real hint, no request sent', async () => {
    const fetchFn = fakeFetch(okResponse());
    const verdict = await lookupHash(SAMPLE_HASH, { apiKey: '', fetchFn });
    assert.equal(verdict.state, 'not-configured');
    assert.match(verdict.detail, /ABUSECH_API_KEY/);
    assert.equal(fetchFn.calls.length, 0);
  });

  await t.test('malformed hash is rejected locally, no request sent', async () => {
    const fetchFn = fakeFetch(okResponse());
    const verdict = await lookupHash('not-a-hash', { apiKey: 'k', fetchFn });
    assert.equal(verdict.state, 'invalid-hash');
    assert.equal(fetchFn.calls.length, 0);
  });

  await t.test('network failure surfaces as an honest error', async () => {
    const fetchFn = fakeFetch(null, { fail: true });
    const verdict = await lookupHash(SAMPLE_HASH, { apiKey: 'k', fetchFn });
    assert.equal(verdict.state, 'error');
    assert.match(verdict.detail, /ECONNREFUSED|unreachable/i);
  });

  await t.test('API auth rejection surfaces as auth-error', async () => {
    const fetchFn = fakeFetch({ query_status: 'user_blacklisted' });
    const verdict = await lookupHash(SAMPLE_HASH, { apiKey: 'k', fetchFn });
    assert.equal(verdict.state, 'auth-error');
    assert.match(verdict.detail, /user_blacklisted/);
  });

  await t.test('normalizeSample keeps only documented fields', () => {
    const s = normalizeSample(okResponse().data[0]);
    assert.equal(s.signature, 'AgentTesla');
    assert.deepEqual(s.vendorIntel, ['ANY.RUN', 'CAPE']);
    assert.equal(s.fileSize, 734208);
  });
});

test('MalwareBazaar routes — caching, honesty and indicator linking', async (t) => {
  const { app, db } = await freshApp();
  const auth = await registerOwner(app, { email: 'mb-lookup@example.test' });
  const c = client(app, auth.auth);
  try {
    await t.test('status reports not-configured honestly without a key', async () => {
      const res = await c.get('/api/v1/intel/malwarebazaar/status');
      assert.equal(res.status, 200);
      assert.equal(res.body.state, 'not-configured');
      assert.match(res.body.required, /ABUSECH_API_KEY/);
      assert.equal(res.body.sampleDownloads, 'disabled by design');
    });

    await t.test('lookup caches the verdict; link POST inserts the indicator', async () => {
      let calls = 0;
      setMbClientForTests({
        lookup: async (hash) => {
          calls += 1;
          return {
            state: 'known', hash, source: 'MalwareBazaar (abuse.ch)',
            fetchedAt: new Date().toISOString(),
            sample: normalizeSample(okResponse().data[0]),
          };
        },
      });
      try {
        const res = await c.get(`/api/v1/intel/malwarebazaar/${SAMPLE_HASH}`);
        assert.equal(res.status, 200);
        assert.equal(res.body.state, 'known');
        assert.equal(res.body.sample.signature, 'AgentTesla');
        assert.equal(res.body.cached, false);

        const link = await c.post('/api/v1/intel/malwarebazaar/link', { hash: SAMPLE_HASH });
        assert.equal(link.status, 200);
        assert.equal(link.body.linked, true);
        assert.equal(link.body.family, 'AgentTesla');

        const ind = await db.query(
          'select family, source from intel_indicators where value_norm=$1', [SAMPLE_HASH]);
        assert.equal(ind.rows[0].family, 'AgentTesla');
        assert.equal(ind.rows[0].source, 'malwarebazaar');

        // Second GET must be served from the cache — the real client is not hit.
        const again = await c.get(`/api/v1/intel/malwarebazaar/${SAMPLE_HASH}`);
        assert.equal(again.body.cached, true);
        assert.equal(calls, 1);
      } finally {
        setMbClientForTests(null);
      }
    });

    await t.test('routes require authentication', async () => {
      const res = await app.inject({ method: 'GET', url: '/api/v1/intel/malwarebazaar/status' });
      assert.equal(res.statusCode, 401);
    });
  } finally {
    await app.close();
    await db.close();
  }
});
