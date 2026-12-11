/** Shared test helpers: fresh migrated database + Fastify app instance. */
import { createDb, migrate } from '../api/lib/db.js';
import { loadConfig } from '../api/lib/config.js';
import { createCryptoBox } from '../api/lib/crypto-box.js';
import { buildApp } from '../api/app.js';
import { createRateLimiter } from '../api/lib/rate-limit.js';

export const TEST_ENV = {
  NODE_ENV: 'test',
  JWT_SIGNING_KEYS: 'test-k1:test-signing-key-at-least-32-characters-long!!',
  ENCRYPTION_KEY: 'test-encryption-key-at-least-32-characters!!',
  CORS_ORIGINS: 'http://localhost:3000',
  SEED_DEMO_DATA: 'false',
  // The simulated detonation engine is a test/dev fixture; production leaves
  // SANDBOX_ENGINE unset ('none') and the API reports no engine is connected.
  SANDBOX_ENGINE: 'simulated',
};

export async function freshDb() {
  const db = await createDb({ memory: true });
  await migrate(db);
  return db;
}

export async function freshApp(overrides = {}) {
  const config = loadConfig({ ...TEST_ENV, ...overrides });
  const db = await freshDb();
  const cryptoBox = createCryptoBox(TEST_ENV.ENCRYPTION_KEY);
  // The integration suite registers many tenants from one address, which would
  // trip the production auth throttle. Inject a large-diameter limiter so
  // behaviour tests are not masked by rate limiting; the limiter has its own
  // unit tests, and the API suite re-enables the real policy for its throttle
  // test via `freshApp({ rateLimit: 'strict' })`.
  const rateLimiter = overrides.rateLimit === 'strict'
    ? createRateLimiter({ capacity: 240, refillPerSecond: 4 })
    : createRateLimiter({ capacity: 100000, refillPerSecond: 1000, usePresets: false });
  const app = await buildApp({ config, db, cryptoBox, logger: false, rateLimiter });
  await app.ready();
  return { app, db, config, cryptoBox };
}

/** Register a tenant owner and return an authenticated client helper. */
export async function registerOwner(app, { email, password = 'Correct-Horse-Battery-9', organization = 'Test Org' } = {}) {
  const res = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/register',
    payload: { email, password, organization, acceptTerms: true },
  });
  if (res.statusCode !== 201) throw new Error(`register failed: ${res.statusCode} ${res.body}`);
  const body = res.json();
  return {
    ...body,
    email,
    password,
    auth: { authorization: `Bearer ${body.accessToken}` },
  };
}

/**
 * Small authenticated client wrapper over app.inject.
 */
export function client(app, auth, defaults = {}) {
  const call = (method, url, payload, headers = {}) =>
    app.inject({ method, url, payload, headers: { ...auth, ...defaults, ...headers } }).then((r) => ({
      status: r.statusCode,
      body: safeJson(r.body),
      text: r.body,
      headers: r.headers,
    }));
  return {
    get: (url, headers) => call('GET', url, undefined, headers),
    post: (url, payload, headers) => call('POST', url, payload, headers),
    patch: (url, payload, headers) => call('PATCH', url, payload, headers),
    put: (url, payload, headers) => call('PUT', url, payload, headers),
    delete: (url, payload, headers) => call('DELETE', url, payload, headers),
    put: (url, payload, headers) => call('PUT', url, payload, headers),
    del: (url, headers) => call('DELETE', url, undefined, headers),
  };
}

function safeJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
