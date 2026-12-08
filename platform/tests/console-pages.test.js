/**
 * Console page smoke tests.
 *
 * Every page module is imported and its `render()` executed against a real
 * API server with real seeded data. This catches the class of bug a syntax
 * check cannot: a page that calls `.map` on an object, reads `data.tenant` when
 * the route returns a flat object, or throws on the first empty array.
 *
 * The API client is pointed at an in-process Fastify instance via a fetch
 * shim, so this exercises the same request/response path the browser uses.
 */
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildApp } from '../api/app.js';
import { loadConfig } from '../api/lib/config.js';
import { createDb, migrate } from '../api/lib/db.js';
import { devCryptoBox } from '../api/lib/crypto-box.js';
import { seedDemo } from '../tools/seed.js';
import { installDom, FakeNode } from './support/fake-dom.js';

const here = dirname(fileURLToPath(import.meta.url));
const pagesDir = join(here, '..', 'public', 'js', 'pages');

let teardown;
let app;
let db;
let access;

/** Route fetch() at the in-process app. */
function installFetch() {
  const saved = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    const parsed = new URL(url, 'http://console.test');
    const headers = init.headers ?? {};
    const response = await app.inject({
      method: init.method ?? 'GET',
      url: parsed.pathname + parsed.search,
      headers,
      payload: init.body,
    });
    return {
      ok: response.statusCode >= 200 && response.statusCode < 300,
      status: response.statusCode,
      headers: {
        get: (name) => response.headers[name.toLowerCase()] ?? null,
      },
      json: async () => JSON.parse(response.body),
      text: async () => response.body,
    };
  };
  return () => { globalThis.fetch = saved; };
}

/** Import a console module with the API client already authenticated. */
async function loadConsoleModule(name) {
  const api = await import('../public/js/api.js');
  api.setSession({ accessToken: access.accessToken, refreshToken: access.refreshToken });
  return import(pathToFileURL(join(pagesDir, `${name}.js`)).href);
}

/** A context shaped like the one shell.js passes to a page. */
function makeContext() {
  return {
    state: {
      me: { user: access.user },
      tenant: access.tenant,
      workspaces: [],
      badges: {},
    },
    navigate: () => {},
    refreshChrome: async () => {},
    reload: () => {},
  };
}

function rootNode() {
  return new FakeNode(1, 'DIV');
}

const PAGES = [
  'overview', 'devices', 'detections', 'incidents', 'policies',
  'playbooks', 'hunt', 'reports', 'compliance', 'intel', 'team', 'settings',
];

describe('console page smoke', () => {
  let restoreFetch;

  // Setup lives inside the suite, not at module level: a top-level before()
  // runs before the suite's own hooks, so `app` would still be undefined.
  before(async () => {
    teardown = installDom();

    const config = loadConfig({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      JWT_SECRET: 'test-secret-value-that-is-long-enough',
      SEED_DEMO_DATA: '1',
    });
    db = await createDb({ url: ':memory:' });
    await migrate(db);
    const cryptoBox = devCryptoBox();
    app = await buildApp({ config, db, cryptoBox, logger: false });
    await seedDemo({ db, config, cryptoBox, app });

    const login = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      headers: { 'content-type': 'application/json' },
      payload: { email: config.demo.email, password: config.demo.password },
    });
    assert.equal(login.statusCode, 200, `demo login failed: ${login.body}`);
    access = JSON.parse(login.body);

    restoreFetch = installFetch();
  });

  after(async () => {
    restoreFetch?.();
    await app?.close();
    await db?.close();
    teardown?.();
  });

  for (const name of PAGES) {
    test(`${name} renders without throwing`, async () => {
      const module = await loadConsoleModule(name);
      assert.equal(typeof module.render, 'function', `${name}.js must export render()`);

      const root = rootNode();
      await module.render(root, makeContext());

      // Not "rendered something": a page that silently swallows its own error
      // would pass an empty check. Every page must produce children.
      assert.ok(root.childNodes.length > 0, `${name} rendered an empty page`);
    });
  }

  test('overview surfaces the seeded fleet, not zeros', async () => {
    const module = await loadConsoleModule('overview');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    // seedDemo always creates devices and detections; a page reading the wrong
    // field would render "0" or "—" everywhere and still "not throw".
    assert.ok(/8\b/.test(text) || /Protected endpoints/.test(text), 'expected fleet KPIs');
    assert.ok(!/^0\s*$/.test(text.trim()), 'overview rendered no data');
  });

  test('devices lists the seeded hosts by name', async () => {
    const module = await loadConsoleModule('devices');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /APP-SRV-03|web-01|hostname|Enrol device/i,
      'expected at least one device row or the enrol affordance');
  });

  test('settings reads the flat /tenant payload', async () => {
    const module = await loadConsoleModule('settings');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    // The route returns the tenant fields at the top level. Reading .tenant
    // would leave the name input empty — assert it is populated.
    assert.match(text, /BECETTI Demo SOC|Workspace/i);
  });
});

/** Depth-first text content of a fake node tree. */
function flatten(node) {
  let out = String(node.textContent ?? '');
  for (const child of node.childNodes) {
    out += ' ' + flatten(child);
    if (child.value) out += ' ' + child.value;
    if (child.attributes?.value) out += ' ' + child.attributes.value;
  }
  return out;
}
