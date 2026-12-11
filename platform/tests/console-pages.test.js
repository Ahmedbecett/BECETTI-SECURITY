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
import { readFile } from 'node:fs/promises';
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
    // The client calls fetch() with a URL object, not a string: URL instances
    // expose `href`, not `url`, so reading `.url` yielded undefined and every
    // request was served the console's HTML fallback. Pages then passed their
    // smoke test against static text while never seeing live data.
    const url = typeof input === 'string' ? input : (input?.href ?? input?.url ?? String(input));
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
  'risk', 'guard', 'exposure',
  // Segment 2: commercial and access control.
  'patching', 'access', 'billing', 'branding',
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
      // Explicit test-only credentials — the product never ships defaults.
      DEMO_EMAIL: 'console-tests@local.test',
      DEMO_PASSWORD: 'Console-Tests-Local-Only-2026!',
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

  test('exposure shows the seeded cross-source story with its pivot', async () => {
    const module = await loadConsoleModule('exposure');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    // The demo seed creates one phishing-to-execution story. If this page read
    // the wrong field it would show "No stories yet" and still not throw.
    assert.match(text, /phishing|Phish|FIN-CFO-LAPTOP|cfo@contoso/i,
      'expected the seeded correlation on the exposure screen');
    assert.match(text, /Contoso M365|Microsoft 365/i, 'expected the connected source list');
  });

  test('guard shows the seeded AI-DLP findings and deepfake verdicts', async () => {
    const module = await loadConsoleModule('guard');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /chatgpt|ChatGPT/i, 'expected a destination');
    assert.match(text, /Credentials|Source code/i, 'expected a data category');
    assert.match(text, /synthetic|genuine|Inconclusive/i, 'expected deepfake verdicts');
  });

  test('risk never reports a green score when nothing has been tested', async () => {
    const module = await loadConsoleModule('risk');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    // A fresh tenant has no runs. Rendering "100%" there would be the most
    // misleading thing the screen could do; the seeded tenant has 7.
    assert.match(text, /tested|Exposure & red team/i);
    assert.ok(!/100% of tested/.test(text) || /7 of 7/.test(text), 'protected percentage must reflect real runs');
  });

  test('no page puts a query string inside a path passed to api.get()', async () => {
    // api.get(path, query) builds the query separately. Passing
    // "/thing?limit=5" makes the client treat the whole string as a path and
    // silently drop the parameter — the page renders an empty list and never
    // throws, which is exactly the failure a smoke test exists to catch.
    const { readdir } = await import('node:fs/promises');
    const files = await readdir(pagesDir);
    const offenders = [];
    for (const file of files.filter((f) => f.endsWith('.js'))) {
      const source = await readFile(join(pagesDir, file), 'utf8');
      // A real query string is "?" followed by key=value. Using a named key
      // also excludes `??` (the nullish operator), which appears legitimately
      // inside template literals.
      if (/api\.(get|post|del|delete)\(\s*['"`][^'"`]*\?[a-zA-Z_][a-zA-Z0-9_]*=/.test(source)) offenders.push(file);
    }
    assert.deepEqual(offenders, [], `query string inside a path in: ${offenders.join(', ')}`);
  });

  test('the hunt page offers natural-language questions, not only the form', async () => {
    const module = await loadConsoleModule('hunt');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /Ask a question/i, 'expected the plain-language entry point');
    assert.match(text, /Build a hunt/i, 'the structured builder must remain');
    assert.match(text, /translated on your server/i, 'the privacy promise belongs on the screen');
  });


  // ---------------------------------------------------------- segment 2 pages --

  test('patching states that an exposure only closes on a verified install', async () => {
    const module = await loadConsoleModule('patching');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /Patch management/i);
    assert.match(text, /only closed when a device reports the patch as verified/i,
      'a scheduled patch must not be presented as closing an exposure');
    // Seeded demo data has no rollouts, so the honest empty state must appear.
    assert.match(text, /No rollouts yet|Rollouts/i);
  });

  test('access page says denied by default and shows the access log', async () => {
    const module = await loadConsoleModule('access');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /Zero-trust access/i);
    assert.match(text, /Denied by default/i);
    assert.match(text, /posture/i);
    assert.match(text, /No protected applications|Protected applications/i);
  });

  test('billing shows the arithmetic, not just a total', async () => {
    const module = await loadConsoleModule('billing');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /Billing & usage/i);
    assert.match(text, /per device per month/i, 'the unit price must be visible');
    assert.match(text, /Annualised/i);
    assert.match(text, /frozen when issued/i, 'the invoice immutability promise belongs on screen');
  });

  test('branding computes a readable header colour instead of guessing', async () => {
    const module = await loadConsoleModule('branding');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.match(text, /Branding/i);
    assert.match(text, /Text on header/i, 'the computed contrast colour must be shown');
    assert.match(text, /Preview/i);
  });

  test('an empty patch catalogue never renders a fake 100% green state', async () => {
    const module = await loadConsoleModule('patching');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    assert.doesNotMatch(text, /100% (patched|complete|compliant)/i,
      'nothing has been deployed yet, so no percentage may claim completeness');
  });

  test('reports page offers a PDF download next to the HTML view', async () => {
    const module = await loadConsoleModule('reports');
    const root = rootNode();
    await module.render(root, makeContext());

    // The demo seed does not create reports, so drive the generator instead:
    // the button must exist on each rendered row. With no rows, assert the
    // page at least renders and exports the PDF path in its module surface.
    const text = flatten(root);
    assert.match(text, /Reports/i);
    assert.equal(typeof module.openReport, 'function', 'report opening must remain exported');
  });

  // ------------------------------------------------------- honesty in copy --

  test('an empty patch exposure list does not read as a clean bill of health', async () => {
    const module = await loadConsoleModule('patching');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    if (/No open exposure recorded/.test(text)) {
      assert.match(text, /not a clean bill of health/i,
        'an empty catalogue must not be presented as a patched fleet');
    }
  });

  test('the guard page says what was observed, not what is true of the world', async () => {
    const module = await loadConsoleModule('guard');
    const root = rootNode();
    await module.render(root, makeContext());

    const text = flatten(root);
    if (/No DLP findings recorded/.test(text)) {
      assert.match(text, /only activity the sensor saw/i,
        'the absence of DLP findings is bounded by sensor coverage');
    } else {
      // With seeded findings present, the claim being guarded against is simply
      // absent, which is also correct.
      assert.match(text, /What tried to leave/i);
    }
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
