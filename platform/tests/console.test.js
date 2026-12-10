/**
 * Console contract tests.
 *
 * The console is plain ES modules served as static files, so a syntax error or
 * a broken import only shows up when a customer opens the page — which is the
 * worst possible time. These tests parse every module, verify the server-side
 * security properties, and — most importantly — check that the console's
 * colour tokens still match the Windows desktop app. "The app and the console
 * must look like one product" is a requirement, so it is tested.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildApp } from '../api/app.js';
import { loadConfig } from '../api/lib/config.js';
import { createDb, migrate } from '../api/lib/db.js';
import { devCryptoBox } from '../api/lib/crypto-box.js';
import { CONSOLE_CSP } from '../api/lib/static-console.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const publicDir = join(root, 'public');

async function listJs(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await listJs(full));
    else if (entry.name.endsWith('.js')) out.push(full);
  }
  return out;
}

async function makeApp() {
  const config = loadConfig({ NODE_ENV: 'test', LOG_LEVEL: 'silent', JWT_SECRET: 'test-secret-value-that-is-long-enough' });
  const db = await createDb({ url: ':memory:' });
  await migrate(db);
  const app = await buildApp({ config, db, cryptoBox: devCryptoBox(), logger: false });
  return { app, db };
}

describe('console source', () => {
  test('every console module parses', async () => {
    const files = await listJs(publicDir);
    assert.ok(files.length >= 10, `expected the console to have modules, found ${files.length}`);

    for (const file of files) {
      const source = await readFile(file, 'utf8');
      // A dynamic import would execute the module and touch `document`; the
      // module grammar is what matters here, and `new Function` verifies it
      // without running the body.
      assert.doesNotThrow(() => new Function(stripModuleSyntax(source)), `${file} does not parse`);
    }
  });

  test('no module uses innerHTML with data from a request', async () => {
    // h() supports `html:` for static markup only. Any use of it in a page is a
    // review flag; ban it outright so the XSS surface stays at zero.
    const files = await listJs(join(publicDir, 'js', 'pages'));
    for (const file of files) {
      const source = await readFile(file, 'utf8');
      assert.ok(!/innerHTML/.test(source), `${file} uses innerHTML — use h() with text nodes`);
    }
  });

  test('the login screen never persists the access token', async () => {
    const source = await readFile(join(publicDir, 'js', 'api.js'), 'utf8');

    // Every persisted key must be one of the two deliberately persisted ones.
    const keys = [...source.matchAll(/const\s+(\w+)\s*=\s*'becetti\.soc\.(\w+)'/g)].map((m) => m[1]);
    assert.deepEqual(keys.sort(), ['REFRESH_KEY', 'WORKSPACE_KEY'],
      'only the refresh token and the workspace hint may be stored');

    // The access token is a module variable, never written to storage.
    assert.match(source, /let accessToken = null/, 'the access token must live in a module variable');
    const writes = [...source.matchAll(/localStorage\.setItem\(([^,]+),/g)].map((m) => m[1].trim());
    for (const target of writes) {
      assert.ok(!/accessToken/.test(target), `the access token must never be persisted (wrote ${target})`);
    }
  });

  test('console tokens match the Windows desktop theme', async () => {
    const tokens = await readFile(join(publicDir, 'assets', 'tokens.css'), 'utf8');
    const appXaml = await readFile(
      join(root, '..', 'src', 'Becetti.Security.App', 'App.xaml'), 'utf8');

    // Every colour the console declares must exist verbatim in App.xaml. This
    // is the machine-checkable form of "the app and the web console are one
    // product": if someone restyles one and not the other, CI fails.
    const colourValues = [...tokens.matchAll(/:\s*(#[0-9a-fA-F]{6})\s*;/g)].map((m) => m[1].toUpperCase());
    assert.ok(colourValues.length >= 15, 'expected the console to declare the full palette');

    for (const colour of new Set(colourValues)) {
      assert.ok(appXaml.toUpperCase().includes(colour),
        `${colour} is used by the console but is not part of the desktop app's palette`);
    }
  });
});

describe('console server', () => {
  test('serves index.html at the root with a strict CSP', async () => {
    const { app, db } = await makeApp();
    try {
      const res = await app.inject({ method: 'GET', url: '/' });
      assert.equal(res.statusCode, 200);
      assert.match(res.headers['content-type'], /text\/html/);
      assert.equal(res.headers['content-security-policy'], CONSOLE_CSP);
      assert.match(res.body, /BECETTI SECURITY/);
      assert.equal(res.headers['x-frame-options'], 'DENY');
    } finally {
      await app.close();
      await db.close();
    }
  });

  test('the CSP forbids inline and third-party script', () => {
    assert.match(CONSOLE_CSP, /script-src 'self'/);
    assert.ok(!/script-src[^;]*unsafe-inline/.test(CONSOLE_CSP), 'script-src must not allow unsafe-inline');
    assert.ok(!/script-src[^;]*unsafe-eval/.test(CONSOLE_CSP), 'script-src must not allow unsafe-eval');
    assert.match(CONSOLE_CSP, /frame-ancestors 'none'/);
  });

  test('serves console assets with the right content type', async () => {
    const { app, db } = await makeApp();
    try {
      const css = await app.inject({ method: 'GET', url: '/assets/console.css' });
      assert.equal(css.statusCode, 200);
      assert.match(css.headers['content-type'], /text\/css/);

      const js = await app.inject({ method: 'GET', url: '/js/api.js' });
      assert.equal(js.statusCode, 200);
      assert.match(js.headers['content-type'], /javascript/);
    } finally {
      await app.close();
      await db.close();
    }
  });

  test('never serves a file from outside the console root', async () => {
    const { app, db } = await makeApp();
    try {
      // What matters is that no secret ever comes back, not which status code
      // a particular traversal spelling produces. Fastify's injector normalises
      // ".." before routing, so several of these arrive as harmless paths and
      // correctly receive the SPA shell — the assertion is on the content.
      const probes = [
        '/../package.json',
        '/%2e%2e/package.json',
        '/js/../../api/app.js',
        '/..%2f..%2fetc%2fpasswd',
        '/../../.env',
        '/assets/../../api/lib/config.js',
      ];
      for (const url of probes) {
        const res = await app.inject({ method: 'GET', url });
        const body = res.body ?? '';
        assert.ok(!body.includes('"dependencies"'), `${url} leaked package.json`);
        assert.ok(!body.includes('root:x:0:0'), `${url} leaked /etc/passwd`);
        assert.ok(!body.includes('loadConfig'), `${url} leaked application source`);
      }
    } finally {
      await app.close();
      await db.close();
    }
  });

  test('a dotfile or unknown extension 404s instead of returning the shell', async () => {
    const { app, db } = await makeApp();
    try {
      // A scanner that only reads status codes must not see 200 for these.
      // extname() returns '' for ".env", so this is a separate case from the
      // "looks like a file" check that covers /nope.js.
      for (const url of ['/.env', '/nope.js', '/maps/app.js.map']) {
        const res = await app.inject({ method: 'GET', url });
        assert.equal(res.statusCode, 404, `${url} must 404`);
      }
    } finally {
      await app.close();
      await db.close();
    }
  });

  test('a mistyped API route still 404s as JSON, not the console shell', async () => {
    const { app, db } = await makeApp();
    try {
      const res = await app.inject({ method: 'GET', url: '/api/v1/definitely-not-a-route' });
      assert.equal(res.statusCode, 404);
      assert.match(res.headers['content-type'], /application\/json/);
      assert.equal(res.json().error.code, 'not_found');
    } finally {
      await app.close();
      await db.close();
    }
  });

  test('the console does not expose an unauthenticated API', async () => {
    const { app, db } = await makeApp();
    try {
      // Serving files must not have opened a hole: a real API route still needs
      // a credential.
      const res = await app.inject({ method: 'GET', url: '/api/v1/devices' });
      assert.equal(res.statusCode, 401);
    } finally {
      await app.close();
      await db.close();
    }
  });
});

/**
 * Naive module-syntax stripper so `new Function` can parse an ES module body.
 * Only removes the forms this console actually uses; it is a parser gate, not
 * a transpiler.
 */
function stripModuleSyntax(source) {
  return source
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"]\s*;?/gm, '')
    .replace(/^\s*import\s+['"][^'"]+['"]\s*;?/gm, '')
    .replace(/^\s*export\s+default\s+/gm, '')
    .replace(/^\s*export\s+(async\s+)?(function|const|let|class)\s+/gm, '$1$2 ')
    .replace(/^\s*export\s*\{[^}]*\}\s*;?/gm, '');
}
