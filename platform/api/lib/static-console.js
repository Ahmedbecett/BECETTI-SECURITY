/**
 * Serves the SOC console (platform/public) from the same process as the API.
 *
 * Deliberately hand-rolled rather than a static-file plugin, because the
 * security properties are the point:
 *
 *  - Only a fixed set of extensions is served. A stray .env, .map, .bak or
 *    editor swap file dropped into public/ is never returned, and there is no
 *    "serve whatever is on disk" behaviour to get wrong later.
 *  - Path traversal is rejected after normalisation, not by string matching.
 *  - The console gets its own strict Content-Security-Policy: no inline
 *    script, no third-party origin, no eval. The app's own code is the only
 *    thing that can run in a session that holds an SOC credential.
 *  - index.html is never cached, so a deployment is picked up on reload;
 *    hashed-free assets are revalidated with an ETag.
 */
import { readFile, stat } from 'node:fs/promises';
import { resolve, normalize, extname, join, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const DEFAULT_ROOT = resolve(here, '..', '..', 'public');

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

/**
 * The console's CSP. `'self'` only: the console talks to its own origin (the
 * API is mounted at /api/v1 on the same host). style-src allows 'unsafe-inline'
 * because the app sets a handful of inline styles (bar widths for meters);
 * script-src does not — all script is ES modules loaded from files.
 */
export const CONSOLE_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "object-src 'none'",
].join('; ');

/** Resolve a URL path to a file inside root, or null if it escapes. */
function safeResolve(root, urlPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(urlPath);
  } catch {
    return null; // malformed percent-encoding
  }
  // Reject NUL bytes and backslashes outright: both are used to smuggle paths
  // past naive normalisation on some platforms.
  if (decoded.includes('\0') || decoded.includes('\\')) return null;

  // Reject any ".." segment before normalising. A legitimate console route
  // never contains one, so the only traffic this refuses is a traversal
  // probe — and refusing it here means a 404 rather than a resolved path that
  // happens to land back inside public/.
  if (decoded.split(/[/\\]/).some((segment) => segment === '..')) return null;

  const normalised = normalize(decoded).replace(/^([/\\])+/, '');
  const target = resolve(root, normalised);
  // resolve() collapses "..", so this is the authoritative containment check.
  if (target !== root && !target.startsWith(root + sep)) return null;
  return target;
}

function etagFor(buffer) {
  return `"${createHash('sha256').update(buffer).digest('base64url').slice(0, 27)}"`;
}

/**
 * @param {import('fastify').FastifyInstance} app
 * @param {{root?: string, logger?: boolean}} [options]
 */
export async function registerConsole(app, options = {}) {
  const root = resolve(options.root ?? DEFAULT_ROOT);

  const sendFile = async (request, reply, filePath, { spa = false } = {}) => {
    let info;
    try {
      info = await stat(filePath);
    } catch {
      info = null;
    }

    // A directory or a missing file inside the console falls back to index.html
    // (the console is a single-page app and owns its own routing). A missing
    // *asset* must 404 instead of silently returning HTML.
    if (!info || info.isDirectory()) {
      if (!spa) return reply.callNotFound();
      filePath = join(root, 'index.html');
      info = await stat(filePath);
    }

    const ext = extname(filePath).toLowerCase();
    const contentType = CONTENT_TYPES[ext];
    if (!contentType) {
      // Never guess. An unknown extension is not part of the console.
      return reply.callNotFound();
    }

    const body = await readFile(filePath);
    const etag = etagFor(body);

    reply
      .header('content-type', contentType)
      .header('etag', etag)
      .header('x-content-type-options', 'nosniff')
      .header('referrer-policy', 'no-referrer')
      .header('x-frame-options', 'DENY')
      .header('content-security-policy', CONSOLE_CSP)
      .header('permissions-policy', 'geolocation=(), microphone=(), camera=()')
      .header('cross-origin-opener-policy', 'same-origin')
      .header('cache-control', ext === '.html' ? 'no-cache' : 'public, max-age=0, must-revalidate');

    if (request.headers['if-none-match'] === etag) {
      return reply.code(304).send();
    }
    return reply.send(body);
  };

  // The console root. Kept off the API prefix so a console route can never
  // shadow an API route.
  app.get('/', async (request, reply) => sendFile(request, reply, join(root, 'index.html'), { spa: true }));

  app.get('/*', async (request, reply) => {
    const urlPath = request.params['*'] ?? '';
    // Anything under the API prefix is not the console's business.
    if (urlPath.startsWith('api/')) return reply.callNotFound();

    const target = safeResolve(root, urlPath);
    if (!target) {
      request.log?.warn({ path: urlPath }, 'console path traversal attempt rejected');
      return reply.code(404).send({ error: { code: 'not_found', message: 'Not found.' } });
    }
    // A request for a real file serves it. A request that *looks* like a file
    // (has an extension) but does not exist must 404, not fall back to
    // index.html — otherwise a probe for /.env, /.git/config or a source map
    // gets a 200 with the app shell and looks like a successful leak to any
    // scanner watching status codes. Only extension-less paths are SPA routes.
    // Anything that looks like a file must be treated as one. `extname` alone
    // is not enough: a dotfile such as .env has no extension, so a probe for it
    // would otherwise fall through to the SPA shell and return 200 with the app
    // HTML — indistinguishable from a successful leak to a scanner that only
    // reads status codes.
    const base = target.split(sep).pop() ?? '';
    const looksLikeFile = Boolean(extname(target)) || base.startsWith('.') || base.includes('.');
    return sendFile(request, reply, target, { spa: !looksLikeFile });
  });
}
