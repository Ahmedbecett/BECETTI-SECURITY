/**
 * Fastify application factory.
 *
 * `buildApp(deps)` is side-effect free: it wires routes, auth, rate limiting and
 * error handling onto a fresh Fastify instance and returns it. The process
 * entry point (index.js) owns startup/shutdown; tests own their own instances.
 */
import Fastify from 'fastify';
import { ZodError } from 'zod';
import { ApiError, unauthorized, notFound, validationError } from './lib/errors.js';
import { buildKeyring, extractCredential } from './lib/auth.js';
import { createRateLimiter, POLICIES } from './lib/rate-limit.js';
import { configureChainSigner } from './lib/audit.js';
import { verifyPassword, sha256 } from './lib/password.js';
import { DetectionEngine } from './detection/engine.js';

import authRoutes from './routes/auth.js';
import tenantRoutes from './routes/tenants.js';
import deviceRoutes from './routes/devices.js';
import telemetryRoutes from './routes/telemetry.js';
import enrollmentRoutes from './routes/enrollment.js';
import partnerRoutes from './routes/partners.js';
import detectionRoutes from './routes/detections.js';
import incidentRoutes from './routes/incidents.js';
import intelRoutes from './routes/intel.js';
import huntRoutes from './routes/hunt.js';
import ruleRoutes from './routes/rules.js';
import playbookRoutes from './routes/playbooks.js';
import reportRoutes from './routes/reports.js';
import complianceRoutes from './routes/compliance.js';
import integrationRoutes from './routes/integrations.js';
import adminRoutes from './routes/admin.js';
import dashboardRoutes from './routes/dashboard.js';
import socRoutes from './routes/soc.js';
import healthRoutes from './routes/health.js';
import { registerConsole } from './lib/static-console.js';
import frontierRoutes from './routes/frontier.js';
import enterpriseRoutes from './routes/enterprise.js';

/**
 * @param {{
 *   config: ReturnType<import('./lib/config.js').loadConfig>,
 *   db: object,
 *   cryptoBox: object,
 *   logger?: object|boolean,
 *   engine?: DetectionEngine,
 *   deliverWebhook?: Function,
 * }} deps
 */
export async function buildApp(deps) {
  const { config, db, cryptoBox } = deps;

  const app = Fastify({
    logger: deps.logger ?? { level: config.logLevel },
    trustProxy: config.trustProxy,
    bodyLimit: config.limits.maxBodyBytes,
    disableRequestLogging: config.production,
    genReqId: () => cryptoRandomId(),
  });

  // Bind the audit hash chain to the encrypted-confidentiality key so every
  // entry is authenticated, not merely hashed (a plain SHA-256 chain can be
  // recomputed by anyone who can write to the table).
  configureChainSigner((material) => cryptoBox.sign(material));

  app.decorate('deps', {
    config,
    db,
    cryptoBox,
    engine: deps.engine ?? new DetectionEngine(),
    keyring: buildKeyring(envProxyFromConfig(config)),
    // Callers (tests, load tests, dedicated deployments) may inject their own
    // limiter; otherwise use the production default.
    rateLimiter: deps.rateLimiter ?? createRateLimiter({ capacity: 240, refillPerSecond: 4 }),
    deliverWebhook: deps.deliverWebhook,
    replicas: deps.replicas ?? {},
  });

  // ------------------------------------------------------------------ CORS --
  // Explicit allow-list in production; reflect localhost in development only.
  app.addHook('onRequest', async (request, reply) => {
    const origin = request.headers.origin;
    if (!origin) return;
    const allowed =
      config.corsOrigins.includes(origin) ||
      (!config.production && /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$/.test(origin)) ||
      (!config.production && origin.endsWith('.e2b.app'));
    if (!allowed) {
      request.log?.warn({ origin }, 'blocked cross-origin request');
      return reply.code(403).send({ error: { code: 'origin_not_allowed', message: 'Origin is not allowed.' } });
    }
    reply.header('access-control-allow-origin', origin);
    reply.header('vary', 'Origin');
    reply.header('access-control-allow-credentials', 'true');
  });

  app.options('*', async (request, reply) => {
    reply
      .header('access-control-allow-methods', 'GET,POST,PATCH,PUT,DELETE,OPTIONS')
      .header('access-control-allow-headers', 'authorization,content-type,x-api-key,x-request-id,idempotency-key')
      .header('access-control-max-age', '600')
      .code(204)
      .send();
  });

  // ------------------------------------------------------ security headers --
  app.addHook('onSend', async (request, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('x-request-id', request.id);
    reply.header('permissions-policy', 'geolocation=(), microphone=(), camera=()');
    if (config.production) reply.header('strict-transport-security', 'max-age=31536000; includeSubDomains');
    return payload;
  });

  // ------------------------------------------------- auth + rate limiting ---
  //
  // Public route prefixes never require a credential. Everything else resolves
  // a principal (JWT user or API key) and exposes it as request.principal.
  // The pattern the console's wildcard route is registered under.
  const CONSOLE_CATCH_ALL = '/*';

  const PUBLIC_PREFIXES = [
    '/health',
    '/api/v1/health',
    '/api/v1/version',
    '/api/v1/auth/register',
    '/api/v1/auth/login',
    '/api/v1/auth/refresh',
    '/api/v1/auth/mfa/verify',
    '/api/v1/auth/password/forgot',
    '/api/v1/auth/password/reset',
    '/api/v1/invitations/accept',
    '/api/v1/ingest/agent',
    // A machine that has never been seen has no key yet, so redeeming an
    // enrolment token cannot require one. The token *is* the credential;
    // the route validates it before creating anything.
    '/api/v1/enroll/with-token',
  ];

  // Endpoints where an enrolled agent authenticates with its own key.
  const AGENT_PREFIXES = ['/api/v1/devices/', '/api/v1/ingest/'];

  const isPublic = (url) => {
    const path = (url ?? '').split('?')[0];
    return PUBLIC_PREFIXES.some((p) => path === p || path.startsWith(`${p}/`));
  };

  app.addHook('onRequest', async (request, reply) => {
    request.principal = null;

    // Rate limit every request; auth-sensitive routes get their own presets.
    const bucketKeyIp = `ip:${request.ip ?? 'unknown'}`;
    const preset = request.url?.startsWith('/api/v1/auth/') || request.url?.startsWith('/api/v1/invitations/')
      ? 'auth'
      : request.url?.startsWith('/api/v1/ingest/')
        ? 'ingest'
        : request.url?.startsWith('/api/v1/hunt')
          ? 'search'
          : 'default';
    const bucket = request.url?.startsWith('/api/v1/auth/login') || request.url?.startsWith('/api/v1/auth/password')
      ? 'password'
      : preset;
    const limit = app.deps.rateLimiter.check(bucketKeyIp, bucket, 1);
    if (!limit.allowed) {
      reply
        .header('retry-after', String(limit.retryAfterSeconds))
        .header('x-ratelimit-limit', String(limit.limit))
        .header('x-ratelimit-remaining', '0');
      throw new ApiError(429, 'rate_limited', 'Rate limit exceeded. Retry later.', {
        retryAfterSeconds: limit.retryAfterSeconds,
      });
    }
    reply.header('x-ratelimit-limit', String(limit.limit));
    reply.header('x-ratelimit-remaining', String(limit.remaining));

    if (isPublic(request.url) || request.method === 'OPTIONS') return;

    // Agent-facing endpoints authenticate with `x-agent-key` inside the route
    // (the key is bound to one device). Demanding a user bearer token here would
    // make agent check-in impossible.
    if (request.headers['x-agent-key'] && AGENT_PREFIXES.some((p) => (request.url ?? '').split('?')[0].startsWith(p))) {
      return;
    }

    // Routes that were never registered should 404, not 401: an unknown URL is
    // not an authentication problem. `request.routeOptions.url` holds the
    // matched route *pattern* (e.g. '/api/v1/devices/:id'), so parameterised
    // routes are recognised correctly — unlike a literal-URL lookup.
    if (!request.routeOptions?.url) return;

    // The console serves static files and the SPA shell. Anything outside the
    // API prefix is not an authenticated resource — the console's own JS
    // authenticates every API call it makes, so the shell itself carries no
    // authority and demanding a bearer token for "/" would lock the login
    // screen out.
    const pathOnly = (request.url ?? '').split('?')[0];
    if (!pathOnly.startsWith('/api/')) return;

    // The console's catch-all also matches an unregistered path under /api/.
    // Those must 404 as JSON, not 401: a mistyped endpoint is not an auth
    // failure. Only a genuinely registered route reaches the credential check.
    if (request.routeOptions.url === CONSOLE_CATCH_ALL) return;

    const cred = extractCredential(request);
    if (!cred) throw unauthorized('Provide a bearer token or X-API-Key.');

    if (cred.kind === 'jwt') {
      const payload = await app.deps.keyring.verify(cred.token);
      // Confirm access still exists and is active: revocation is immediate even
      // while the access token is valid.
      //
      // Two ways to hold access to a tenant:
      //   1. A direct membership (the customer's own staff).
      //   2. Membership of the MSSP partner that manages the tenant, when the
      //      customer has left partner access enabled.
      //
      // The partner path resolves to the same principal shape, so downstream
      // routes need no awareness of it. Critically, the *partner's* role is
      // mapped onto a least-privilege customer role here rather than being
      // passed through: a partner_admin must not silently become owner of every
      // customer tenant, or the customer could never outvote their provider.
      const res = await db.query(
        `select m.role, m.status, u.status as user_status, u.mfa_enabled, u.is_platform_admin,
                t.managed_by_partner_id, t.partner_access_enabled,
                pm.role as partner_role, p.status as partner_status
           from users u
           left join memberships m on m.user_id = u.id and m.tenant_id = $2
           left join tenants t on t.id = $2
           left join partner_members pm on pm.user_id = u.id and pm.status = 'active'
                and pm.partner_id = t.managed_by_partner_id
           left join partners p on p.id = pm.partner_id
          where u.id = $1`,
        [payload.sub, payload.tid]
      );
      const row = res.rows[0];
      if (!row || row.user_status !== 'active') {
        throw unauthorized('Session is no longer valid.');
      }

      const hasMembership = row.role && row.status === 'active';
      const hasPartnerAccess =
        row.partner_role &&
        row.partner_status === 'active' &&
        row.managed_by_partner_id &&
        row.partner_access_enabled !== false;

      if (!hasMembership && !hasPartnerAccess) {
        throw unauthorized('Membership is no longer active.');
      }

      // Mirrors mapPartnerRole() in routes/auth.js. Never admin/owner: those
      // carry members:write and tenant:write, so a provider could add its own
      // staff to the customer tenant or alter the customer's settings. See the
      // longer note there.
      const PARTNER_ROLE_MAP = {
        partner_admin: 'responder',
        partner_analyst: 'responder',
        partner_viewer: 'viewer',
      };

      const effectiveRole = hasMembership ? row.role : PARTNER_ROLE_MAP[row.partner_role];

      request.principal = {
        kind: 'user',
        userId: payload.sub,
        tenantId: payload.tid,
        role: effectiveRole,
        sessionId: payload.sid,
        isPlatformAdmin: row.is_platform_admin === true,
        mfaEnabled: row.mfa_enabled === true,
        // Records that this request is acting through partner reach, so audit
        // entries and any stricter route can tell the two apart.
        viaPartner: !hasMembership && hasPartnerAccess,
        partnerRole: hasMembership ? null : row.partner_role,
      };
      return;
    }

    // API key path
    const hash = sha256(cred.token);
    const res = await db.query(
      `select id, tenant_id, scopes, expires_at, revoked_at from api_keys where key_hash = $1`,
      [hash]
    );
    const key = res.rows[0];
    if (!key || key.revoked_at || (key.expires_at && new Date(key.expires_at) < new Date())) {
      throw unauthorized('Invalid or expired API key.');
    }
    request.principal = {
      kind: 'api_key',
      apiKeyId: key.id,
      tenantId: key.tenant_id,
      role: 'admin',
      scopes: key.scopes,
    };
    // Touch last_used_at without blocking the request path.
    db.query(`update api_keys set last_used_at = now() where id = $1`, [key.id]).catch(() => {});
  });

  // --------------------------------------------------------- error contract --
  app.setErrorHandler((error, request, reply) => {
    if (error instanceof ZodError) {
      const e = validationError(error);
      return reply.code(e.status).send({ error: { code: e.code, message: e.message, details: e.details } });
    }
    if (error instanceof ApiError) {
      return reply.code(error.status).send({
        error: { code: error.code, message: error.message, ...(error.details ? { details: error.details } : {}) },
      });
    }
    if (error.validation) {
      return reply.code(400).send({ error: { code: 'validation_failed', message: error.message } });
    }
    if (error.statusCode === 413) {
      return reply.code(413).send({ error: { code: 'payload_too_large', message: 'Request body exceeds the configured limit.' } });
    }
    request.log?.error({ err: error }, 'unhandled error');
    return reply.code(500).send({ error: { code: 'internal_error', message: 'Internal server error.' } });
  });

  // ---------------------------------------------------------------- routes --
  await app.register(healthRoutes, { prefix: '/api/v1' });
  await app.register(healthRoutes, { prefix: '/' });
  await app.register(authRoutes, { prefix: '/api/v1/auth' });
  await app.register(tenantRoutes, { prefix: '/api/v1' });
  await app.register(deviceRoutes, { prefix: '/api/v1/devices' });
  await app.register(telemetryRoutes, { prefix: '/api/v1' });
  await app.register(enrollmentRoutes, { prefix: '/api/v1' });
  await app.register(partnerRoutes, { prefix: '/api/v1' });
  await app.register(detectionRoutes, { prefix: '/api/v1/detections' });
  await app.register(incidentRoutes, { prefix: '/api/v1/incidents' });
  await app.register(intelRoutes, { prefix: '/api/v1/intel' });
  await app.register(huntRoutes, { prefix: '/api/v1/hunt' });
  await app.register(ruleRoutes, { prefix: '/api/v1/rules' });
  await app.register(playbookRoutes, { prefix: '/api/v1/playbooks' });
  await app.register(reportRoutes, { prefix: '/api/v1/reports' });
  await app.register(complianceRoutes, { prefix: '/api/v1/compliance' });
  await app.register(integrationRoutes, { prefix: '/api/v1/integrations' });
  await app.register(adminRoutes, { prefix: '/api/v1/admin' });
  await app.register(dashboardRoutes, { prefix: '/api/v1/dashboard' });
  await app.register(socRoutes, { prefix: '/api/v1/soc' });
  await app.register(frontierRoutes, { prefix: '/api/v1' });
  await app.register(enterpriseRoutes, { prefix: '/api/v1' });

  // ------------------------------------------------------------------ console --
  // Registered after every API route so a broad "/" and "/*" handler can never
  // shadow an endpoint. The not-found handler below must stay last: it answers
  // API 404s as JSON while the console answers its own routes with index.html.
  //
  // Serving the console needs no credential: it is static files, and the login
  // screen is one of them. Every request it makes is authenticated by the API,
  // so the shell itself carries no authority.
  await registerConsole(app, { root: deps.consoleRoot });

  app.setNotFoundHandler((request, reply) => {
    reply.code(404).send({ error: { code: 'not_found', message: `No route for ${request.method} ${request.url.split('?')[0]}` } });
  });

  return app;
}

/** Allow injecting config-derived JWT settings without mutating process.env. */
function envProxyFromConfig(config) {
  return {
    JWT_SIGNING_KEYS: config.jwt.keys,
    JWT_ISSUER: config.jwt.issuer,
    JWT_AUDIENCE: config.jwt.audience,
    NODE_ENV: config.nodeEnv,
  };
}

function cryptoRandomId() {
  return `req_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;
}

export { verifyPassword, POLICIES };
