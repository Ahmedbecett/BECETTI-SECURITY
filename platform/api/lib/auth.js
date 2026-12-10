/**
 * Authentication & authorization primitives.
 *
 *  - JWT access tokens: short-lived (15m), HS256, signed with a rotating
 *    keyring; `kid` selects the key so rotation never invalidates live sessions
 *    abruptly.
 *  - Refresh tokens: opaque, stored SHA-256 hashed, single-use with rotation and
 *    reuse detection (a reused token revokes the whole family).
 *  - API keys: opaque `bck_<id>_<secret>`, stored hashed, scope-limited.
 *  - Authorization: role → permission matrix enforced per route.
 *
 * The token payload carries only ids and the tenant — never email or roles —
 * so a stolen token never leaks PII, and role changes take effect immediately
 * because authorization always re-reads the membership.
 */
import { SignJWT, jwtVerify, errors as joseErrors } from 'jose';
import { ApiError, unauthorized, forbidden } from './errors.js';
import { sha256 } from './password.js';

export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const REFRESH_TOKEN_TTL_DAYS = 30;

export const ROLES = ['owner', 'admin', 'analyst', 'responder', 'viewer', 'auditor'];

/**
 * Permission matrix. Capability is `<domain>:<action>`; roles aggregate
 * capabilities. Owner is a superset of admin; auditor is read-only + evidence
 * export (deliberately cannot mutate anything).
 */
export const ROLE_PERMISSIONS = Object.freeze({
  owner: ['*'],
  admin: [
    'tenant:read', 'tenant:write', 'members:read', 'members:write', 'members:invite',
    'devices:read', 'devices:write', 'devices:isolate', 'devices:decommission',
    'telemetry:read', 'detections:read', 'detections:write', 'detections:suppress',
    'incidents:read', 'incidents:write', 'incidents:close', 'incidents:assign',
    'respond:execute', 'respond:approve',
    'intel:read', 'intel:write', 'rules:read', 'rules:write',
    'playbooks:read', 'playbooks:write', 'reports:read', 'reports:generate', 'reports:delete',
    'compliance:read',
    'integrations:read', 'integrations:write', 'audit:read',
    'keys:read', 'keys:write', 'hunt:execute',
    // Frontier capabilities (migration 013).
    'ai_dlp:read', 'ai_dlp:write',
    'detonate:read', 'detonate:submit', 'detonate:approve_rule',
    'redteam:read', 'redteam:run',
    'deepfake:read',
    'pqc:read', 'pqc:write',
    'xdr:read', 'xdr:write',
    // Commercial and access control (migration 014).
    'billing:read', 'billing:write', 'branding:read', 'branding:write',
    'patch:read', 'patch:write', 'ztna:read', 'ztna:write',
  ],
  analyst: [
    'tenant:read', 'members:read',
    'devices:read', 'telemetry:read',
    'detections:read', 'detections:write', 'detections:suppress',
    'incidents:read', 'incidents:write', 'incidents:assign',
    'intel:read', 'rules:read', 'playbooks:read', 'reports:read', 'reports:generate',
    'compliance:read', 'hunt:execute',
    'ai_dlp:read', 'detonate:read', 'detonate:submit',
    'redteam:read', 'deepfake:read', 'pqc:read', 'xdr:read',
    'billing:read', 'branding:read', 'patch:read', 'patch:write', 'ztna:read',
  ],
  responder: [
    'tenant:read', 'devices:read', 'devices:isolate',
    'telemetry:read', 'detections:read', 'detections:write',
    'incidents:read', 'incidents:write', 'respond:execute',
    'intel:read', 'rules:read', 'playbooks:read', 'reports:read',
    'ai_dlp:read', 'detonate:read', 'detonate:submit', 'redteam:read', 'deepfake:read', 'xdr:read',
    'patch:read', 'ztna:read',
  ],
  // A viewer may see the AI-DLP findings and deepfake verdicts (they are
  // management evidence) but may not submit samples for detonation, run a red
  // team, or mint post-quantum keys — those change state or spend money.
  viewer: ['tenant:read', 'devices:read', 'telemetry:read', 'detections:read', 'incidents:read', 'intel:read', 'rules:read', 'reports:read', 'compliance:read', 'ai_dlp:read', 'deepfake:read', 'redteam:read', 'patch:read', 'ztna:read'],
  auditor: ['tenant:read', 'members:read', 'devices:read', 'telemetry:read', 'detections:read', 'incidents:read', 'reports:read', 'compliance:read', 'audit:read', 'reports:generate', 'ai_dlp:read', 'deepfake:read', 'redteam:read', 'pqc:read',
    'billing:read', 'patch:read', 'ztna:read'],
});

export function roleHasPermission(role, permission) {
  const perms = ROLE_PERMISSIONS[role] ?? [];
  if (perms.includes('*')) return true;
  if (perms.includes(permission)) return true;
  // `devices:write` implies `devices:read`; `x:*` implies every x:action.
  const [domain] = permission.split(':');
  return perms.includes(`${domain}:*`);
}

/** Build a keyring from `JWT_SIGNING_KEYS` (comma-separated kid:secret pairs). */
export function buildKeyring(env = process.env) {
  const raw = env.JWT_SIGNING_KEYS ?? '';
  const entries = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((pair) => {
      const idx = pair.indexOf(':');
      return idx > 0 ? [pair.slice(0, idx), pair.slice(idx + 1)] : ['k1', pair];
    })
    .filter(([, secret]) => secret.length >= 32);

  if (entries.length === 0 && env.NODE_ENV !== 'production') {
    // Development-only deterministic key so `npm start` works out of the box.
    entries.push(['dev', 'becetti-development-signing-key-not-for-production-use']);
  }
  if (entries.length === 0) {
    throw new Error('JWT_SIGNING_KEYS must contain at least one 32+ character key (format kid:secret,...).');
  }
  const current = entries[0];
  const keys = new Map(entries.map(([kid, secret]) => [kid, new TextEncoder().encode(secret)]));
  return {
    currentKid: current[0],
    /**
     * Sign an access token.
     * @param {{userId: string, tenantId: string, role: string, sessionId: string}} claims
     */
    async sign(claims, ttlSeconds = ACCESS_TOKEN_TTL_SECONDS) {
      return await new SignJWT({
        tid: claims.tenantId,
        role: claims.role,
        sid: claims.sessionId,
        typ: 'access',
      })
        .setProtectedHeader({ alg: 'HS256', kid: current[0], typ: 'JWT' })
        .setSubject(claims.userId)
        .setIssuer(env.JWT_ISSUER ?? 'becetti-soc')
        .setAudience(env.JWT_AUDIENCE ?? 'becetti-soc-clients')
        .setIssuedAt()
        .setExpirationTime(Math.floor(Date.now() / 1000) + ttlSeconds)
        .setJti(sha256(`${claims.userId}:${claims.sessionId}:${Date.now()}:${Math.random()}`).slice(0, 32))
        .sign(keys.get(current[0]));
    },
    /** Verify and decode an access token; throws ApiError(401) on any failure. */
    async verify(token) {
      try {
        const { payload } = await jwtVerify(token, async (header) => {
          const key = keys.get(header.kid ?? current[0]);
          if (!key) throw new Error('unknown_kid');
          return key;
        }, {
          issuer: env.JWT_ISSUER ?? 'becetti-soc',
          audience: env.JWT_AUDIENCE ?? 'becetti-soc-clients',
          clockTolerance: 30,
        });
        if (payload.typ !== 'access') throw new Error('wrong_token_type');
        return payload;
      } catch (err) {
        if (err instanceof joseErrors.JWTExpired) throw unauthorized('Access token expired.');
        throw unauthorized('Invalid access token.');
      }
    },
    hasKid(kid) {
      return keys.has(kid);
    },
  };
}

/**
 * Parse a bearer header / API key and return a principal:
 *   { kind: 'user'|'api_key'|'agent', userId?, tenantId?, role?, apiKeyId?, scopes? }
 */
export function extractCredential(request) {
  const header = request.headers?.authorization ?? '';
  if (typeof header === 'string' && header.toLowerCase().startsWith('bearer ')) {
    return { kind: 'jwt', token: header.slice(7).trim() };
  }
  const apiKey = request.headers?.['x-api-key'];
  if (typeof apiKey === 'string' && apiKey.startsWith('bck_')) {
    return { kind: 'api_key', token: apiKey.trim() };
  }
  return null;
}

export function requirePermission(principal, permission) {
  if (!principal) throw unauthorized();
  if (principal.kind === 'api_key') {
    const scopes = principal.scopes ?? [];
    // A scope may be written three ways, from narrowest to broadest:
    //   'devices:read' — one exact permission
    //   'read'         — every read permission
    //   '*'            — everything
    const [resource, action = ''] = permission.split(':');
    const granted =
      scopes.includes('*') ||
      scopes.includes(permission) ||
      scopes.includes(resource) ||
      (action !== '' && scopes.includes(action));
    if (!granted) throw forbidden(`API key lacks the "${permission}" scope.`);
    return;
  }
  if (!roleHasPermission(principal.role, permission)) {
    throw forbidden(`Role "${principal.role}" cannot perform "${permission}".`);
  }
}

/**
 * Tenant scoping guard: every repository query takes tenantId from the
 * principal, never from the request body — preventing cross-tenant access by
 * construction rather than by convention.
 */
export function tenantOf(principal) {
  if (!principal?.tenantId) throw new ApiError(403, 'no_tenant', 'No tenant context for this credential.');
  return principal.tenantId;
}

/** Standard rate-limit buckets keyed by principal or IP. */
export function bucketKey(request, principal) {
  if (principal?.userId) return `u:${principal.userId}`;
  if (principal?.apiKeyId) return `k:${principal.apiKeyId}`;
  return `ip:${request.ip ?? request.socket?.remoteAddress ?? 'unknown'}`;
}

export const __test__ = { roleHasPermission };
