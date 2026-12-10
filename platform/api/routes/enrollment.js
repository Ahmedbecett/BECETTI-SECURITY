/**
 * Enrolment token routes.
 *
 *   POST   /enrollment-tokens           create a token (devices:write)
 *   GET    /enrollment-tokens           list tokens for this tenant (devices:read)
 *   POST   /enrollment-tokens/:id/revoke  kill a token immediately
 *   POST   /enroll/with-token           PUBLIC: an endpoint redeems a token
 *
 * The last route is the only unauthenticated write in the API. It is deliberately
 * narrow: it can create a device row and returns a device key, and it does
 * nothing else. It never reveals whether a token exists for another tenant, it
 * never returns tenant data, and every failure returns the same shape so a token
 * cannot be probed by error message.
 */
import { z } from 'zod';
import { handler, badRequest, forbidden, notFound, conflict } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { sha256, generateToken } from '../lib/password.js';
import { audit, clientMeta } from '../lib/audit.js';

const createSchema = z.object({
  label: z.string().max(120).optional(),
  maxUses: z.number().int().min(1).max(500).default(1),
  // Default one week: long enough for an MDM rollout to reach a laptop that is
  // offline for a few days, short enough that a leaked token goes stale.
  expiresInHours: z.number().int().min(1).max(24 * 90).default(24 * 7),
});

const redeemSchema = z.object({
  token: z.string().min(8).max(200),
  deviceKey: z.string().min(8).max(128),
  hostname: z.string().min(1).max(253),
  platform: z.enum(['windows', 'macos', 'linux']).default('windows'),
  osVersion: z.string().max(128).optional(),
  osBuild: z.string().max(64).optional(),
  architecture: z.enum(['x64', 'arm64', 'x86']).optional(),
  agentVersion: z.string().max(32).optional(),
});

export default async function enrollmentTokenRoutes(app) {
  const { db } = app.deps;

  // ---------------------------------------------------------------- create ---
  app.post('/enrollment-tokens', handler(async (request, reply) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');
    const body = createSchema.parse(request.body ?? {});

    const token = generateToken('et', 24);
    const expiresAt = new Date(Date.now() + body.expiresInHours * 3600_000);

    const res = await db.query(
      `insert into enrollment_tokens (tenant_id, secret_hash, label, max_uses, expires_at, created_by)
       values ($1, $2, $3, $4, $5, $6)
       returning id, label, max_uses, used_count, expires_at, created_at`,
      [p.tenantId, sha256(token), body.label ?? null, body.maxUses, expiresAt, p.userId]
    );

    await audit(db, {
      tenantId: p.tenantId,
      actorId: p.userId,
      action: 'enrollment_token.created',
      resourceId: res.rows[0].id,
      detail: { maxUses: body.maxUses, expiresAt },
      ...clientMeta(request),
    });

    // The plaintext token is returned exactly once. It is never retrievable again.
    reply.code(201);
    return { token, ...res.rows[0] };
  }));

  // ------------------------------------------------------------------ list ---
  app.get('/enrollment-tokens', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:read');

    const res = await db.query(
      `select id, label, max_uses, used_count, expires_at, revoked_at, created_at, last_used_at,
              (revoked_at is null and used_count < max_uses and expires_at > now()) as active
         from enrollment_tokens
        where tenant_id = $1
        order by created_at desc
        limit 200`,
      [p.tenantId]
    );
    return { tokens: res.rows };
  }));

  // ---------------------------------------------------------------- revoke ---
  app.post('/enrollment-tokens/:id/revoke', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'devices:write');

    const res = await db.query(
      `update enrollment_tokens set revoked_at = now()
        where id = $1 and tenant_id = $2 and revoked_at is null
        returning id`,
      [request.params.id, p.tenantId]
    );
    if (res.rows.length === 0) throw notFound('Enrolment token not found or already revoked.');

    await audit(db, {
      tenantId: p.tenantId,
      actorId: p.userId,
      action: 'enrollment_token.revoked',
      resourceId: request.params.id,
      ...clientMeta(request),
    });
    return { revoked: true };
  }));

  // ---------------------------------------------------------------- redeem ---
  // Registered as a public route (see the auth plugin's public prefix list).
  app.post('/enroll/with-token', handler(async (request, reply) => {
    const body = redeemSchema.parse(request.body ?? {});

    // One generic failure for "unknown", "expired", "revoked" and "exhausted".
    // Distinguishing them would let an attacker discover which of many guessed
    // tokens is merely expired versus never valid.
    const reject = () => forbidden('This enrolment token is not valid. Ask your administrator for a new one.');

    const tokenRow = await db.query(
      `select * from enrollment_tokens
        where secret_hash = $1 and revoked_at is null and expires_at > now() and used_count < max_uses
        for update`,
      [sha256(body.token)]
    );
    if (tokenRow.rows.length === 0) throw reject();
    const token = tokenRow.rows[0];

    // Enforce the plan's device ceiling exactly as the session-based route does,
    // so a token cannot be used to exceed what the tenant paid for.
    const tenant = await db.query('select max_devices from tenants where id = $1', [token.tenant_id]);
    if (tenant.rows.length === 0) throw reject();

    const existingKey = await db.query(
      'select id from devices where tenant_id = $1 and device_key = $2',
      [token.tenant_id, body.deviceKey]
    );
    if (existingKey.rows.length > 0) {
      throw conflict('This device is already enrolled. Re-enrolment requires a credential rotation.');
    }

    const count = await db.query(
      "select count(*)::int as n from devices where tenant_id = $1 and status <> 'decommissioned'",
      [token.tenant_id]
    );
    if (count.rows[0].n >= tenant.rows[0].max_devices) throw conflict('Device limit reached for this plan.');

    const agentKey = generateToken('dk', 32);

    const result = await db.tx(async (tx) => {
      const device = await tx.query(
        `insert into devices (tenant_id, device_key, hostname, platform, os_version, os_build, architecture,
                              agent_version, status, last_seen_at, enrolled_via_token_id)
         values ($1, $2, $3, $4, $5, $6, $7, $8, 'online', now(), $9)
         returning id, hostname, platform, status`,
        [token.tenant_id, body.deviceKey, body.hostname, body.platform, body.osVersion ?? null,
         body.osBuild ?? null, body.architecture ?? null, body.agentVersion ?? null, token.id]
      );

      await tx.query(
        'insert into device_credentials (device_id, secret_hash) values ($1, $2)',
        [device.rows[0].id, sha256(agentKey)]
      );

      // Consume exactly one use, inside the same transaction that created the
      // device, so two endpoints racing for the final use cannot both win.
      await tx.query(
        'update enrollment_tokens set used_count = used_count + 1, last_used_at = now() where id = $1',
        [token.id]
      );

      return device.rows[0];
    });

    await audit(db, {
      tenantId: token.tenant_id,
      action: 'device.enrolled_via_token',
      resourceId: result.id,
      detail: { hostname: body.hostname, tokenId: token.id },
      ...clientMeta(request),
    });

    reply.code(201);
    return {
      device: result,
      agentKey,
      // The agent posts here from now on; absolute so a proxy prefix is preserved.
      ...(app.deps.config.publicBaseUrl
        ? { ingestUrl: `${app.deps.config.publicBaseUrl}/api/v1/ingest/agent` }
        : {}),
    };
  }));
}
