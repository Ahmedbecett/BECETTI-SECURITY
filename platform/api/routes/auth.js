/**
 * Authentication routes.
 *
 *   POST /register            create account + first tenant (owner)
 *   POST /login               password (+ MFA step-up when enabled)
 *   POST /mfa/verify          complete login with TOTP or recovery code
 *   POST /mfa/enroll          start TOTP enrollment (auth required)
 *   POST /mfa/activate        confirm enrollment with a code
 *   POST /mfa/disable         disable MFA (password + code required)
 *   POST /refresh             rotate refresh token (reuse detection)
 *   POST /logout              revoke the presented refresh token
 *   POST /logout-all          revoke every session for the user
 *   GET  /me                  current account, tenants, permissions
 *   GET  /sessions            active sessions
 *   DELETE /sessions/:id      revoke one session
 *   POST /password/change     change password (history enforced)
 *   POST /password/forgot     request reset token (always 200)
 *   POST /password/reset      consume reset token
 */
import { z } from 'zod';
import { handler, badRequest, unauthorized, conflict, tooManyRequests, notFound, forbidden } from '../lib/errors.js';
import {
  validatePassword,
  estimateStrength,
  hashPassword,
  verifyPassword,
  generateToken,
  sha256,
} from '../lib/password.js';
import {
  generateSecret,
  verifyTotp,
  provisioningUri,
  generateRecoveryCodes,
} from '../lib/totp.js';
import { ACCESS_TOKEN_TTL_SECONDS, REFRESH_TOKEN_TTL_DAYS, ROLE_PERMISSIONS } from '../lib/auth.js';
import { audit, clientMeta } from '../lib/audit.js';

const emailSchema = z.string().email().max(256).transform((s) => s.trim().toLowerCase());
const passwordSchema = z.string().min(1).max(128);

const registerSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  displayName: z.string().min(1).max(120).optional(),
  organization: z.string().min(2).max(120).optional(),
  tenantSlug: z
    .string()
    .regex(/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/, 'slug must be 3-64 lowercase alphanumeric characters or dashes')
    .optional(),
  acceptTerms: z.literal(true),
});

const loginSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  tenantSlug: z.string().optional(),
});

/**
 * Fallback only. Plan limits live in the `plan_limits` table so pricing can
 * change without a deploy; this constant exists so registration still works if
 * that table is somehow unreadable, and must match the 'free' row.
 */
const PLAN_LIMITS_FALLBACK = {
  free: { devices: 25, seats: 10, retention: 90 },
};

export default async function authRoutes(app) {
  const { db, cryptoBox, config } = app.deps;

  // ------------------------------------------------------------- helpers ---
  const issueTokens = async (request, { userId, tenantId, role, userAgent }) => {
    const sessionId = generateToken('ses');
    const accessToken = await app.deps.keyring.sign({ userId, tenantId, role, sessionId });
    const refreshRaw = generateToken('rft');
    const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 86_400_000);
    const { ip } = clientMeta(request);
    await db.query(
      `insert into refresh_tokens (user_id, token_hash, user_agent, ip_address, expires_at)
       values ($1, $2, $3, $4, $5)`,
      [userId, sha256(refreshRaw), userAgent ?? null, ip, expiresAt]
    );
    return {
      accessToken,
      refreshToken: refreshRaw,
      tokenType: 'Bearer',
      expiresIn: ACCESS_TOKEN_TTL_SECONDS,
      accessExpiresAt: new Date(Date.now() + ACCESS_TOKEN_TTL_SECONDS * 1000).toISOString(),
      refreshExpiresAt: expiresAt.toISOString(),
      sessionId,
      tenantId,
      role,
    };
  };

  const uniqueSlug = async (base) => {
    let slug = base;
    for (let i = 0; i < 50; i++) {
      const hit = await db.query('select 1 from tenants where slug = $1', [slug]);
      if (hit.rows.length === 0) return slug;
      slug = `${base}-${Math.random().toString(36).slice(2, 6)}`;
    }
    throw conflict('Could not allocate a unique tenant slug.');
  };

  const checkLocked = async (user) => {
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      throw tooManyRequests('Account temporarily locked after repeated failed logins.', {
        lockedUntil: user.locked_until,
      });
    }
  };

  const recordFailure = async (userId) => {
    await db.query(
      `update users set failed_logins = failed_logins + 1,
         locked_until = case when failed_logins + 1 >= 8 then now() + interval '15 minutes' else locked_until end
       where id = $1`,
      [userId]
    );
  };

  // ------------------------------------------------------------ register ---
  app.post('/register', handler(async (request, reply) => {
    const body = registerSchema.parse(request.body ?? {});
    const pwProblem = validatePassword(body.password, body.email);
    if (pwProblem) throw badRequest(`Password rejected: ${pwProblem}.`, { reason: pwProblem });

    const existing = await db.query('select id from users where lower(email) = $1', [body.email]);
    if (existing.rows.length > 0) throw conflict('An account with this email already exists.');

    const rawSlug = (body.organization ?? body.email.split('@')[0])
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 50) || 'workspace';
    const baseSlug = body.tenantSlug ?? rawSlug;
    const slug = await uniqueSlug(baseSlug.length >= 3 ? baseSlug : `${baseSlug}-org`);
    const plan = await db.query(
      `select max_devices, max_seats, telemetry_days from plan_limits where plan = 'free'`
    ).catch(() => ({ rows: [] }));
    const limits = plan.rows[0]
      ? { devices: plan.rows[0].max_devices, seats: plan.rows[0].max_seats, retention: plan.rows[0].telemetry_days }
      : PLAN_LIMITS_FALLBACK.free;
    const displayName = body.displayName ?? body.email.split('@')[0];

    const result = await db.tx(async (tx) => {
      const user = await tx.query(
        `insert into users (email, password_hash, display_name) values ($1, $2, $3)
         returning id, email, display_name, created_at`,
        [body.email, await hashPassword(body.password), displayName]
      );
      const tenant = await tx.query(
        `insert into tenants (slug, name, plan, max_devices, max_seats, telemetry_retention_days)
         values ($1, $2, 'free', $3, $4, $5)
         returning id, slug, name, plan, created_at`,
        [slug, (body.organization ?? displayName).slice(0, 120), limits.devices, limits.seats, limits.retention]
      );
      await tx.query(
        `insert into memberships (tenant_id, user_id, role) values ($1, $2, 'owner')`,
        [tenant.rows[0].id, user.rows[0].id]
      );
      await tx.query(
        `insert into subscriptions (tenant_id, plan, status, seats, devices) values ($1, 'free', 'active', 1, 0)`,
        [tenant.rows[0].id]
      );
      return { user: user.rows[0], tenant: tenant.rows[0] };
    });

    await audit(db, {
      tenantId: result.tenant.id,
      actorId: result.user.id,
      action: 'auth.register',
      resourceType: 'user',
      resourceId: result.user.id,
      detail: { email: result.user.email },
      ...clientMeta(request),
    });

    const tokens = await issueTokens(request, {
      userId: result.user.id,
      tenantId: result.tenant.id,
      role: 'owner',
      userAgent: request.headers['user-agent'],
    });

    reply.code(201);
    return {
      user: {
        id: result.user.id,
        email: result.user.email,
        displayName: result.user.display_name,
      },
      tenant: {
        id: result.tenant.id,
        slug: result.tenant.slug,
        name: result.tenant.name,
        plan: result.tenant.plan,
      },
      ...tokens,
    };
  }));

  // --------------------------------------------------------------- login ---
  app.post('/login', handler(async (request, reply) => {
    const body = loginSchema.parse(request.body ?? {});
    const res = await db.query(
      `select id, email, password_hash, display_name, status, mfa_enabled, failed_logins, locked_until
       from users where lower(email) = $1`,
      [body.email]
    );
    const user = res.rows[0];

    // Uniform failure message + dummy hash compare to avoid user enumeration.
    const DUMMY = '$scrypt$N=16384,r=8,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==';
    const ok = user ? await verifyPassword(body.password, user.password_hash ?? DUMMY) : await verifyPassword(body.password, DUMMY);
    if (!user || !ok || user.status !== 'active') {
      if (user) await recordFailure(user.id);
      await audit(db, {
        actorType: 'user',
        actorId: user?.id ?? null,
        action: 'auth.login_failed',
        detail: { email: body.email },
        ...clientMeta(request),
      });
      throw unauthorized('Invalid email or password.');
    }
    await checkLocked(user);

    // Pick the tenant: explicit slug, or the user's single active membership.
    const memberships = await db.query(
      `select t.id, t.slug, t.name, m.role
       from memberships m join tenants t on t.id = m.tenant_id
       where m.user_id = $1 and m.status = 'active' and t.status = 'active'
       order by m.created_at asc`,
      [user.id]
    );
    if (memberships.rows.length === 0) throw forbidden('Account has no active workspace.');
    let membership = memberships.rows[0];
    if (body.tenantSlug) {
      const match = memberships.rows.find((m) => m.slug === body.tenantSlug);
      if (!match) throw forbidden('No membership in that workspace.');
      membership = match;
    }

    await db.query('update users set failed_logins = 0, locked_until = null where id = $1', [user.id]);

    if (user.mfa_enabled) {
      // Short-lived MFA challenge token; password verified but no session yet.
      const challenge = await app.deps.keyring.sign(
        { userId: user.id, tenantId: membership.id, role: membership.role, sessionId: 'mfa-challenge' },
        300
      );
      reply.code(200);
      return { mfaRequired: true, mfaToken: challenge, tenantId: membership.id, tenantSlug: membership.slug };
    }

    await db.query('update users set last_login_at = now() where id = $1', [user.id]);
    await audit(db, {
      tenantId: membership.id,
      actorId: user.id,
      action: 'auth.login',
      ...clientMeta(request),
    });

    const tokens = await issueTokens(request, {
      userId: user.id,
      tenantId: membership.id,
      role: membership.role,
      userAgent: request.headers['user-agent'],
    });
    return {
      user: { id: user.id, email: user.email, displayName: user.display_name },
      tenant: { id: membership.id, slug: membership.slug, name: membership.name },
      ...tokens,
    };
  }));

  /**
   * A partner's role is not a customer's role. Mapping it here — in one place —
   * stops a provider's administrator from inheriting owner rights inside a
   * customer tenant, which is the objection every security questionnaire raises
   * about MSSP access.
   */
  const mapPartnerRole = (partnerRole) => {
    switch (partnerRole) {
      // Deliberately never 'admin' or 'owner'. Those roles carry members:write,
      // tenant:write and keys:write, which would let a provider add its own
      // people to the customer, change the customer's plan settings, or mint API
      // keys — i.e. it could entrench itself. A provider's administrator gets the
      // ability to *do* SOC work (responder), not to *own* the workspace.
      // Anything a partner admin needs beyond containment is a support request to
      // the customer, which is the correct power balance for an MSSP.
      case 'partner_admin': return 'responder';
      case 'partner_analyst': return 'responder';
      case 'partner_viewer': return 'viewer';
      default: return 'viewer';
    }
  };

  // ----------------------------------------------------------- workspaces ---
  // A consultant or MSSP analyst belongs to several customers at once. Without
  // these two routes such a user can only ever use whichever workspace happened
  // to be oldest, which makes the multi-tenant design useless for the one buyer
  // who needs it most. `login?tenantSlug=` exists but requires re-authenticating
  // (and re-entering MFA) to move between customers.

  /**
   * Every active workspace this user can reach. Deliberately cheap and safe to
   * call on app start: it returns no tenant data beyond name/slug/role.
   */
  app.get('/workspaces', handler(async (request) => {
    const p = request.principal;
    // Direct memberships first: those are the user's own workspace. Partner-
    // managed customers follow, flagged as such so the UI can group them under
    // their provider rather than mixing twenty customers into one flat list.
    const res = await db.query(
      `select t.id, t.slug, t.name, t.plan, t.status, m.role, m.created_at,
              null::text as partner_name, null::text as partner_role
         from memberships m join tenants t on t.id = m.tenant_id
        where m.user_id = $1 and m.status = 'active' and t.status = 'active'
       union all
       select t.id, t.slug, t.name, t.plan, t.status, null as role, pm.created_at,
              p.name as partner_name, pm.role as partner_role
         from partner_members pm
         join partners p on p.id = pm.partner_id
         join tenants t on t.managed_by_partner_id = p.id
        where pm.user_id = $1 and pm.status = 'active' and p.status = 'active'
          and t.status = 'active' and t.partner_access_enabled = true
          and not exists (select 1 from memberships m2
                           where m2.tenant_id = t.id and m2.user_id = $1 and m2.status = 'active')
        order by created_at asc`,
      [p.userId]
    );
    return {
      workspaces: res.rows.map((r) => ({
        id: r.id,
        slug: r.slug,
        name: r.name,
        plan: r.plan,
        role: r.role ?? mapPartnerRole(r.partner_role),
        viaPartner: r.partner_name !== null,
        partnerName: r.partner_name,
        current: r.id === p.tenantId,
      })),
    };
  }));

  /**
   * Switch the active workspace.
   *
   * Returns a *new* access token bound to the target tenant plus a fresh refresh
   * token, and revokes the refresh token presented alongside the call. Rotating
   * rather than mutating the session means:
   *
   *   * a stolen access token keeps only the permissions it was minted with and
   *     cannot be replayed against a different customer's tenant;
   *   * the membership is re-checked at switch time, so a role removed five
   *     minutes ago cannot be carried into the new workspace;
   *   * the old refresh token cannot mint a token for the tenant it was not
   *     issued under.
   */
  app.post('/workspaces/:tenantId/switch', handler(async (request) => {
    const p = request.principal;
    const { tenantId } = z.object({ tenantId: z.string().uuid() }).parse(request.params);
    const body = z.object({ refreshToken: z.string().min(10).optional() }).parse(request.body ?? {});

    if (tenantId === p.tenantId) {
      throw conflict('You are already working in this workspace.');
    }

    // Re-read the membership now. Trusting the claim in the current token would
    // let a user switch into a tenant whose access was revoked after login.
    const res = await db.query(
      `select m.role as member_role, t.slug, t.name, t.status, u.status as user_status, u.mfa_enabled,
              t.managed_by_partner_id, t.partner_access_enabled,
              pm.role as partner_role, p.status as partner_status
         from tenants t
         join users u on u.id = $1
         left join memberships m on m.tenant_id = t.id and m.user_id = u.id and m.status = 'active'
         left join partner_members pm on pm.user_id = u.id and pm.status = 'active'
              and pm.partner_id = t.managed_by_partner_id
         left join partners p on p.id = pm.partner_id
        where t.id = $2`,
      [p.userId, tenantId]
    );
    const row = res.rows[0];
    const partnerOk = row?.partner_role && row.partner_status === 'active'
      && row.managed_by_partner_id && row.partner_access_enabled !== false;
    if (!row || row.status !== 'active' || row.user_status !== 'active'
        || (!row.member_role && !partnerOk)) {
      // Same message whether the tenant is unknown or forbidden: a switch attempt
      // must not reveal which workspaces exist.
      throw forbidden('You do not have access to that workspace.');
    }
    const effectiveRole = row.member_role ?? mapPartnerRole(row.partner_role);

    // Require MFA re-assertion for users who have it enabled: switching customer
    // context is exactly the moment a stolen session is most valuable.
    if (row.mfa_enabled) {
      const recent = await db.query(
        `select 1 from audit_log
          where actor_id = $1 and action in ('auth.mfa_verified','auth.workspace_switched')
            and created_at > now() - interval '15 minutes' limit 1`,
        [p.userId]
      ).catch(() => ({ rows: [{ '?column?': 1 }] }));
      if (recent.rows.length === 0) {
        throw forbidden('Re-authenticate with MFA before switching workspace.');
      }
    }

    // Kill the refresh token that came with this session so the old context
    // cannot be refreshed back into existence.
    if (body.refreshToken) {
      await db.query(
        'update refresh_tokens set revoked_at = now() where token_hash = $1 and user_id = $2 and revoked_at is null',
        [sha256(body.refreshToken), p.userId]
      );
    }

    const tokens = await issueTokens(request, {
      userId: p.userId,
      tenantId,
      role: effectiveRole,
      userAgent: request.headers['user-agent'],
    });

    await audit(db, {
      tenantId,
      actorId: p.userId,
      action: 'auth.workspace_switched',
      detail: { from: p.tenantId, to: tenantId },
      ...clientMeta(request),
    });

    return {
      tenant: {
        id: tenantId,
        slug: row.slug,
        name: row.name,
        role: effectiveRole,
        viaPartner: !row.member_role,
      },
      ...tokens,
    };
  }));

  // ---------------------------------------------------------- mfa verify ---
  app.post('/mfa/verify', handler(async (request) => {
    const body = z.object({ mfaToken: z.string().min(10), code: z.string().min(6).max(12) }).parse(request.body ?? {});
    let payload;
    try {
      payload = await app.deps.keyring.verify(body.mfaToken);
    } catch {
      throw unauthorized('MFA challenge expired. Sign in again.');
    }
    const userRes = await db.query(
      'select id, email, display_name, mfa_enabled, mfa_secret_enc, password_history from users where id = $1',
      [payload.sub]
    );
    const user = userRes.rows[0];
    if (!user?.mfa_enabled) throw unauthorized('MFA is not enabled for this account.');

    const secret = cryptoBox.decrypt(user.mfa_secret_enc);
    const totpResult = verifyTotp(secret, body.code);
    let accepted = totpResult.valid;

    if (!accepted) {
      // Recovery code path: format XXXXX-XXXXX, stored hashed in password_history? No —
      // recovery codes are stored in the user row's password_history replacement:
      // we use a dedicated jsonb column mfa_recovery hashes.
      const recovery = await db.query(
        'select mfa_recovery from users where id = $1',
        [user.id]
      );
      const hashes = Array.isArray(recovery.rows[0]?.mfa_recovery) ? recovery.rows[0].mfa_recovery : [];
      const codeHash = sha256(body.code.toUpperCase());
      if (hashes.includes(codeHash)) {
        accepted = true;
        await db.query(
          `update users set mfa_recovery = (select coalesce(jsonb_agg(x), '[]'::jsonb) from jsonb_array_elements_text(mfa_recovery) x where x <> $2) where id = $1`,
          [user.id, codeHash]
        );
      }
    }
    if (!accepted) throw unauthorized('Invalid authentication code.');

    const membershipRes = await db.query(
      `select m.id, m.role, t.slug, t.name from memberships m join tenants t on t.id = m.tenant_id
       where m.user_id = $1 and m.tenant_id = $2 and m.status = 'active'`,
      [user.id, payload.tid]
    );
    const membership = membershipRes.rows[0];
    if (!membership) throw forbidden('No membership in that workspace.');

    await audit(db, { tenantId: membership.id, actorId: user.id, action: 'auth.mfa_verified', ...clientMeta(request) });
    return await issueTokens(request, {
      userId: user.id,
      tenantId: membership.id,
      role: membership.role,
      userAgent: request.headers['user-agent'],
    });
  }));

  // ---------------------------------------------------------- mfa enroll ---
  app.post('/mfa/enroll', handler(async (request) => {
    const p = request.principal;
    if (!p?.userId) throw unauthorized();
    const userRes = await db.query('select email, mfa_enabled from users where id = $1', [p.userId]);
    const user = userRes.rows[0];
    if (!user) throw notFound('User not found.');
    if (user.mfa_enabled) throw conflict('MFA is already enabled. Disable it first.');

    const secret = generateSecret();
    // Store the pending secret encrypted; activation sets mfa_enabled.
    await db.query('update users set mfa_secret_enc = $2 where id = $1', [p.userId, cryptoBox.encrypt(secret)]);
    return {
      secret,
      otpauthUri: provisioningUri({ secret, email: user.email }),
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      instructions: 'Add the secret to your authenticator app, then POST the 6-digit code to /mfa/activate.',
    };
  }));

  app.post('/mfa/activate', handler(async (request) => {
    const p = request.principal;
    const body = z.object({ code: z.string().length(6) }).parse(request.body ?? {});
    const res = await db.query('select email, mfa_secret_enc, mfa_enabled from users where id = $1', [p.userId]);
    const user = res.rows[0];
    if (!user) throw notFound();
    if (user.mfa_enabled) throw conflict('MFA already enabled.');
    const secret = cryptoBox.decrypt(user.mfa_secret_enc);
    if (!secret) throw badRequest('Start enrollment first.');
    if (!verifyTotp(secret, body.code).valid) throw badRequest('Code did not verify. Check your device clock.');

    const recoveryCodes = generateRecoveryCodes(10);
    await db.query(
      `update users set mfa_enabled = true, mfa_recovery = $2 where id = $1`,
      [p.userId, JSON.stringify(recoveryCodes.map((c) => sha256(c.toUpperCase())))]
    );
    await audit(app.deps.db, {
      tenantId: p.tenantId,
      actorId: p.userId,
      action: 'auth.mfa_enabled',
      ...clientMeta(request),
    });
    return {
      enabled: true,
      recoveryCodes,
      warning: 'These recovery codes are shown once. Store them offline.',
    };
  }));

  app.post('/mfa/disable', handler(async (request) => {
    const p = request.principal;
    const body = z.object({ password: z.string().min(1), code: z.string().min(6) }).parse(request.body ?? {});
    const res = await db.query('select password_hash, mfa_secret_enc, mfa_enabled from users where id = $1', [p.userId]);
    const user = res.rows[0];
    if (!user?.mfa_enabled) throw conflict('MFA is not enabled.');
    if (!(await verifyPassword(body.password, user.password_hash))) throw unauthorized('Password is incorrect.');
    const secret = cryptoBox.decrypt(user.mfa_secret_enc);
    if (!secret || !verifyTotp(secret, body.code).valid) throw unauthorized('Authentication code is incorrect.');

    await db.query('update users set mfa_enabled = false, mfa_secret_enc = null, mfa_recovery = null where id = $1', [p.userId]);
    await audit(app.deps.db, { tenantId: p.tenantId, actorId: p.userId, action: 'auth.mfa_disabled', ...clientMeta(request) });
    return { enabled: false };
  }));

  // ------------------------------------------------------------- refresh ---
  app.post('/refresh', handler(async (request) => {
    const body = z.object({ refreshToken: z.string().min(20) }).parse(request.body ?? {});
    const hash = sha256(body.refreshToken);
    const res = await db.query(
      `select id, user_id, expires_at, revoked_at, replaced_by from refresh_tokens where token_hash = $1`,
      [hash]
    );
    const token = res.rows[0];
    if (!token) throw unauthorized('Invalid refresh token.');

    if (token.revoked_at) {
      // Reuse of a rotated token: revoke the entire family defensively.
      await db.query(
        `update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null`,
        [token.user_id]
      );
      await audit(db, {
        actorId: token.user_id,
        action: 'auth.refresh_reuse_detected',
        detail: { tokenId: token.id },
        ...clientMeta(request),
      });
      throw unauthorized('Refresh token already used. All sessions have been revoked.');
    }
    if (new Date(token.expires_at) < new Date()) throw unauthorized('Refresh token expired.');

    const membership = await db.query(
      `select m.tenant_id, m.role, t.status as tenant_status from memberships m join tenants t on t.id = m.tenant_id
       where m.user_id = $1 and m.status = 'active' and t.status = 'active'
       order by m.created_at asc limit 1`,
      [token.user_id]
    );
    if (membership.rows.length === 0) throw forbidden('No active workspace for this account.');
    const { tenant_id: tenantId, role } = membership.rows[0];

    const sessionId = generateToken('ses');
    const accessToken = await app.deps.keyring.sign({ userId: token.user_id, tenantId, role, sessionId });
    const newRaw = generateToken('rft');
    const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 86_400_000);
    const { ip } = clientMeta(request);

    await db.tx(async (tx) => {
      const inserted = await tx.query(
        `insert into refresh_tokens (user_id, token_hash, user_agent, ip_address, expires_at)
         values ($1,$2,$3,$4,$5) returning id`,
        [token.user_id, sha256(newRaw), request.headers['user-agent'] ?? null, ip, expiresAt]
      );
      await tx.query('update refresh_tokens set revoked_at = now(), replaced_by = $2 where id = $1', [
        token.id,
        inserted.rows[0].id,
      ]);
    });

    return {
      accessToken,
      refreshToken: newRaw,
      tokenType: 'Bearer',
      expiresIn: ACCESS_TOKEN_TTL_SECONDS,
      accessExpiresAt: new Date(Date.now() + ACCESS_TOKEN_TTL_SECONDS * 1000).toISOString(),
      refreshExpiresAt: expiresAt.toISOString(),
      sessionId,
      tenantId,
      role,
    };
  }));

  // -------------------------------------------------------- logout / me ----
  app.post('/logout', handler(async (request) => {
    const p = request.principal;
    const body = z.object({ refreshToken: z.string().optional() }).parse(request.body ?? {});
    if (body.refreshToken) {
      await db.query('update refresh_tokens set revoked_at = now() where token_hash = $1 and user_id = $2', [
        sha256(body.refreshToken),
        p.userId,
      ]);
    }
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'auth.logout', ...clientMeta(request) });
    return { ok: true };
  }));

  app.post('/logout-all', handler(async (request) => {
    const p = request.principal;
    const r = await db.query('update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null', [p.userId]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'auth.logout_all', detail: { revoked: r.rowCount }, ...clientMeta(request) });
    return { ok: true, revoked: r.rowCount };
  }));

  app.get('/me', handler(async (request) => {
    const p = request.principal;
    const user = await db.query(
      'select id, email, display_name, locale, timezone, mfa_enabled, created_at, last_login_at from users where id = $1',
      [p.userId]
    );
    const tenants = await db.query(
      `select t.id, t.slug, t.name, t.plan, m.role, m.status
       from memberships m join tenants t on t.id = m.tenant_id
       where m.user_id = $1 order by m.created_at asc`,
      [p.userId]
    );
    return {
      user: {
        id: user.rows[0].id,
        email: user.rows[0].email,
        displayName: user.rows[0].display_name,
        locale: user.rows[0].locale,
        timezone: user.rows[0].timezone,
        mfaEnabled: user.rows[0].mfa_enabled,
        createdAt: user.rows[0].created_at,
        lastLoginAt: user.rows[0].last_login_at,
      },
      currentTenant: p.tenantId,
      role: p.role,
      permissions: ROLE_PERMISSIONS[p.role] ?? [],
      tenants: tenants.rows.map((t) => ({ id: t.id, slug: t.slug, name: t.name, plan: t.plan, role: t.role, status: t.status })),
      passwordStrength: undefined,
    };
  }));

  // ------------------------------------------------------- sessions CRUD ---
  app.get('/sessions', handler(async (request) => {
    const p = request.principal;
    const rows = await db.query(
      `select id, user_agent, ip_address, created_at, expires_at, revoked_at
       from refresh_tokens where user_id = $1 order by created_at desc limit 100`,
      [p.userId]
    );
    return {
      sessions: rows.rows.map((r) => ({
        id: r.id,
        userAgent: r.user_agent,
        ipAddress: r.ip_address,
        createdAt: r.created_at,
        expiresAt: r.expires_at,
        active: !r.revoked_at && new Date(r.expires_at) > new Date(),
      })),
    };
  }));

  app.delete('/sessions/:id', handler(async (request) => {
    const p = request.principal;
    const { id } = z.object({ id: z.string().uuid() }).parse(request.params);
    const r = await db.query(
      'update refresh_tokens set revoked_at = now() where id = $1 and user_id = $2 and revoked_at is null',
      [id, p.userId]
    );
    if (r.rowCount === 0) throw notFound('Session not found or already revoked.');
    return { revoked: true };
  }));

  // ---------------------------------------------------- password lifecycle --
  app.post('/password/change', handler(async (request) => {
    const p = request.principal;
    const body = z
      .object({ currentPassword: z.string().min(1), newPassword: z.string().min(1).max(128) })
      .parse(request.body ?? {});
    const res = await db.query('select email, password_hash, password_history from users where id = $1', [p.userId]);
    const user = res.rows[0];
    if (!(await verifyPassword(body.currentPassword, user.password_hash))) throw unauthorized('Current password is incorrect.');
    const problem = validatePassword(body.newPassword, user.email);
    if (problem) throw badRequest(`Password rejected: ${problem}.`, { reason: problem });

    const history = Array.isArray(user.password_history) ? user.password_history : [];
    for (const old of history.slice(-5)) {
      if (await verifyPassword(body.newPassword, old)) throw badRequest('Password was used recently. Choose a new one.');
    }
    const newHash = await hashPassword(body.newPassword);
    const nextHistory = [...history, user.password_hash].slice(-5);
    await db.query('update users set password_hash = $2, password_history = $3::jsonb where id = $1', [
      p.userId,
      newHash,
      JSON.stringify(nextHistory),
    ]);
    // Session hygiene: changing a password revokes every other refresh token.
    await db.query('update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null', [p.userId]);
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'auth.password_changed', ...clientMeta(request) });
    return { ok: true, strength: estimateStrength(body.newPassword) };
  }));

  /**
   * Change the account email address.
   *
   * Requires the current password: an attacker who steals a session token but
   * not the password must not be able to move the account to an address they
   * control, which is the standard account-takeover escalation. Every change is
   * recorded in `email_changes` and the audit chain, and all other sessions are
   * revoked because the login identifier just changed.
   */
  app.post('/email/change', handler(async (request) => {
    const p = request.principal;
    const body = z
      .object({ currentPassword: z.string().min(1), newEmail: emailSchema })
      .parse(request.body ?? {});
    const newEmail = body.newEmail;

    const me = await db.query('select email, password_hash from users where id = $1', [p.userId]);
    const user = me.rows[0];
    if (!(await verifyPassword(body.currentPassword, user.password_hash))) {
      throw unauthorized('Current password is incorrect.');
    }
    if (newEmail === user.email.toLowerCase()) throw badRequest('That is already your email address.');

    const taken = await db.query('select 1 from users where lower(email) = $1 and id <> $2', [newEmail, p.userId]);
    if (taken.rows.length > 0) throw conflict('That email address is already in use.');

    // Refuse a password that is derived from the NEW address as well: changing
    // the email can otherwise silently weaken the policy on the next change.
    const problem = validatePassword(body.currentPassword, newEmail);
    if (problem === 'password_contains_email') {
      throw badRequest('Your password contains the new email address. Change your password first.');
    }

    await db.tx(async (tx) => {
      await tx.query('update users set email = $2, updated_at = now() where id = $1', [p.userId, newEmail]);
      await tx.query(
        `insert into email_changes (user_id, old_email, new_email) values ($1, $2, $3)`,
        [p.userId, user.email, newEmail]
      );
      // The login identifier changed: every other session must re-authenticate.
      await tx.query('update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null', [p.userId]);
    });

    await audit(db, {
      tenantId: p.tenantId,
      actorId: p.userId,
      action: 'auth.email_changed',
      resourceType: 'user',
      resourceId: p.userId,
      detail: { from: user.email, to: newEmail },
      ...clientMeta(request),
    });

    return { ok: true, email: newEmail };
  }));

  app.post('/password/forgot', handler(async (request) => {
    const body = z.object({ email: z.string().email() }).parse(request.body ?? {});
    const email = body.email.toLowerCase();
    const res = await db.query('select id from users where lower(email) = $1', [email]);
    if (res.rows.length > 0) {
      // In production this token is emailed; the API never returns it. In
      // non-production the token is logged so the flow is testable end to end.
      const raw = generateToken('prt', 24);
      await db.query(
        `insert into password_resets (user_id, token_hash, expires_at) values ($1, $2, now() + interval '1 hour')`,
        [res.rows[0].id, sha256(raw)]
      );
      if (!config.production) request.log.info({ resetToken: raw }, 'password reset token (development only)');
      await audit(db, { actorId: res.rows[0].id, action: 'auth.password_reset_requested', detail: { email }, ...clientMeta(request) });
    }
    // Uniform response: never reveals whether the account exists.
    return { ok: true, message: 'If the account exists, a reset link has been sent.' };
  }));

  app.post('/password/reset', handler(async (request) => {
    const body = z.object({ token: z.string().min(10), newPassword: z.string().min(1).max(128) }).parse(request.body ?? {});
    const res = await db.query(
      `select pr.id, pr.user_id, u.email from password_resets pr join users u on u.id = pr.user_id
       where pr.token_hash = $1 and pr.used_at is null and pr.expires_at > now()`,
      [sha256(body.token)]
    );
    const reset = res.rows[0];
    if (!reset) throw badRequest('Reset token is invalid or expired.');
    const problem = validatePassword(body.newPassword, reset.email);
    if (problem) throw badRequest(`Password rejected: ${problem}.`, { reason: problem });
    const newHash = await hashPassword(body.newPassword);
    await db.tx(async (tx) => {
      await tx.query('update users set password_hash = $2, failed_logins = 0, locked_until = null where id = $1', [reset.user_id, newHash]);
      await tx.query('update password_resets set used_at = now() where id = $1', [reset.id]);
      await tx.query('update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null', [reset.user_id]);
    });
    await audit(db, { actorId: reset.user_id, action: 'auth.password_reset', ...clientMeta(request) });
    return { ok: true };
  }));

  // -------------------------------------------------------- strength probe --
  app.post('/password/strength', handler(async (request) => {
    const body = z.object({ password: z.string().max(256), email: z.string().optional() }).parse(request.body ?? {});
    const problem = validatePassword(body.password, body.email);
    return { acceptable: problem === null, reason: problem, ...estimateStrength(body.password) };
  }));
}
