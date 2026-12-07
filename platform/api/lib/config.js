/**
 * Configuration loader.
 *
 * All configuration comes from environment variables (12-factor). Every value
 * has a safe default for development and a documented production requirement.
 * `config.production` gates hardening that must never be relaxed by accident:
 * secrets are mandatory, demo seeding is refused, and CORS becomes explicit.
 */

function bool(v, fallback = false) {
  if (v === undefined || v === null || v === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase());
}

function int(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

export function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV ?? 'development';
  const production = nodeEnv === 'production';

  const corsOrigins = (env.CORS_ORIGINS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (production && corsOrigins.length === 0) {
    throw new Error('CORS_ORIGINS must list the exact origins allowed to call the API in production.');
  }
  if (production && !env.JWT_SIGNING_KEYS) {
    throw new Error('JWT_SIGNING_KEYS must be configured in production (kid:secret[,kid:secret]).');
  }
  if (production && bool(env.SEED_DEMO_DATA)) {
    throw new Error('SEED_DEMO_DATA must be disabled in production: demo tenants never belong in a real environment.');
  }
  if (production && !env.DATABASE_URL) {
    throw new Error('DATABASE_URL is required in production (postgres://...).');
  }

  return {
    nodeEnv,
    production,
    port: int(env.PORT, 8080),
    host: env.HOST ?? '0.0.0.0',
    logLevel: env.LOG_LEVEL ?? (production ? 'info' : 'debug'),
    trustProxy: bool(env.TRUST_PROXY, true),

    databaseUrl: env.DATABASE_URL ?? '',
    dbPoolMax: int(env.DB_POOL_MAX, 10),

    corsOrigins,
    publicBaseUrl: env.PUBLIC_BASE_URL ?? '',

    jwt: {
      keys: env.JWT_SIGNING_KEYS ?? '',
      issuer: env.JWT_ISSUER ?? 'becetti-soc',
      audience: env.JWT_AUDIENCE ?? 'becetti-soc-clients',
    },

    limits: {
      maxBodyBytes: int(env.MAX_BODY_BYTES, 4 * 1024 * 1024),
      telemetryBatch: int(env.TELEMETRY_BATCH_MAX, 2000),
      telemetryEventsPerDayPerDevice: int(env.TELEMETRY_EVENTS_PER_DAY_PER_DEVICE, 500_000),
      loginAttemptsPerHour: int(env.LOGIN_ATTEMPTS_PER_HOUR, 25),
      huntMaxWindowDays: int(env.HUNT_MAX_WINDOW_DAYS, 30),
    },

    security: {
      // Data at rest fields (webhook secrets, TOTP seeds) use AES-256-GCM with
      // a key that never lives in the database.
      encryptionKey: env.ENCRYPTION_KEY ?? '',
      requireMfaForAdmins: bool(env.REQUIRE_MFA_FOR_ADMINS, false),
      sessionIdleMinutes: int(env.SESSION_IDLE_MINUTES, 30),
    },

    retention: {
      defaultTelemetryDays: int(env.TELEMETRY_RETENTION_DAYS, 90),
      detectionsDays: int(env.DETECTIONS_RETENTION_DAYS, 365),
      auditDays: int(env.AUDIT_RETENTION_DAYS, 730),
      deliveryDays: int(env.DELIVERY_RETENTION_DAYS, 30),
    },

    seedDemo: bool(env.SEED_DEMO_DATA, false),
    demo: {
      tenantSlug: env.DEMO_TENANT_SLUG ?? 'becetti-demo',
      tenantName: env.DEMO_TENANT_NAME ?? 'BECETTI Demo SOC',
      email: env.DEMO_EMAIL ?? 'admin@demo.becetti.security',
      password: env.DEMO_PASSWORD ?? 'Becetti-Demo-2026!',
    },
    workersEnabled: bool(env.WORKERS_ENABLED, !production),
  };
}
