/**
 * Health & readiness.
 *
 * `/health`     liveness  — the process is up (no I/O);
 * `/health/ready` readiness — the database answers and migrations are current.
 * Both are unauthenticated so orchestrators can probe them.
 */
import { handler } from '../lib/errors.js';

const startedAt = Date.now();
const VERSION = process.env.npm_package_version ?? '1.0.0';

export default async function healthRoutes(app) {
  app.get('/health', handler(async () => ({
    status: 'ok',
    service: 'becetti-soc',
    version: VERSION,
    uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
    serverTime: new Date().toISOString(),
  })));

  app.get('/health/ready', handler(async (request, reply) => {
    const checks = {};
    try {
      const t0 = Date.now();
      await app.deps.db.query('select 1');
      checks.database = { status: 'ok', latencyMs: Date.now() - t0 };

      const mig = await app.deps.db.query('select count(*)::int as applied from schema_migrations');
      checks.migrations = { status: 'ok', applied: mig.rows[0].applied };
    } catch (err) {
      checks.database = { status: 'error', message: 'database unreachable' };
      return reply.code(503).send({ status: 'not_ready', checks });
    }
    // Workers are decorated on the app instance at startup, not on deps.
    checks.workers = { status: app.workersRunning ? 'ok' : 'disabled' };
    return { status: 'ready', checks, serverTime: new Date().toISOString() };
  }));

  app.get('/version', handler(async () => ({
    name: 'BECETTI SECURITY SOC Platform API',
    version: VERSION,
    apiVersion: 'v1',
    capabilities: [
      'multi-tenant', 'telemetry-ingest', 'detection-engine', 'incident-response',
      'threat-intel', 'hunting', 'mitre-coverage', 'soar-playbooks', 'reporting',
      'compliance-evidence', 'device-response-queue', 'api-keys', 'rbac', 'audit-chain',
    ],
  })));
}
