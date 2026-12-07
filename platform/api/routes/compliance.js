/**
 * Compliance API.
 *
 *   GET  /frameworks          available frameworks + catalog sizes
 *   GET  /:framework          evaluate a framework for the tenant
 *   GET  /controls/:id        a control's evidence across frameworks
 *   POST /evidence            export an evidence pack (JSON) for auditors
 */
import { z } from 'zod';
import { handler, notFound } from '../lib/errors.js';
import { requirePermission } from '../lib/auth.js';
import { audit, clientMeta, verifyChain } from '../lib/audit.js';
import { evaluateFramework, listFrameworks, FRAMEWORKS } from '../services/compliance-service.js';

export default async function complianceRoutes(app) {
  const { db, cryptoBox } = app.deps;

  app.get('/frameworks', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'compliance:read');
    return { frameworks: listFrameworks() };
  }));

  app.get('/controls/:controlId', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'compliance:read');
    const { controlId } = z.object({ controlId: z.string().min(2).max(64) }).parse(request.params);
    const matches = [];
    for (const [framework, controls] of Object.entries(FRAMEWORKS)) {
      const control = controls.find((c) => c.id.toLowerCase() === controlId.toLowerCase());
      if (control) matches.push({ framework, ...control });
    }
    if (matches.length === 0) throw notFound('Control not found in any supported framework.');
    const evaluations = [];
    for (const fw of [...new Set(matches.map((m) => m.framework))]) {
      const evaluation = await evaluateFramework(db, p.tenantId, fw);
      evaluations.push({ framework: fw, controls: evaluation.controls.filter((c) => matches.some((m) => m.id === c.id)) });
    }
    return { controlId, frameworks: matches, evaluations };
  }));

  app.get('/:framework', handler(async (request) => {
    const p = request.principal;
    requirePermission(p, 'compliance:read');
    const name = decodeURIComponent(request.params.framework);
    if (!FRAMEWORKS[name]) throw notFound(`Unknown framework. Supported: ${Object.keys(FRAMEWORKS).join(', ')}`);
    return await evaluateFramework(db, p.tenantId, name);
  }));

  app.post('/evidence', handler(async (request) => {
    const p = request.principal;
    // Reading: the export evaluates live evidence and verifies the audit chain.
    // Nothing is persisted except the audit entry itself, so an auditor role
    // (read-only by design) must be able to produce this pack.
    requirePermission(p, 'compliance:read');
    const body = z.object({ frameworks: z.array(z.string()).min(1).max(10).default(Object.keys(FRAMEWORKS)) }).parse(request.body ?? {});
    const evaluations = [];
    for (const fw of body.frameworks) {
      if (!FRAMEWORKS[fw]) continue;
      evaluations.push(await evaluateFramework(db, p.tenantId, fw));
    }
    const chain = await verifyChain(db, p.tenantId);
    const tenant = await db.query('select name, slug, plan from tenants where id = $1', [p.tenantId]);
    const pack = {
      generatedAt: new Date().toISOString(),
      tenant: tenant.rows[0],
      platform: { name: 'BECETTI SECURITY SOC', version: '1.0.0' },
      auditChain: chain,
      frameworks: evaluations,
    };
    await audit(db, { tenantId: p.tenantId, actorId: p.userId, action: 'compliance.evidence_exported', detail: { frameworks: body.frameworks }, ...clientMeta(request) });
    return pack;
  }));
}
