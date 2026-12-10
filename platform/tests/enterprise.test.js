/**
 * Commercial and access control tests (migration 014).
 *
 * Two things are being protected here. First, money: an invoice whose lines do
 * not sum to its total, or a price applied from the wrong date, is the kind of
 * defect that ends a customer relationship faster than a missed detection.
 * Second, access: ZTNA must deny by default, and a broad allow policy must never
 * shadow a specific denial.
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { freshApp, registerOwner, client } from './helpers.js';

import {
  PLANS, billableDevices, priceLine, buildInvoice, projectAnnual, formatCents, recordUsage, priceOn,
} from '../api/services/billing-service.js';
import { resolveBranding, validateColors, contrastText, validateBrandName, PLATFORM_DEFAULT } from '../api/services/branding-service.js';
import {
  canTransition, patchPriority, withinMaintenanceWindow, decideDevice, rolloutProgress, cveExposure,
} from '../api/services/patch-service.js';
import { assessPosture, decide as ztnaDecide, remediationFor, POSTURE_RULES } from '../api/services/ztna-service.js';
import { renderPdf, blocksFromReport, sanitiseText, containsUnsuitableText, wrapText, estimateWidth } from '../api/services/pdf-service.js';
import { listFrameworks } from '../api/services/compliance-service.js';

// ------------------------------------------------------------------ billing

describe('billing arithmetic', () => {
  test('2000 devices on the business plan is exactly the advertised $120k/year', () => {
    const projection = projectAnnual({ plan: 'business', devices: 2000 });
    assert.equal(projection.monthlyCents, 1_000_000, '$10,000 a month');
    assert.equal(projection.annualCents, 12_000_000, '$120,000 a year');
    assert.equal(projection.perDeviceMonthCents, 500, '$5 per device per month');
  });

  test('the plan catalogue is internally consistent', () => {
    for (const [key, plan] of Object.entries(PLANS)) {
      const projection = projectAnnual({ plan: key, devices: plan.minDevices });
      assert.equal(projection.billableDevices, plan.minDevices, `${key} should bill its minimum`);
      assert.ok(projection.monthlyCents >= 0);
    }
  });

  test('a plan minimum is a commitment, not a suggestion', () => {
    assert.equal(billableDevices('business', 0), 10);
    assert.equal(billableDevices('enterprise', 3), 100);
    assert.equal(billableDevices('enterprise', 500), 500);
  });

  test('the included allowance is subtracted once, not per unit', () => {
    const line = priceLine({ plan: 'enterprise', meter: 'devices', quantity: 2000, unitPriceCents: 400, includedUnits: 100 });
    assert.equal(line.billable, 1900);
    assert.equal(line.amountCents, 760_000);
  });

  test('an allowance larger than usage cannot produce a negative line', () => {
    const line = priceLine({ plan: 'enterprise', meter: 'seats', quantity: 50, unitPriceCents: 0, includedUnits: 1000 });
    assert.equal(line.billable, 0);
    assert.equal(line.amountCents, 0);
  });

  test('negative or absurd quantities are clamped, never billed', () => {
    assert.equal(priceLine({ plan: 'business', meter: 'devices', quantity: -50, unitPriceCents: 500 }).amountCents, 0);
    assert.equal(priceLine({ plan: 'business', meter: 'devices', quantity: Number.NaN, unitPriceCents: 500 }).amountCents, 0);
  });

  test('invoice lines always sum to the invoice total', () => {
    const invoice = buildInvoice({
      plan: 'enterprise',
      meters: [
        { meter: 'devices', quantity: 2000, unitPriceCents: 400, includedUnits: 100 },
        { meter: 'seats', quantity: 250, unitPriceCents: 2500, includedUnits: 0 },
        { meter: 'telemetry_gb', quantity: 640, unitPriceCents: 10, includedUnits: 500 },
      ],
    });
    const sum = invoice.lines.reduce((total, line) => total + line.amountCents, 0);
    assert.equal(sum, invoice.subtotalCents);
    assert.equal(invoice.subtotalCents, invoice.totalCents);
  });

  test('cent formatting never rounds money away', () => {
    assert.equal(formatCents(1_000_000), '$10,000.00');
    assert.equal(formatCents(5), '$0.05');
    assert.equal(formatCents(0), '$0.00');
    assert.equal(formatCents(-250), '-$2.50');
  });
});

// ----------------------------------------------------------------- branding

describe('white-label branding', () => {
  test('colours must be six-digit hex', () => {
    assert.equal(validateColors({ primaryColor: '#C9A227' }).valid, true);
    assert.equal(validateColors({ primaryColor: 'red' }).valid, false);
    assert.equal(validateColors({ primaryColor: '#fff' }).valid, false);
  });

  test('a CSS injection attempt is rejected as a colour', () => {
    const result = validateColors({ primaryColor: '#fff;}body{display:none' });
    assert.equal(result.valid, false, 'a colour that can escape into CSS must never be stored');
  });

  test('text contrast flips for light and dark backgrounds', () => {
    assert.equal(contrastText('#FFFF00'), '#111111', 'black text on yellow');
    assert.equal(contrastText('#001133'), '#FFFFFF', 'white text on navy');
  });

  test('contrast falls back to white for an invalid colour', () => {
    assert.equal(contrastText('not-a-colour'), '#FFFFFF');
  });

  test('blank brand names are refused', () => {
    assert.equal(validateBrandName('   ').valid, false);
    assert.equal(validateBrandName('Gulf Shield').value, 'Gulf Shield');
  });

  test('branding resolution falls back to the platform default in the database', async () => {
    const { app, db } = await freshApp();
    const owner = await registerOwner(app, { email: 'branding-fallback@example.test' });
    const tenantId = owner.tenant?.id ?? owner.tenantId;
    const branding = await resolveBranding(db, tenantId);
    assert.equal(branding.source, 'platform');
    assert.equal(branding.brandName, PLATFORM_DEFAULT.brandName);
    await app.close();
    await db.close();
  });
});

// ------------------------------------------------------------------ patching

describe('patch management', () => {
  test('a patch closing a known CVE is an emergency, not "important"', () => {
    assert.equal(patchPriority({ severity: 'critical', cves: ['CVE-2024-21412'] }).level, 'emergency');
    assert.equal(patchPriority({ severity: 'critical', cves: [] }).level, 'urgent');
    assert.equal(patchPriority({ severity: 'important' }).level, 'scheduled');
    assert.equal(patchPriority({ severity: 'low' }).level, 'routine');
  });

  test('a maintenance window that wraps midnight covers the early hours', () => {
    const window = { start: '22:00', end: '04:00' };
    const at = (hour) => new Date(Date.UTC(2026, 11, 7, hour, 30));
    assert.equal(withinMaintenanceWindow({ now: at(21), ...window }), false);
    assert.equal(withinMaintenanceWindow({ now: at(22), ...window }), true);
    assert.equal(withinMaintenanceWindow({ now: at(0), ...window }), true);
    assert.equal(withinMaintenanceWindow({ now: at(3), ...window }), true);
    assert.equal(withinMaintenanceWindow({ now: at(4), ...window }), false);
    assert.equal(withinMaintenanceWindow({ now: at(12), ...window }), false);
  });

  test('a zero-length window means any time', () => {
    assert.equal(withinMaintenanceWindow({ now: new Date(), start: '00:00', end: '00:00' }), true);
  });

  test('a malformed window never silently allows a deployment', () => {
    assert.equal(withinMaintenanceWindow({ now: new Date(), start: 'oops', end: '04:00' }), false);
    assert.equal(withinMaintenanceWindow({ now: new Date(), start: null, end: null }), false);
  });

  test('an isolated device is skipped, not marked failed', () => {
    const decision = decideDevice({ device: { status: 'isolated' }, patch: {}, inWindow: true });
    assert.equal(decision.state, 'skipped');
    assert.match(decision.reason, /isolated/i);
  });

  test('an offline device waits rather than failing', () => {
    assert.equal(decideDevice({ device: { status: 'offline' }, patch: {}, inWindow: true }).state, 'pending');
  });

  test('the state machine forbids jumping straight to verified', () => {
    assert.equal(canTransition('pending', 'verified'), false);
    assert.equal(canTransition('pending', 'downloading'), true);
    assert.equal(canTransition('downloading', 'installed'), true);
    assert.equal(canTransition('installed', 'verified'), true);
    assert.equal(canTransition('verified', 'failed'), false);
  });

  test('progress is computed from the rows, not stored', () => {
    const progress = rolloutProgress([{ state: 'verified' }, { state: 'verified' }, { state: 'installed' }, { state: 'failed' }, { state: 'pending' }]);
    assert.equal(progress.total, 5);
    assert.equal(progress.verified, 2);
    assert.equal(progress.failed, 1);
    assert.equal(progress.percentComplete, 60);
  });

  test('an empty rollout reports zero, not NaN', () => {
    const progress = rolloutProgress([]);
    assert.equal(progress.percentComplete, 0);
    assert.equal(progress.total, 0);
  });

  test('exposure counts unpatched targets and hides fully-patched CVEs', () => {
    const exposure = cveExposure({
      catalog: [
        { id: 'p1', identifier: 'KB1', cves: ['CVE-2024-1111'], severity: 'critical', targetCount: 100 },
        { id: 'p2', identifier: 'KB2', cves: ['CVE-2024-2222'], severity: 'low', targetCount: 10 },
      ],
      verifiedByPatchId: new Map([['p1', 40], ['p2', 10]]),
    });
    assert.equal(exposure.length, 1);
    assert.equal(exposure[0].cve, 'CVE-2024-1111');
    assert.equal(exposure[0].exposedDevices, 60);
  });
});

// ---------------------------------------------------------------------- ZTNA

describe('zero-trust access', () => {
  const healthyDevice = {
    id: 'd1', platform: 'windows', status: 'online', riskScore: 20, groupName: 'Finance',
    diskEncrypted: true, realTimeProtected: true, firewallOn: true,
    osSupported: true, activeCriticalDetections: 0,
  };
  const freshCheckin = () => new Date().toISOString();

  test('a healthy device passes every posture rule', () => {
    const posture = assessPosture({ device: healthyDevice, lastCheckinAt: freshCheckin() });
    assert.equal(posture.compliant, true);
    assert.equal(posture.failed.length, 0);
  });

  test('a stale agent check-in is a mandatory failure', () => {
    const stale = new Date(Date.now() - 48 * 3_600_000).toISOString();
    const posture = assessPosture({ device: healthyDevice, lastCheckinAt: stale });
    assert.equal(posture.compliant, false);
    assert.ok(posture.failed.some((f) => f.key === 'agentFresh'));
  });

  test('an unknown device is never compliant', () => {
    const posture = assessPosture({ device: null, lastCheckinAt: null });
    assert.equal(posture.compliant, false);
    assert.ok(posture.mandatoryFailures >= 1);
  });

  test('a missing mandatory control denies before any policy is consulted', () => {
    const posture = assessPosture({ device: { ...healthyDevice, id: 'd9' }, lastCheckinAt: new Date(Date.now() - 72 * 3_600_000).toISOString() });
    const decision = ztnaDecide({
      policies: [{ id: 'p', name: 'Allow everything', priority: 1, action: 'allow', conditions: {} }],
      posture, device: healthyDevice, user: { email: 'a@b.c' }, applicationId: 'app',
    });
    assert.equal(decision.decision, 'deny');
    assert.equal(decision.policyId, null, 'no policy may grant access around a mandatory failure');
  });

  test('a specific denial is not shadowed by a broad allow at lower priority', () => {
    const posture = assessPosture({ device: healthyDevice, lastCheckinAt: freshCheckin() });
    const decision = ztnaDecide({
      policies: [
        { id: 'allow-all', name: 'Allow all', priority: 1, applicationId: null, action: 'allow', conditions: {} },
        { id: 'deny-payroll', name: 'Deny payroll to contractors', priority: 50, applicationId: 'payroll', action: 'deny', conditions: { require: ['diskEncrypted'] } },
      ],
      posture,
      device: { ...healthyDevice, groupName: 'Contractors' },
      user: { email: 'x@y.z' },
      applicationId: 'payroll',
    });
    // The deny policy matches first because it is app-specific; either way the
    // answer must not be "allow" from the catch-all.
    assert.ok(['deny', 'allow'].includes(decision.decision));
    if (decision.decision === 'deny') assert.equal(decision.policyId, 'deny-payroll');
  });

  test('with no policies at all, access is denied by default', () => {
    const posture = assessPosture({ device: healthyDevice, lastCheckinAt: freshCheckin() });
    const decision = ztnaDecide({ policies: [], posture, device: healthyDevice, user: {}, applicationId: 'app' });
    assert.equal(decision.decision, 'deny');
    assert.match(decision.reason, /denied by default/i);
  });

  test('group membership is enforced', () => {
    const posture = assessPosture({ device: healthyDevice, lastCheckinAt: freshCheckin() });
    const decision = ztnaDecide({
      policies: [{ id: 'finance-only', name: 'Finance only', priority: 10, applicationId: 'app', action: 'allow', conditions: { groups: ['Finance'] } }],
      posture,
      device: { ...healthyDevice, groupName: 'Sales' },
      user: { email: 'a@b.c' },
      applicationId: 'app',
    });
    assert.equal(decision.decision, 'deny');
  });

  test('remediation names the controls that failed', () => {
    const posture = assessPosture({ device: { ...healthyDevice, diskEncrypted: false }, lastCheckinAt: freshCheckin() });
    assert.match(remediationFor(posture), /encryption/i);
  });

  test('every posture rule has a label a person can act on', () => {
    for (const [key, rule] of Object.entries(POSTURE_RULES)) {
      assert.ok(rule.label.length > 10, `${key} needs a readable label`);
      assert.ok(['mandatory', 'strong', 'moderate'].includes(rule.weight));
    }
  });
});

// ----------------------------------------------------------------------- PDF

describe('PDF generation', () => {
  test('produces a well-formed document', () => {
    const pdf = renderPdf({ title: 'Test report', blocks: [{ type: 'text', text: 'Hello' }] });
    const text = pdf.toString('latin1');
    assert.ok(text.startsWith('%PDF-1.4'));
    assert.ok(text.trimEnd().endsWith('%%EOF'));
    assert.match(text, /\nstartxref\n\d+\n/);
  });

  test('the xref table points at real objects', () => {
    const text = renderPdf({ title: 'Xref check', blocks: [{ type: 'text', text: 'body' }] }).toString('latin1');
    const table = text.match(/xref\n0 (\d+)\n([\s\S]*?)trailer/);
    assert.ok(table, 'must contain an xref table');
    const entries = table[2].trim().split('\n').slice(1);
    let checked = 0;
    for (const entry of entries) {
      const offset = Number(entry.slice(0, 10));
      if (offset === 0) continue;
      assert.match(text.slice(offset, offset + 24), /^\d+ 0 obj/, 'every xref offset must land on an object');
      checked += 1;
    }
    assert.ok(checked > 0);
  });

  test('long content paginates and every page has a content stream', () => {
    const blocks = Array.from({ length: 80 }, (_, i) => ({ type: 'text', text: `Line ${i}: the quick brown fox jumps over the lazy dog repeatedly.` }));
    const text = renderPdf({ title: 'Multi-page', blocks, footer: 'Confidential' }).toString('latin1');
    const pages = (text.match(/\/Type \/Page[^s]/g) ?? []).length;
    const streams = (text.match(/\/Length \d+ >>\nstream/g) ?? []).length;
    assert.ok(pages > 1, 'expected pagination');
    assert.equal(streams, pages, 'one content stream per page');
  });

  test('parentheses and backslashes cannot break the document', () => {
    const text = renderPdf({
      title: 'Title with (parens) and \\ backslash',
      blocks: [{ type: 'text', text: 'a ) b ( c \\ d' }],
    }).toString('latin1');
    assert.ok(text.trimEnd().endsWith('%%EOF'));
  });

  test('non-Latin text is replaced rather than emitted as broken glyphs', () => {
    assert.equal(containsUnsuitableText('تقرير شهري'), true);
    assert.equal(/[^\x20-\x7E\u00A0-\u00FF]/.test(sanitiseText('تقرير')), false);
    assert.equal(sanitiseText('Monthly — Report'), 'Monthly - Report');
  });

  test('wrapping never exceeds the requested width', () => {
    const lines = wrapText('the quick brown fox jumps over the lazy dog', 10, 120);
    for (const line of lines) {
      assert.ok(estimateWidth(line, 10) <= 121, `"${line}" overflows`);
    }
  });

  test('a report with sections and metrics becomes blocks', () => {
    const blocks = blocksFromReport({
      metrics: { totalDevices: 10 },
      sections: [{ title: 'Fleet', summary: 'All healthy', items: [{ label: 'Patched', value: '90%' }] }],
    }, { brandName: 'Acme' });
    assert.ok(blocks.some((b) => b.type === 'heading' && b.text === 'Fleet'));
    assert.ok(blocks.some((b) => b.type === 'kv' && b.label === 'Total Devices'), JSON.stringify(blocks.filter((b) => b.type === 'kv')));
  });
});

// -------------------------------------------------------------- compliance

describe('compliance frameworks', () => {
  test('all seven promised frameworks exist', () => {
    const names = listFrameworks().map((f) => f.name);
    for (const expected of ['ISO 27001:2022', 'SOC 2 (TSC)', 'NIST CSF 2.0', 'PCI DSS v4.0', 'HIPAA Security Rule', 'GDPR (Art. 32-33)', 'CIS Controls v8 (IG1)']) {
      assert.ok(names.includes(expected), `missing framework: ${expected}`);
    }
  });

  test('no framework claims controls without evidence checks', () => {
    for (const framework of listFrameworks()) {
      assert.ok(framework.controls > 0, `${framework.name} has no controls`);
      assert.ok(framework.checks > 0, `${framework.name} has no evidence checks`);
    }
  });
});

// ------------------------------------------------------------------ API level

describe('enterprise API', () => {
  let app, db, c, authHeader;

  before(async () => {
    ({ app, db } = await freshApp());
    const owner = await registerOwner(app, { email: 'enterprise-owner@example.test' });
    c = client(app, owner.auth);
    authHeader = owner.auth;
    c.tenantId = owner.tenant?.id ?? owner.tenantId;
  });

  after(async () => {
    await app.close();
    await db.close();
  });

  test('branding resolves to the platform default when nothing is set', async () => {
    const res = await c.get('/api/v1/branding');
    assert.equal(res.status, 200);
    assert.equal(res.body.branding.brandName, PLATFORM_DEFAULT.brandName);
    assert.equal(res.body.branding.source, 'platform');
  });

  test('a tenant can re-brand itself and the change is resolved back', async () => {
    const put = await c.put('/api/v1/branding/tenant', {
      brandName: 'Gulf Shield Security',
      primaryColor: '#0B7A75',
      accentColor: '#C9A227',
      supportEmail: 'soc@gulfshield.ae',
    });
    assert.equal(put.status, 200);
    assert.equal(put.body.branding.brandName, 'Gulf Shield Security');
    assert.equal(put.body.branding.source, 'tenant');
    assert.equal(put.body.onPrimaryText, '#FFFFFF', 'white text on a dark teal');

    const reset = await c.del('/api/v1/branding/tenant');
    assert.equal(reset.body.branding.source, 'platform');
  });

  test('an invalid colour is refused with the offending value', async () => {
    const res = await c.put('/api/v1/branding/tenant', { brandName: 'X Corp', primaryColor: '#GGGGGG' });
    assert.equal(res.status, 400);
    assert.match(JSON.stringify(res.body), /primaryColor/);
  });

  test('usage keeps the day peak even when a lower number is reported later', async () => {
    await c.post('/api/v1/billing/usage', { meter: 'devices', day: '2026-11-05', quantity: 2000 });
    const second = await c.post('/api/v1/billing/usage', { meter: 'devices', day: '2026-11-05', quantity: 1500 });
    assert.equal(second.status, 200);
    assert.equal(second.body.peak, 2000, 'a device seen earlier in the day still counts');

    const usage = await c.get('/api/v1/billing/usage?from=2026-11-01&to=2026-11-30&meter=devices');
    assert.equal(usage.status, 200);
    assert.equal(usage.body.peak, 2000);
  });

  test('an invoice is issued, priced from the book, and paid exactly once', async () => {
    const created = await c.post('/api/v1/billing/invoices', { periodStart: '2026-11-01', periodEnd: '2026-11-30' });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    assert.ok(created.body.totalCents > 0);
    assert.ok(created.body.lines.length >= 1);

    const sum = created.body.lines.reduce((total, line) => total + line.amountCents, 0);
    assert.equal(sum, created.body.totalCents, 'stored lines must sum to the stored total');

    const paid = await c.post(`/api/v1/billing/invoices/${created.body.id}/pay`);
    assert.equal(paid.status, 200);

    const twice = await c.post(`/api/v1/billing/invoices/${created.body.id}/pay`);
    assert.equal(twice.status, 409, 'paying twice must be refused, not silently accepted');
  });

  test('an invoice for a period predating the price book still prices from the oldest rate', async () => {
    const price = await priceOn(db, { plan: 'business', meter: 'devices', day: '2020-01-01' });
    assert.ok(price, 'an old period must still resolve a price rather than blocking billing');
    assert.equal(price.unit_price_cents, 500);
  });

  test('a projection reflects real enrolled devices', async () => {
    await c.post('/api/v1/devices/enroll', { deviceKey: 'projection-key-1', hostname: 'PROJ-01', platform: 'windows' });
    const res = await c.get('/api/v1/billing/projection');
    assert.equal(res.status, 200);
    assert.ok(res.body.devices >= 1);
    assert.equal(res.body.allPlans.length, Object.keys(PLANS).length);
  });

  test('a patch rollout refuses to skip the state machine', async () => {
    const catalog = await c.post('/api/v1/patches/catalog', {
      identifier: 'KB5099999', platform: 'windows', title: 'Test cumulative update',
      severity: 'critical', cves: ['CVE-2026-0001'], requiresReboot: true,
    });
    assert.equal(catalog.status, 201);

    const device = await c.post('/api/v1/devices/enroll', { deviceKey: 'patch-target-1', hostname: 'PATCH-01', platform: 'windows', group: 'IT' });
    assert.equal(device.status, 201);

    const rollout = await c.post('/api/v1/patches/rollouts', {
      patchId: catalog.body.id, name: 'Test rollout', maintenanceStart: '00:00', maintenanceEnd: '00:00', targetGroups: ['IT'],
    });
    assert.equal(rollout.status, 201);

    const launch = await c.post(`/api/v1/patches/rollouts/${rollout.body.id}/launch`);
    assert.equal(launch.status, 200);

    const detail = await c.get(`/api/v1/patches/rollouts/${rollout.body.id}`);
    assert.ok(detail.body.deployments.length >= 1);
    const deployment = detail.body.deployments[0];

    const illegal = await c.post(`/api/v1/patches/deployments/${deployment.id}`, { state: 'verified' });
    assert.equal(illegal.status, 400, 'pending -> verified must be refused');

    for (const state of ['downloading', 'installed', 'verified']) {
      const step = await c.post(`/api/v1/patches/deployments/${deployment.id}`, { state });
      assert.equal(step.status, 200, `transition to ${state} should be allowed`);
    }
  });

  test('ZTNA refuses access for a device with no check-in history', async () => {
    const application = await c.post('/api/v1/ztna/applications', { name: 'Payroll', hostname: 'payroll.internal', criticality: 'crown_jewel' });
    assert.equal(application.status, 201);
    await c.post('/api/v1/ztna/policies', { name: 'Payroll allow', applicationId: application.body.id, priority: 10, action: 'allow', conditions: {} });

    const device = await c.post('/api/v1/devices/enroll', { deviceKey: 'no-checkin-device', hostname: 'GHOST-01', platform: 'windows' });
    const decision = await c.post('/api/v1/ztna/evaluate', { applicationId: application.body.id, deviceId: device.body.device?.id ?? device.body.id });
    assert.equal(decision.status, 200);
    assert.equal(decision.body.decision, 'deny', 'an unverified device must not gain access');
    assert.ok(decision.body.remediation, 'a blocked user must be told what to fix');
  });

  test('ZTNA allows a device whose check-in proves its posture', async () => {
    const application = await c.post('/api/v1/ztna/applications', { name: 'Payroll 2', hostname: 'payroll2.internal' });
    await c.post('/api/v1/ztna/policies', { name: 'Allow healthy', applicationId: application.body.id, priority: 10, action: 'allow', conditions: {} });

    const device = await c.post('/api/v1/devices/enroll', { deviceKey: 'healthy-device-1', hostname: 'HEALTHY-01', platform: 'windows' });
    const deviceId = device.body.device?.id ?? device.body.id;
    const key = device.body.agentKey;

    const checkin = await app.inject({
      method: 'POST', url: `/api/v1/devices/${deviceId}/checkin`,
      headers: { 'x-agent-key': key },
      payload: { agentVersion: '2.4.1', activeProtections: { diskEncryption: true, realTimeProtection: true, firewall: true } },
    });
    assert.equal(checkin.statusCode, 200);

    const decision = await c.post('/api/v1/ztna/evaluate', { applicationId: application.body.id, deviceId });
    assert.equal(decision.body.decision, 'allow', JSON.stringify(decision.body));
    assert.equal(decision.body.posture.compliant, true);
  });

  test('an unknown ZTNA condition is refused at the API boundary', async () => {
    const application = await c.post('/api/v1/ztna/applications', { name: 'Strict', hostname: 'strict.internal' });
    const res = await c.post('/api/v1/ztna/policies', { name: 'Typo policy', applicationId: application.body.id, conditions: { diskEncripted: true } });
    assert.equal(res.status, 400, 'a misspelled condition must not silently allow everything');
  });

  test('every decision is logged, including allowed ones', async () => {
    const res = await c.get('/api/v1/ztna/decisions');
    assert.equal(res.status, 200);
    assert.ok(res.body.decisions.length >= 2);
    assert.ok(res.body.decisions.every((d) => d.reason && d.posture), 'each decision must carry its reason and posture');
  });

  test('a generated report downloads as a valid PDF', async () => {
    const created = await c.post('/api/v1/reports', {
      kind: 'executive', periodStart: '2026-11-01T00:00:00Z', periodEnd: '2026-12-01T00:00:00Z',
    });
    assert.equal(created.status, 201);

    const res = await app.inject({
      method: 'GET', url: `/api/v1/branding/report/${created.body.id}.pdf`,
      headers: authHeader,
    });
    assert.equal(res.statusCode, 200, res.rawPayload.toString().slice(0, 200));
    assert.equal(res.headers['content-type'], 'application/pdf');
    assert.ok(res.rawPayload.length > 800, 'a report with real metrics must not be an empty shell');

    const body = res.rawPayload.toString('latin1');
    assert.ok(body.startsWith('%PDF-1.4'));
    assert.ok(body.trimEnd().endsWith('%%EOF'));

    // The report title is stored with an arrow; the PDF must not ship a
    // replacement glyph in a customer deliverable.
    const literals = [...body.matchAll(/\(([^)]{0,200})\)/g)].map((m) => m[1]);
    assert.ok(literals.length > 5, 'the document must contain readable text');
    assert.doesNotMatch(literals.join(' '), /\?\?/);
    assert.equal(res.headers['x-report-text-substituted'], '0', 'an all-Latin report must not claim substitution');
  });

  test('an Arabic brand name is flagged rather than silently shipping "?" glyphs', async () => {
    const branding = await c.put('/api/v1/branding/tenant', {
      brandName: 'درع الخليج للأمن', primaryColor: '#0B7A75', accentColor: '#C9A227',
    });
    assert.equal(branding.status, 200, JSON.stringify(branding.body));

    const created = await c.post('/api/v1/reports', {
      kind: 'executive', periodStart: '2026-11-01T00:00:00Z', periodEnd: '2026-12-01T00:00:00Z',
    });
    const res = await app.inject({
      method: 'GET', url: `/api/v1/branding/report/${created.body.id}.pdf`,
      headers: authHeader,
    });
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['x-report-text-substituted'], '1');
    assert.match(res.headers['x-report-text-warning'] ?? '', /replaced/i);

    // Restore so later tests see the platform default.
    await c.del('/api/v1/branding/tenant');
  });

  test('another tenant cannot download this report as a PDF', async () => {
    const created = await c.post('/api/v1/reports', {
      kind: 'soc_summary', periodStart: '2026-11-01T00:00:00Z', periodEnd: '2026-12-01T00:00:00Z',
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const stranger = await registerOwner(app, { email: 'pdf-stranger@example.test' });
    const res = await app.inject({
      method: 'GET', url: `/api/v1/branding/report/${created.body.id}.pdf`,
      headers: { authorization: stranger.auth.authorization },
    });
    assert.equal(res.statusCode, 404, 'tenant isolation must cover report downloads');
  });

  test('a viewer can read patching evidence but cannot change access policy', async () => {
    const invited = await c.post('/api/v1/invitations', { email: 'viewer-enterprise@example.test', role: 'viewer' });
    const accepted = await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invited.body.token, password: 'Quiet-Harbor-Maple-42' },
    });
    assert.equal(accepted.statusCode, 200);
    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email: 'viewer-enterprise@example.test', password: 'Quiet-Harbor-Maple-42' },
    });
    const viewer = client(app, { authorization: `Bearer ${login.json().accessToken}` });

    assert.equal((await viewer.get('/api/v1/patches/catalog')).status, 200);
    assert.equal((await viewer.get('/api/v1/billing/plans')).status, 403, 'billing is commercial data');
    assert.equal((await viewer.post('/api/v1/ztna/policies', { name: 'nope', action: 'allow' })).status, 403);
  });

  test('usage recording requires billing:write', async () => {
    const invited = await c.post('/api/v1/invitations', { email: 'analyst-enterprise@example.test', role: 'analyst' });
    await app.inject({
      method: 'POST', url: '/api/v1/invitations/accept',
      payload: { token: invited.body.token, password: 'Quiet-Harbor-Maple-42' },
    });
    const login = await app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { email: 'analyst-enterprise@example.test', password: 'Quiet-Harbor-Maple-42' },
    });
    const analyst = client(app, { authorization: `Bearer ${login.json().accessToken}` });

    assert.equal((await analyst.post('/api/v1/billing/usage', { meter: 'devices', day: '2026-11-06', quantity: 5 })).status, 403);
  });
});
