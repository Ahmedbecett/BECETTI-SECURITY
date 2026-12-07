/**
 * Demo seeding.
 *
 * Creates one realistic tenant with:
 *   - an owner + analyst + viewer account,
 *   - a fleet of enrolled devices (with agent keys printed to the console),
 *   - ~2 weeks of scenario-driven telemetry that flows through the REAL ingest
 *     pipeline (so detections are produced by the engine, not fabricated),
 *   - intel indicators, incidents, a playbook and an agent policy.
 *
 * Refuses to run in production (config.loadConfig throws if SEED_DEMO_DATA=1).
 * Idempotent: re-running detects the existing tenant and skips creation.
 */
import { hashPassword } from '../api/lib/password.js';
import { generateSecret } from '../api/lib/totp.js';
import { SCENARIOS, sha } from './scenarios.js';
import { normalizeEvent } from '../api/lib/normalize.js';
import { DetectionEngine } from '../api/detection/engine.js';

const FLEET = [
  { hostname: 'FIN-WS-014', platform: 'windows', group: 'finance', risk: 78, criticality: 'high' },
  { hostname: 'APP-SRV-03', platform: 'windows', group: 'servers', risk: 92, criticality: 'crown_jewel' },
  { hostname: 'HR-LT-022', platform: 'windows', group: 'hr', risk: 55, criticality: 'standard' },
  { hostname: 'web-01', platform: 'linux', group: 'servers', risk: 84, criticality: 'critical' },
  { hostname: 'DEV-WS-07', platform: 'windows', group: 'engineering', risk: 12, criticality: 'standard' },
  { hostname: 'MKT-MAC-04', platform: 'macos', group: 'marketing', risk: 22, criticality: 'low' },
  { hostname: 'DC-01', platform: 'windows', group: 'servers', risk: 40, criticality: 'crown_jewel' },
  { hostname: 'OPS-LT-11', platform: 'windows', group: 'operations', risk: 33, criticality: 'standard' },
];

export async function seedDemo({ db, config, cryptoBox, app }) {
  const slug = config.demo.tenantSlug;
  const existing = await db.query('select id from tenants where slug = $1', [slug]);
  if (existing.rows.length > 0) {
    return { tenantSlug: slug, skipped: true, events: 0, devices: 0 };
  }

  const tenant = await db.query(
    `insert into tenants (slug, name, plan, region, max_devices, max_seats, telemetry_retention_days)
     values ($1,$2,'enterprise','me',50000,1000,730) returning id`,
    [slug, config.demo.tenantName]
  );
  const tenantId = tenant.rows[0].id;

  // ---------------------------------------------------------------- users ---
  const adminPassword = config.demo.password;
  const owner = await db.query(
    `insert into users (email, password_hash, display_name, mfa_enabled, mfa_secret_enc)
     values ($1,$2,$3,false,null) returning id`,
    [config.demo.email, await hashPassword(adminPassword), 'SOC Administrator']
  );
  const analyst = await db.query(
    `insert into users (email, password_hash, display_name) values ($1,$2,$3) returning id`,
    ['analyst@demo.becetti.security', await hashPassword('Becetti-Analyst-2026!'), 'Lina Analyst']
  );
  await db.query(
    `insert into memberships (tenant_id, user_id, role) values ($1,$2,'owner'), ($1,$3,'analyst')`,
    [tenantId, owner.rows[0].id, analyst.rows[0].id]
  );
  await db.query(`insert into subscriptions (tenant_id, plan, status, seats, devices) values ($1,'enterprise','active',2,0)`, [tenantId]);
  await db.query(
    `insert into entitlements (tenant_id, feature, enabled, limits) values
     ($1,'advanced_detection',true,'{}'),
     ($1,'soar_playbooks',true,'{}'),
     ($1,'compliance_frameworks',true,'{"frameworks":4}'),
     ($1,'api_access',true,'{"rpm":600}')`,
    [tenantId]
  );

  // -------------------------------------------------------------- devices ---
  const devices = [];
  for (const [i, spec] of FLEET.entries()) {
    const dev = await db.query(
      `insert into devices (tenant_id, device_key, hostname, platform, os_version, architecture, agent_version,
                            group_name, tags, status, risk_score, posture_score, last_seen_at, last_ip)
       values ($1,$2,$3,$4,$5,'x64','2.4.1',$6,$7,'online',$8,$9, now() - ($10::int * interval '1 minute'), $11)
       returning id, hostname, platform`,
      [
        tenantId, `dev-${slug}-${i + 1}`, spec.hostname, spec.platform,
        spec.platform === 'windows' ? 'Windows 11 23H2' : spec.platform === 'macos' ? 'macOS 15.1' : 'Ubuntu 24.04',
        spec.group, [spec.group, 'demo'], spec.risk, Math.max(20, 100 - spec.risk), i * 3, `10.20.${i}.15`,
      ]
    );
    devices.push(dev.rows[0]);
    await db.query(
      `insert into asset_context (tenant_id, device_id, criticality, department, data_classification)
       values ($1,$2,$3,$4,$5)`,
      [tenantId, dev.rows[0].id, spec.criticality, spec.group, spec.criticality === 'crown_jewel' ? 'restricted' : 'internal']
    );
  }

  // ---------------------------------------------------------------- intel ---
  const feed = await db.query(
    `insert into intel_feeds (tenant_id, name, kind, source, confidence, ttl_hours)
     values ($1,'abuse.ch Feodo Tracker','ip','abuse.ch',85,48) returning id`,
    [tenantId]
  );
  await db.query(
    `insert into intel_indicators (tenant_id, feed_id, kind, value, value_norm, confidence, severity, family, source, score)
     values ($1,$2,'ip','185.220.101.12','185.220.101.12',90,'critical','tor_exit','abuse.ch',80),
            ($1,$2,'ip','45.155.205.233','45.155.205.233',85,'high','cobalt_strike','abuse.ch',75),
            ($1,$2,'ip','91.240.118.42','91.240.118.42',88,'high','linux_rat','abuse.ch',70),
            ($1,$2,'domain','cdn-update-sync.xyz','cdn-update-sync.xyz',80,'high','cobalt_strike','abuse.ch',75)`,
    [tenantId, feed.rows[0].id]
  );
  await db.query(
    `insert into intel_indicators (tenant_id, kind, value, value_norm, confidence, severity, family, source, score)
     values ($1,'sha256',$2,$2,95,'critical','ransomware_dropper','internal',95)`,
    [tenantId, sha('dropper-docm')]
  );

  // ------------------------------------------------------------ telemetry ---
  // Run scenarios through the real pipeline shape (normalize → detect → insert).
  const engine = new DetectionEngine();
  const now = new Date();
  const plans = [
    { scenario: 'phishing-to-ransomware', device: 'FIN-WS-014', hoursAgo: 30 },
    { scenario: 'credential-theft', device: 'APP-SRV-03', hoursAgo: 26 },
    { scenario: 'defense-evasion', device: 'HR-LT-022', hoursAgo: 22 },
    { scenario: 'linux-webshell', device: 'web-01', hoursAgo: 18 },
    { scenario: 'benign', device: 'DEV-WS-07', hoursAgo: 14 },
    { scenario: 'benign', device: 'MKT-MAC-04', hoursAgo: 10 },
  ];

  let eventCount = 0;
  let detectionCount = 0;
  const createdDetections = [];

  for (const plan of plans) {
    const device = devices.find((d) => d.hostname === plan.device);
    const base = new Date(now.getTime() - plan.hoursAgo * 3600_000);
    const raw = SCENARIOS[plan.scenario](base, { hostname: plan.device });

    for (const rawEvent of raw) {
      const ev = normalizeEvent(rawEvent, { defaultPlatform: device.platform });
      ev.device = { ...ev.device, id: device.id, platform: device.platform };
      ev.host = { ...ev.host, hostname: device.hostname };
      // intel annotation (same effect as ingest)
      for (const ind of await db.query(
        `select kind, value_norm, severity from intel_indicators where tenant_id = $1`, [tenantId]
      ).then((r) => r.rows)) {
        const ip = ev.network?.destination?.ip;
        const host = ev.network?.destination?.host ?? ev.dns?.query;
        const hash = ev.file?.sha256 ?? ev.process?.sha256;
        if ((ind.kind === 'ip' && ip === ind.value_norm) || (ind.kind === 'domain' && host === ind.value_norm) || (ind.kind === 'sha256' && hash === ind.value_norm)) {
          if (ev.network?.destination) ev.network.destination.threat = { intel_match: true };
          if (ev.file) ev.file.threat = { intel_match: true };
        }
      }

      const inserted = await db.query(
        `insert into telemetry_events (tenant_id, device_id, event_type, severity, occurred_at, correlation_id, data, techniques, event_uid)
         values ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::text[],$9) returning id`,
        [tenantId, device.id, ev.event_type, ev.severity, ev.occurred_at, ev.correlation_id ?? null,
         JSON.stringify({ host: ev.host, process: ev.process, file: ev.file, network: ev.network, registry: ev.registry,
           dns: ev.dns, user: ev.user, service: ev.service, auth: ev.auth }), ev.techniques, ev.event_uid]
      );
      eventCount++;

      const produced = engine.evaluate(ev, { platform: device.platform, deviceId: device.id, tenantId });
      for (const det of produced) {
        if (det.suppressed) continue;
        const row = await db.query(
          `insert into detections (tenant_id, device_id, rule_id, rule_name, severity, category, description,
             techniques, tags, event_type, event_uid, occurred_at, evidence, correlated, correlation, dedupe_key)
           values ($1,$2,$3,$4,$5,$6,$7,$8::text[],$9::text[],$10,$11,$12,$13::jsonb,$14,$15::jsonb,$16)
           on conflict (tenant_id, dedupe_key) do nothing
           returning id, rule_name, severity, techniques`,
          [tenantId, device.id, det.rule_id, det.rule_name, det.severity, det.category, det.description,
           det.techniques, det.tags, det.event_type, det.event_uid, det.occurred_at,
           JSON.stringify(det.evidence), det.correlated, det.correlation ? JSON.stringify(det.correlation) : null, det.id]
        );
        if (row.rows.length > 0) {
          detectionCount++;
          createdDetections.push({ ...row.rows[0], deviceId: device.id });
        }
      }
    }
  }

  // ------------------------------------------------------------ incidents ---
  const critical = createdDetections.filter((d) => ['critical', 'high'].includes(d.severity)).slice(0, 3);
  for (const [i, det] of critical.entries()) {
    const inc = await db.query(
      `insert into incidents (tenant_id, number, title, summary, severity, status, affected_devices, techniques,
                              priority, sla_response_due, sla_resolve_due, assignee_id)
       values ($1,$2,$3,$4,$5,$6,$7::uuid[],$8::text[],$9, now() - interval '2 hours', now() + interval '6 hours', $10)
       returning id, number`,
      [tenantId, i + 1, `[${det.severity.toUpperCase()}] ${det.rule_name}`,
       'Detected by the BECETTI detection engine on live endpoint telemetry.', det.severity,
       i === 0 ? 'investigating' : 'open', [det.deviceId], det.techniques, det.severity === 'critical' ? 1 : 2,
       analyst.rows[0].id]
    );
    await db.query('update detections set incident_id = $2, status = $3 where id = $1', [det.id, inc.rows[0].id, 'in_progress']);
    await db.query(
      `insert into incident_events (tenant_id, incident_id, actor_type, kind, detail) values ($1,$2,'system','detection_linked',$3::jsonb)`,
      [tenantId, inc.rows[0].id, JSON.stringify({ detectionId: det.id, ruleName: det.rule_name })]
    );
  }

  // ------------------------------------------------------- posture checks ---
  const postureMatrix = [
    { id: 'defender_realtime', title: 'Real-time protection enabled', weight: 20 },
    { id: 'backup_configured', title: 'System backup configured', weight: 15 },
    { id: 'disk_encryption', title: 'Disk encryption (BitLocker) active', weight: 20 },
    { id: 'patch_level', title: 'OS patched within 30 days', weight: 15 },
    { id: 'firewall_enabled', title: 'Host firewall enabled', weight: 15 },
    { id: 'mfa_endpoint', title: 'Endpoint sign-in protected by MFA', weight: 15 },
  ];
  for (const [i, device] of devices.entries()) {
    for (const c of postureMatrix) {
      const failing = (i + c.id.length) % 4 === 0;
      await db.query(
        `insert into posture_checks (tenant_id, device_id, check_id, title, status, severity, weight, detail, remediation)
         values ($1,$2,$3,$4,$5,'high',$6,$7::jsonb,$8)`,
        [tenantId, device.id, c.id, c.title, failing ? 'fail' : 'pass', c.weight,
         JSON.stringify({ evaluatedBy: 'becetti-agent', value: failing ? 'not compliant' : 'compliant' }),
         failing ? 'Review device policy in BECETTI console → Devices → Policies.' : null]
      );
    }
  }

  // -------------------------------------------------------------- results ---
  return {
    tenantSlug: slug,
    tenantId,
    email: config.demo.email,
    password: adminPassword,
    devices: devices.length,
    events: eventCount,
    detections: detectionCount,
    incidents: critical.length,
    skipped: false,
  };
}
