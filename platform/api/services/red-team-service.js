/**
 * Autonomous red teaming / breach-and-attack simulation.
 *
 * The product question this answers is not "how secure are you, out of 100".
 * It is "if an attacker tried this here today, would they get in, and what
 * would have stopped them". That is what a board pays for, so every run
 * produces a path and a named gap, not a score.
 *
 * Safety properties, in order of importance:
 *
 *  1. **No real attack.** Steps are a closed vocabulary of *observations*:
 *     the service asks the platform "is there a detection rule covering
 *     T1003?" and "does telemetry show this technique being caught?". It never
 *     executes a payload, opens an SMB connection, or touches a real machine.
 *     A simulation engine that can actually dump credentials is a liability
 *     the first time it runs against production.
 *  2. **Deterministic.** The same fleet state produces the same path, so a
 *     re-run after a fix shows the fix and not random noise.
 *  3. **Explainable.** Each step records what was checked and what found it.
 */

/**
 * The closed vocabulary. Anything outside this list is rejected, so a
 * tenant-authored scenario cannot introduce an executable step.
 */
export const STEP_OPS = Object.freeze([
  'read_process_memory',
  'connect_smb',
  'elevate_via_autoelevate',
  'create_scheduled_task',
  'patch_amsi',
  'scan_network',
  'exfil_dns',
  'assert_detected',
  'assert_blocked',
]);

/** Map an ATT&CK technique to the detection categories that are expected to cover it. */
const TECHNIQUE_COVERAGE = {
  T1003: { category: 'credential_access', keywords: ['credential', 'lsass', 'mimikatz', 'dump'] },
  'T1021.002': { category: 'lateral_movement', keywords: ['lateral', 'smb', 'admin share', 'psexec'] },
  'T1548.002': { category: 'privilege_escalation', keywords: ['uac', 'elevation', 'bypass'] },
  'T1053.005': { category: 'persistence', keywords: ['scheduled task', 'schtasks', 'persistence'] },
  'T1562.001': { category: 'defense_evasion', keywords: ['amsi', 'evasion', 'defense'] },
  T1046: { category: 'discovery', keywords: ['discovery', 'scan', 'network'] },
  'T1048.003': { category: 'exfiltration', keywords: ['dns', 'tunnel', 'exfiltration'] },
};

/** Validate a scenario definition before it is stored. */
export function validateSteps(steps) {
  if (!Array.isArray(steps) || steps.length === 0) {
    return { valid: false, reason: 'A scenario needs at least one step.' };
  }
  if (steps.length > 20) return { valid: false, reason: 'A scenario may have at most 20 steps.' };

  for (const [i, step] of steps.entries()) {
    if (!step || typeof step !== 'object') return { valid: false, reason: `Step ${i + 1} is not an object.` };
    if (!STEP_OPS.includes(step.op)) {
      return { valid: false, reason: `Step ${i + 1} uses "${step.op}", which is not a simulation operation. Allowed: ${STEP_OPS.join(', ')}.` };
    }
  }

  // A scenario that never asserts anything produces a path with no verdict.
  if (!steps.some((s) => s.op === 'assert_detected' || s.op === 'assert_blocked')) {
    return { valid: false, reason: 'A scenario must include an assertion step (assert_detected or assert_blocked).' };
  }
  return { valid: true };
}

/**
 * Run a scenario against a tenant's real posture.
 *
 * @param {object} args
 * @param {object} args.db
 * @param {string} args.tenantId
 * @param {object} args.scenario  row from red_team_scenarios
 * @param {Date}   [args.now]
 */
export async function executeScenario({ db, tenantId, scenario, now = new Date() }) {
  const coverage = TECHNIQUE_COVERAGE[scenario.technique] ?? { category: scenario.category, keywords: [] };

  // 1. Does any enabled detection rule claim to cover this technique?
  const rules = await db.query(
    `select id, rule_id, name, enabled from detection_rules
      where tenant_id = $1 and (rule_id = $2 or lower(coalesce(name,'')) similar to $3)`,
    [tenantId, scenario.technique, `%(${coverage.keywords.join('|')})%`],
  );

  // 2. Has this technique actually been caught? Real evidence beats a rule
  //    that exists on paper.
  const fired = await db.query(
    `select count(*)::int as n from detections
      where tenant_id = $1 and detected_at > now() - interval '30 days'
        and (techniques @> $2::text[] or lower(rule_name) similar to $3)`,
    [tenantId, [scenario.technique], `%(${coverage.keywords.join('|')})%`],
  );

  // 3. Is the fleet actually reporting? A technique "covered" on a machine
  //    that went silent is not covered.
  const devices = await db.query(
    `select count(*) filter (where last_seen_at > now() - interval '15 minutes')::int as online,
            count(*)::int as total
       from devices where tenant_id = $1 and status <> 'decommissioned'`,
    [tenantId],
  );

  const enabledRules = rules.rows.filter((r) => r.enabled);
  const detectionsFired = fired.rows[0]?.n ?? 0;
  const online = devices.rows[0]?.online ?? 0;
  const total = devices.rows[0]?.total ?? 0;

  const path = [];
  const findings = [];

  // Walk the authored steps, recording what each one observed. Assertion steps
  // are the ones that decide the verdict.
  let attackSucceeded = true;

  for (const step of scenario.steps) {
    if (step.op === 'assert_detected' || step.op === 'assert_blocked') {
      const detected = enabledRules.length > 0 && detectionsFired > 0;
      const blocked = detected && online > 0;

      path.push({
        step: step.op,
        observed: { rulesCovering: enabledRules.length, detectionsLast30d: detectionsFired, agentsOnline: online },
        result: blocked ? 'prevented' : detected ? 'detected_only' : 'undetected',
        at: now.toISOString(),
      });

      if (step.op === 'assert_blocked') {
        attackSucceeded = attackSucceeded && !blocked;
      } else {
        // Detection alone means the attack reached the host but was seen.
        attackSucceeded = attackSucceeded && !detected;
      }
      continue;
    }

    // A simulation step is an observation of posture, never an action.
    path.push({
      step: step.op,
      target: step.target ?? null,
      simulated: true,
      observed: {
        technique: scenario.technique,
        category: coverage.category,
        // Whether this operation would be visible to the platform's
        // telemetry, which is what decides detectability.
        contributesTelemetry: ['read_process_memory', 'connect_smb', 'patch_amsi', 'exfil_dns', 'scan_network'].includes(step.op),
      },
      at: now.toISOString(),
    });
  }

  // Findings are written for the person who has to fix them.
  if (enabledRules.length === 0) {
    findings.push({
      severity: 'critical',
      title: `No detection rule covers ${scenario.technique}`,
      detail: `Nothing in this workspace would notice "${scenario.name}". An attacker could use this technique without raising an alert.`,
      remediation: 'Enable a detection rule that maps to this technique, or import one from the rule library.',
    });
  } else if (detectionsFired === 0) {
    findings.push({
      severity: 'medium',
      title: `${enabledRules.length} rule(s) cover ${scenario.technique}, but nothing has matched in 30 days`,
      detail: 'The rule exists and is enabled. Zero matches may mean no attempt was made — or that telemetry is not arriving in the shape the rule expects.',
      remediation: 'Confirm the endpoint is reporting the telemetry this rule reads. A rule that never fires is worth double-checking, not celebrating.',
    });
  }

  if (total > 0 && online === 0) {
    findings.push({
      severity: 'critical',
      title: 'No endpoint is currently reporting',
      detail: 'Every device in this workspace is offline or silent. Detection is not possible until the agents reconnect.',
      remediation: 'Check that the Becetti agent service is running on the endpoints and can reach this platform.',
    });
  } else if (total > 0 && online < total) {
    findings.push({
      severity: 'medium',
      title: `${total - online} of ${total} endpoint(s) are not reporting`,
      detail: 'These devices are outside detection coverage right now. An attack on them would be invisible.',
      remediation: 'Investigate the silent agents before relying on the fleet-wide result.',
    });
  }

  if (findings.length === 0) {
    findings.push({
      severity: 'info',
      title: `Covered: ${scenario.technique}`,
      detail: `${enabledRules.length} enabled rule(s) cover this technique, and ${detectionsFired} matching detection(s) were recorded in the last 30 days.`,
      remediation: 'No action required.',
    });
  }

  const severity = findings.some((f) => f.severity === 'critical') ? 'critical'
    : findings.some((f) => f.severity === 'high') ? 'high'
      : findings.some((f) => f.severity === 'medium') ? 'medium' : 'info';

  return {
    attackSucceeded,
    path,
    detectionsFired,
    findings,
    severity,
    // A plain sentence for the report.
    summary: attackSucceeded
      ? `An attacker could likely use "${scenario.name}" without being stopped.`
      : `"${scenario.name}" would be detected or blocked with the controls in place today.`,
  };
}

export const __test__ = { TECHNIQUE_COVERAGE };
