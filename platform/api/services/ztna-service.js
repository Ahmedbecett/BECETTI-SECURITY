/**
 * Zero-trust network access.
 *
 * The premise: being on the office network proves nothing. Access to the
 * payroll application is decided from the device's *posture* — is it enrolled,
 * is its agent current, is it encrypted, is it free of active detections — at
 * the moment of the request, not from which subnet the packet arrived on.
 *
 * Three design decisions that matter more than the policy language:
 *
 *  1. **Deny by default.** A request that matches no policy is denied, and the
 *     reason says so. The alternative — allow when nothing matches, to avoid
 *     breaking things — turns a misconfiguration into free lateral movement.
 *
 *  2. **The posture snapshot is stored with the decision.** Once a device's
 *     posture changes, a decision recorded without its inputs cannot be
 *     reviewed, and "why was this allowed?" becomes unanswerable exactly when
 *     it matters.
 *
 *  3. **Evaluation is pure and ordered.** Given the same policies and posture
 *     it always produces the same answer, so a decision can be reproduced in an
 *     incident review months later.
 */

/** Posture thresholds. Every one of these is a question with a defensible answer. */
export const POSTURE_RULES = Object.freeze({
  enrolled: { label: 'Device is enrolled in this workspace', weight: 'mandatory' },
  agentFresh: { label: 'Security agent checked in within 24 hours', weight: 'mandatory' },
  diskEncrypted: { label: 'Disk encryption is enabled', weight: 'strong' },
  realTimeProtected: { label: 'Real-time protection is active', weight: 'strong' },
  noActiveCritical: { label: 'No unresolved critical detections', weight: 'strong' },
  osSupported: { label: 'Operating system is still receiving security updates', weight: 'moderate' },
  firewallOn: { label: 'Host firewall is enabled', weight: 'moderate' },
});

/**
 * Evaluate a device's posture into a set of named facts.
 *
 * Returns facts, not a score: a score hides which control failed, and the
 * whole point of ZTNA is that the *reason* is shown to the person blocked.
 */
export function assessPosture({ device, lastCheckinAt, now = Date.now() }) {
  const facts = {
    enrolled: Boolean(device?.id),
    agentFresh: lastCheckinAt ? (now - new Date(lastCheckinAt).getTime()) < 24 * 3_600_000 : false,
    diskEncrypted: device?.diskEncrypted === true,
    realTimeProtected: device?.realTimeProtected === true,
    noActiveCritical: (device?.activeCriticalDetections ?? 0) === 0,
    osSupported: device?.osSupported !== false,
    firewallOn: device?.firewallOn === true,
  };

  const failed = Object.entries(POSTURE_RULES)
    .filter(([key]) => facts[key] !== true)
    .map(([key, rule]) => ({ key, label: rule.label, weight: rule.weight }));

  const mandatoryFailures = failed.filter((f) => f.weight === 'mandatory');
  return {
    facts,
    failed,
    // A device missing a mandatory control is not "mostly trusted".
    compliant: mandatoryFailures.length === 0,
    mandatoryFailures: mandatoryFailures.length,
    strongFailures: failed.filter((f) => f.weight === 'strong').length,
  };
}

/**
 * Does a policy's condition set hold for this request?
 *
 * A condition object may contain:
 *   require: ['diskEncrypted', ...]   — every listed fact must be true
 *   forbid:  ['noActiveCritical', ...] — every listed fact must be true (named
 *            here as "these must not be violated"; confusing, so `require`
 *            alone is the documented form and `forbid` is not supported)
 *   groups:  ['Finance', ...]          — device must be in one of these groups
 *   users:   ['cfo@corp.ae']           — the requesting user must be listed
 *   platforms: ['windows','macos']
 *   maxRiskScore: 60
 *
 * Unknown keys are ignored by the evaluator but rejected at the API boundary,
 * so an administrator who misspells a condition sees an error rather than a
 * policy that silently allows everything.
 */
export function conditionsHold(conditions, { posture, device, user }) {
  const c = conditions ?? {};
  const reasons = [];

  for (const fact of c.require ?? []) {
    if (posture.facts[fact] !== true) {
      const rule = POSTURE_RULES[fact];
      reasons.push(rule ? rule.label : `Posture requirement "${fact}" is not met`);
    }
  }

  if (Array.isArray(c.groups) && c.groups.length > 0) {
    const group = device?.groupName ?? device?.group_name ?? null;
    if (!c.groups.includes(group)) reasons.push(`Device is in group "${group ?? 'none'}", not ${c.groups.join(' / ')}`);
  }

  if (Array.isArray(c.users) && c.users.length > 0) {
    const email = String(user?.email ?? '').toLowerCase();
    if (!c.users.map((u) => String(u).toLowerCase()).includes(email)) {
      reasons.push('Your account is not on this policy');
    }
  }

  if (Array.isArray(c.platforms) && c.platforms.length > 0) {
    if (!c.platforms.includes(device?.platform)) reasons.push(`Platform ${device?.platform ?? 'unknown'} is not permitted`);
  }

  if (typeof c.maxRiskScore === 'number') {
    const risk = Number(device?.riskScore ?? device?.risk_score ?? 0);
    if (risk > c.maxRiskScore) reasons.push(`Device risk score ${risk} is above the limit of ${c.maxRiskScore}`);
  }

  return { hold: reasons.length === 0, reasons };
}

/**
 * Make an access decision.
 *
 * @param {object} args
 * @param {Array} args.policies  ordered by priority, ascending
 * @param {object} args.posture   result of assessPosture()
 * @param {object} args.device
 * @param {object} args.user
 * @param {string|null} args.applicationId
 * @returns {{decision:'allow'|'deny'|'allow_and_record', policyId:string|null, reason:string}}
 */
export function decide({ policies = [], posture, device, user, applicationId = null }) {
  // A device failing a mandatory control never reaches policy evaluation. This
  // is deliberately before the loop so no policy can grant access around it.
  if (posture.mandatoryFailures > 0) {
    const first = posture.failed.find((f) => f.weight === 'mandatory');
    return {
      decision: 'deny',
      policyId: null,
      reason: first ? first.label : 'Device does not meet the minimum posture for any access.',
    };
  }

  const ordered = [...policies].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));

  for (const policy of ordered) {
    // An application-specific policy only applies to that application; the
    // tenant default (applicationId null) applies to everything else.
    const scoped = policy.applicationId ?? policy.application_id ?? null;
    if (scoped !== null && scoped !== applicationId) continue;
    if (scoped === null && applicationId !== null) {
      // The default policy is the fallback: try specific policies first.
      continue;
    }

    const { hold, reasons } = conditionsHold(policy.conditions, { posture, device, user });
    if (!hold) continue;

    return {
      decision: policy.action ?? 'deny',
      policyId: policy.id ?? null,
      reason: policy.action === 'allow'
        ? `Allowed by policy "${policy.name}".`
        : policy.action === 'allow_and_record'
          ? `Allowed by policy "${policy.name}" with full session recording.`
          : `Denied by policy "${policy.name}".`,
      // Kept so a "why did the other policy not apply" question is answerable.
      evaluated: policy.name,
      skipped: reasons,
    };
  }

  // The tenant default is tried last even when it is ordered first, because a
  // broad "allow" at priority 1 must not shadow a specific denial at priority 50.
  const fallback = ordered.find((p) => (p.applicationId ?? p.application_id ?? null) === null);
  if (fallback) {
    const { hold } = conditionsHold(fallback.conditions, { posture, device, user });
    if (hold && fallback.action === 'allow') {
      return { decision: 'allow', policyId: fallback.id ?? null, reason: `Allowed by default policy "${fallback.name}".` };
    }
  }

  return {
    decision: 'deny',
    policyId: null,
    reason: 'No policy grants access to this application. Access is denied by default.',
  };
}

/** Human-readable summary of which controls a blocked user must fix. */
export function remediationFor(posture) {
  const relevant = posture.failed.filter((f) => f.weight === 'mandatory' || f.weight === 'strong');
  if (relevant.length === 0) return 'No posture problems detected.';
  return `Fix before retrying: ${relevant.map((f) => f.label).join('; ')}.`;
}
