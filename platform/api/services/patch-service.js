/**
 * Patch management.
 *
 * The valuable question is not "is a patch available" — Windows Update already
 * answers that. It is: "which of my 2,000 endpoints are still exposed to
 * CVE-2024-21412, and what happened when I pushed the fix?" That is a rollout,
 * and a rollout has to survive the thing that actually blocks patching:
 * reboots during business hours.
 *
 * So the model is a campaign — catalog entry, target set, maintenance window,
 * and one state row per device — rather than a "patch now" button. The button
 * is what produces 200 tickets on Monday morning.
 */

/** Deployment states and which transitions are legal. */
export const DEPLOYMENT_STATES = Object.freeze({
  pending: ['downloading', 'skipped', 'failed'],
  downloading: ['installed', 'failed', 'skipped'],
  installed: ['reboot_required', 'verified', 'failed'],
  reboot_required: ['verified', 'failed'],
  // Once verified, only a later patch cycle changes the state.
  verified: [],
  failed: ['pending'],
  skipped: ['pending'],
});

/** Is this transition allowed? A state machine that is not enforced is a typo. */
export function canTransition(from, to) {
  return (DEPLOYMENT_STATES[from] ?? []).includes(to);
}

/**
 * Severity of a patch derived from what it closes.
 *
 * A patch closing a CVE that is being actively exploited is not "important";
 * it is an emergency, and treating both the same way means everything is
 * urgent and therefore nothing is.
 */
export function patchPriority(patch) {
  const severity = String(patch.severity ?? 'important').toLowerCase();
  const cves = Array.isArray(patch.cves) ? patch.cves : [];
  if (severity === 'critical' && cves.length > 0) return { level: 'emergency', withinHours: 24 };
  if (severity === 'critical') return { level: 'urgent', withinHours: 72 };
  if (severity === 'important') return { level: 'scheduled', withinDays: 14 };
  return { level: 'routine', withinDays: 30 };
}

/**
 * Is `now` inside the maintenance window?
 *
 * Windows are stored as local times (HH:MM) because "after 22:00" is a human
 * instruction, not a UTC instant. The caller supplies the tenant's offset.
 * A window may wrap midnight, which is the common case for patching.
 */
export function withinMaintenanceWindow({ now, start, end, utcOffsetMinutes = 0 }) {
  if (!start || !end) return false;
  const local = new Date(new Date(now).getTime() + utcOffsetMinutes * 60_000);
  const minutes = local.getUTCHours() * 60 + local.getUTCMinutes();
  const [sh, sm] = String(start).split(':').map(Number);
  const [eh, em] = String(end).split(':').map(Number);
  if ([sh, sm, eh, em].some((n) => !Number.isFinite(n))) return false;
  const from = sh * 60 + sm;
  const to = eh * 60 + em;
  if (from === to) return true; // a zero-length window means "any time"
  // Wrapping windows (22:00 → 04:00) are the normal case for patching.
  return from < to ? minutes >= from && minutes < to : minutes >= from || minutes < to;
}

/**
 * Decide what to do with one device in a rollout.
 *
 * @returns {{state:string, reason:string}}
 */
export function decideDevice({ device, patch, inWindow, alreadyVerified }) {
  if (alreadyVerified) return { state: 'verified', reason: 'Already verified in this rollout.' };
  if (device.status === 'isolated') {
    // An isolated device cannot download a patch. Marking it failed would be
    // wrong; it is blocked by containment, which is a deliberate state.
    return { state: 'skipped', reason: 'Device is isolated by containment; release it before patching.' };
  }
  if (device.status === 'offline') {
    return { state: 'pending', reason: 'Device is offline; the deployment waits for its next check-in.' };
  }
  if (!inWindow) {
    return { state: 'pending', reason: 'Outside the maintenance window; will deploy in the next one.' };
  }
  return {
    state: 'downloading',
    reason: patch.requiresReboot
      ? 'Dispatched. A reboot will be required to finish.'
      : 'Dispatched.',
  };
}

/**
 * Rollout progress, computed rather than stored.
 *
 * A stored percentage is a cache that goes stale on the first retry; computing
 * it from the deployment rows means the number on screen is always the number
 * of rows behind it.
 */
export function rolloutProgress(deployments) {
  const counts = {};
  for (const row of deployments) counts[row.state] = (counts[row.state] ?? 0) + 1;
  const total = deployments.length;
  const done = (counts.verified ?? 0) + (counts.installed ?? 0) + (counts.reboot_required ?? 0);
  const failed = counts.failed ?? 0;
  const remaining = total - done - failed - (counts.skipped ?? 0);

  return {
    total,
    counts,
    verified: counts.verified ?? 0,
    installed: (counts.installed ?? 0) + (counts.reboot_required ?? 0),
    failed,
    skipped: counts.skipped ?? 0,
    remaining: Math.max(0, remaining),
    percentComplete: total === 0 ? 0 : Math.round((done / total) * 100),
  };
}

/**
 * Exposure: which CVEs are still open in this fleet.
 *
 * This is the auditor's question, so it is answered from patches that were
 * verified rather than from patches that were merely scheduled. A CVE with a
 * pending rollout is still open.
 */
export function cveExposure({ catalog, verifiedByPatchId }) {
  const open = new Map();
  for (const patch of catalog) {
    const verifiedCount = verifiedByPatchId.get(patch.id) ?? 0;
    const targetCount = patch.targetCount ?? verifiedCount;
    if (targetCount > 0 && verifiedCount >= targetCount) continue;
    for (const cve of patch.cves ?? []) {
      if (!open.has(cve)) {
        open.set(cve, { cve, patches: [], exposedDevices: 0, severity: patch.severity, earliestRelease: patch.releasedAt });
      }
      const entry = open.get(cve);
      entry.patches.push(patch.identifier);
      entry.exposedDevices += Math.max(0, targetCount - verifiedCount);
      // A CVE closed by several patches is as severe as its worst patch.
      const rank = { low: 0, moderate: 1, important: 2, critical: 3 };
      if ((rank[patch.severity] ?? 0) > (rank[entry.severity] ?? 0)) entry.severity = patch.severity;
    }
  }
  return [...open.values()].sort((a, b) => b.exposedDevices - a.exposedDevices);
}
