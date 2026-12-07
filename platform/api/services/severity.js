/** Shared severity ordering used by detections, incidents and playbooks. */
export const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
export const SEVERITY_ORDER = Object.freeze(['info', 'low', 'medium', 'high', 'critical']);

export function atLeast(severity, threshold) {
  return (SEVERITY_RANK[severity] ?? -1) >= (SEVERITY_RANK[threshold] ?? 99);
}

export function maxSeverity(list) {
  return (list ?? []).reduce((acc, s) => ((SEVERITY_RANK[s] ?? -1) > (SEVERITY_RANK[acc] ?? -1) ? s : acc), 'info');
}
