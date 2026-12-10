/**
 * Rule catalog validator (run in CI and locally).
 *
 * For every built-in rule:
 *   1. every `regex` leaf must compile;
 *   2. every referenced MITRE technique must exist in the catalog;
 *   3. the rule must actually fire on at least one event from a scenario corpus
 *      that is labelled with the rules it should trigger.
 *
 * This catches the class of bug where a regex silently fails to compile (or
 * never matches because of escaping) and the rule becomes dead weight.
 */
import { BUILTIN_RULES } from '../api/detection/builtin-rules.js';
import { TECHNIQUES_BY_ID } from '../api/detection/mitre.js';
import { normalizeEvent } from '../api/lib/normalize.js';
import { DetectionEngine } from '../api/detection/engine.js';
import {
  phishingToRansomware, credentialTheft, defenseEvasion, linuxWebShell, benignActivity,
} from './scenarios.js';

export const EXPECTED = {
  'phishing-to-ransomware': ['becetti.exec.001', 'becetti.exec.003', 'becetti.persist.002', 'becetti.evasion.004', 'becetti.impact.001'],
  'credential-theft': ['becetti.cred.001', 'becetti.net.005'],
  'defense-evasion': ['becetti.evasion.001', 'becetti.evasion.003', 'becetti.evasion.007'],
  'linux-webshell': ['becetti.exec.010', 'becetti.persist.008', 'becetti.net.003'],
  'benign': [],
};

const SCENARIOS = {
  'phishing-to-ransomware': [phishingToRansomware, 'windows'],
  'credential-theft': [credentialTheft, 'windows'],
  'defense-evasion': [defenseEvasion, 'windows'],
  'linux-webshell': [linuxWebShell, 'linux'],
  'benign': [benignActivity, 'windows'],
};

function walk(node, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (Array.isArray(node.all)) node.all.forEach((c) => walk(c, out));
  if (Array.isArray(node.any)) node.any.forEach((c) => walk(c, out));
  if (node.not) walk(node.not, out);
  if (node.field && node.op === 'regex') out.push(node);
  return out;
}

export function validateCatalog() {
  const errors = [];
  const warnings = [];

  // 1 + 2: static checks
  for (const rule of BUILTIN_RULES) {
    for (const leaf of walk(rule.condition)) {
      const pat = typeof leaf.value === 'string' ? leaf.value : leaf.value?.pattern;
      try {
        new RegExp(pat, 'i');
      } catch (err) {
        errors.push(`${rule.id}: invalid regex /${pat}/ — ${err.message}`);
      }
    }
    for (const t of rule.techniques) {
      if (!TECHNIQUES_BY_ID.has(t)) errors.push(`${rule.id}: unknown technique ${t}`);
    }
    if (!rule.description) warnings.push(`${rule.id}: missing description`);
    if (!rule.falsePositives) warnings.push(`${rule.id}: missing false-positive profile`);
  }

  // 3: behavioural checks
  const firedByScenario = {};
  for (const [name, [factory, platform]] of Object.entries(SCENARIOS)) {
    const engine = new DetectionEngine();
    const fired = new Set();
    for (const raw of factory()) {
      const ev = normalizeEvent(raw, { defaultPlatform: platform });
      for (const d of engine.evaluate(ev, { platform, deviceId: 'v', tenantId: 't' })) {
        if (!d.suppressed) fired.add(d.rule_id);
      }
    }
    firedByScenario[name] = fired;
    for (const expected of EXPECTED[name]) {
      if (!fired.has(expected)) errors.push(`rule ${expected} did not fire on scenario "${name}"`);
    }
  }

  const firedAnywhere = new Set(Object.values(firedByScenario).flatMap((s) => [...s]));
  const neverFired = BUILTIN_RULES.filter((r) => !firedAnywhere.has(r.id));
  if (neverFired.length > 0) {
    warnings.push(`${neverFired.length} rules have no scenario coverage: ${neverFired.map((r) => r.id).join(', ')}`);
  }

  return { errors, warnings, stats: { rules: BUILTIN_RULES.length, scenarios: Object.keys(SCENARIOS).length, firedAnywhere: firedAnywhere.size } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { errors, warnings, stats } = validateCatalog();
  console.log(`rules=${stats.rules} scenarios=${stats.scenarios} fired=${stats.firedAnywhere}`);
  for (const w of warnings) console.log('WARN', w);
  for (const e of errors) console.log('ERROR', e);
  process.exit(errors.length > 0 ? 1 : 0);
}
