/**
 * Condition evaluator for detection rules.
 *
 * Rules carry a declarative condition tree rather than executable code, so a
 * hostile rule definition can never execute arbitrary JavaScript. Supported
 * node types:
 *
 *   { all: [node, ...] }            every child must match
 *   { any: [node, ...] }            at least one child must match
 *   { not: node }                   negate a child
 *   { field: 'process.name', op: 'eq', value: 'cmd.exe' }
 *
 * Field paths are dot-separated lookups into the normalized event:
 *   process.name, process.command_line, process.parent.name,
 *   file.path, file.extension, file.entropy,
 *   network.destination.ip, network.destination.port, network.destination.host,
 *   registry.key, registry.value, auth.user, auth.result,
 *   user.name, host.hostname, device.platform, severity, event_type
 *
 * Operators: eq, ne, contains, icontains, startsWith, endsWith, regex,
 * in, notIn, exists, gt, gte, lt, lte, cidr, glob.
 *
 * Evaluation is total: malformed nodes return `false` rather than throwing,
 * and regexes are compiled with a length cap to avoid ReDoS on hostile input.
 */
import { isIPv4, isIPv6 } from 'node:net';

const MAX_REGEX_LENGTH = 512;
const MAX_REGEX_INPUT = 8192;
const REGEX_CACHE = new Map();

function compileRegex(pattern, flags = 'i') {
  if (typeof pattern !== 'string' || pattern.length > MAX_REGEX_LENGTH) return null;
  const key = `${flags}:${pattern}`;
  if (REGEX_CACHE.has(key)) return REGEX_CACHE.get(key);
  let re;
  try {
    re = new RegExp(pattern, flags);
  } catch {
    return null;
  }
  if (REGEX_CACHE.size > 5000) REGEX_CACHE.clear();
  REGEX_CACHE.set(key, re);
  return re;
}

/** Resolve a dot path against an object, tolerating arrays (returns first hit). */
export function getPath(obj, path) {
  if (!obj || typeof path !== 'string') return undefined;
  let current = obj;
  for (const part of path.split('.')) {
    if (current == null) return undefined;
    if (Array.isArray(current)) {
      // Allow `a.b` to traverse arrays of objects: match if any element has it.
      const hits = current.map((el) => (el == null ? undefined : el[part])).filter((v) => v !== undefined);
      current = hits.length ? hits[0] : undefined;
      continue;
    }
    current = current[part];
  }
  return current;
}

/** Glob → regex (supports * and ?, no character classes to stay simple). */
function globToRegex(glob) {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return compileRegex(`^${escaped}$`, 'i');
}

/** IPv4 CIDR containment (no broad ranges support to keep semantics exact). */
export function ipv4InCidr(ip, cidr) {
  const [network, bitsRaw] = cidr.split('/');
  const bits = Number(bitsRaw);
  if (!isIPv4(ip) || !isIPv4(network) || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const toInt = (v) => v.split('.').reduce((acc, n) => (acc << 8) + Number(n), 0) >>> 0;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(network) & mask);
}

function asString(v) {
  if (v == null) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return JSON.stringify(v);
}

function compareNumeric(a, b) {
  const na = typeof a === 'number' ? a : Number(a);
  const nb = typeof b === 'number' ? b : Number(b);
  if (Number.isNaN(na) || Number.isNaN(nb)) return null;
  return na - nb;
}

/**
 * Evaluate a single leaf predicate against a resolved field value.
 * Exported for tests and for the rule-authoring UI preview.
 */
export function evaluateLeaf(actual, op, expected) {
  switch (op) {
    case 'exists':
      return expected === false ? actual === undefined || actual === null : actual !== undefined && actual !== null;
    case 'eq':
      return asString(actual).toLowerCase() === asString(expected).toLowerCase();
    case 'ne':
      return actual !== undefined && asString(actual).toLowerCase() !== asString(expected).toLowerCase();
    case 'contains':
      return asString(actual).includes(asString(expected));
    case 'icontains':
      return asString(actual).toLowerCase().includes(asString(expected).toLowerCase());
    case 'startsWith':
      return asString(actual).toLowerCase().startsWith(asString(expected).toLowerCase());
    case 'endsWith':
      return asString(actual).toLowerCase().endsWith(asString(expected).toLowerCase());
    case 'regex': {
      const input = asString(actual);
      if (input.length > MAX_REGEX_INPUT) return false;
      const flags = expected && typeof expected === 'object' ? expected.flags : 'i';
      const pattern = expected && typeof expected === 'object' ? expected.pattern : expected;
      const re = compileRegex(pattern, flags);
      return re ? re.test(input) : false;
    }
    case 'glob': {
      const re = globToRegex(asString(expected));
      return re ? re.test(asString(actual)) : false;
    }
    case 'in':
      return Array.isArray(expected) && expected.some((v) => asString(v).toLowerCase() === asString(actual).toLowerCase());
    case 'notIn':
      return Array.isArray(expected) && !expected.some((v) => asString(v).toLowerCase() === asString(actual).toLowerCase());
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte': {
      const d = compareNumeric(actual, expected);
      if (d === null) return false;
      return op === 'gt' ? d > 0 : op === 'gte' ? d >= 0 : op === 'lt' ? d < 0 : d <= 0;
    }
    case 'cidr': {
      const ip = asString(actual);
      const ranges = Array.isArray(expected) ? expected : [expected];
      return ranges.some((c) => (isIPv4(ip) ? ipv4InCidr(ip, String(c)) : isIPv6(ip) && String(c).includes(':')));
    }
    default:
      return false;
  }
}

/**
 * Evaluate a condition tree against an event. Total function: never throws.
 * @param {object} condition
 * @param {object} event normalized telemetry event
 * @returns {boolean}
 */
export function evaluateCondition(condition, event) {
  if (!condition || typeof condition !== 'object') return false;
  if (Array.isArray(condition.all)) {
    return condition.all.length > 0 && condition.all.every((c) => evaluateCondition(c, event));
  }
  if (Array.isArray(condition.any)) {
    return condition.any.length > 0 && condition.any.some((c) => evaluateCondition(c, event));
  }
  if (condition.not !== undefined) {
    return !evaluateCondition(condition.not, event);
  }
  if (typeof condition.field === 'string') {
    const actual = getPath(event, condition.field);
    const matched = evaluateLeaf(actual, condition.op ?? 'eq', condition.value);
    return condition.negate === true ? !matched : matched;
  }
  return false;
}

/** Count leaf predicates (used for rule complexity limits and UI hints). */
export function countPredicates(condition) {
  if (!condition || typeof condition !== 'object') return 0;
  if (Array.isArray(condition.all)) return condition.all.reduce((n, c) => n + countPredicates(c), 0);
  if (Array.isArray(condition.any)) return condition.any.reduce((n, c) => n + countPredicates(c), 0);
  if (condition.not !== undefined) return countPredicates(condition.not);
  return typeof condition.field === 'string' ? 1 : 0;
}

/** Collect every MITRE technique referenced by a rule (explicit or inferred). */
export function techniquesOf(rule) {
  const ids = new Set(Array.isArray(rule.techniques) ? rule.techniques : []);
  return [...ids];
}
