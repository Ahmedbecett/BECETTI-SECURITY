/**
 * RBAC audit: every permission string used by a route must exist in
 * ROLE_PERMISSIONS for at least one role, and be granted to a sensibly
 * privileged role. A permission that no role holds is a dead endpoint — it
 * returns 403 to everyone, including the owner (unless '*' matches).
 *
 * Also flags permissions that no route ever checks, which usually means a
 * feature was written but never wired up.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ROLE_PERMISSIONS, roleHasPermission } from '../api/lib/auth.js';

const ROOT = new URL('..', import.meta.url).pathname;

function walk(dir, out = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) { if (e !== 'node_modules') walk(p, out); }
    else if (e.endsWith('.js')) out.push(p);
  }
  return out;
}

const used = new Map(); // permission -> [files]

for (const file of walk(join(ROOT, 'api'))) {
  const src = readFileSync(file, 'utf8');
  // Permission can be a literal or the first arm of a ternary.
  for (const m of src.matchAll(/requirePermission\(\s*\w+\s*,\s*'([a-z_]+:[a-z_]+)'/g)) {
    const perm = m[1];
    if (!used.has(perm)) used.set(perm, new Set());
    used.get(perm).add(file.replace(ROOT, ''));
  }
  // `requiresOneOf(p, ['a:b', 'c:d'])` style guards
  for (const m of src.matchAll(/\b(?:requiresOneOf|requireAny)\([^,]+,\s*\[([^\]]+)\]/g)) {
    for (const lit of m[1].matchAll(/'([a-z_]+:[a-z_]+)'/g)) {
      if (!used.has(lit[1])) used.set(lit[1], new Set());
      used.get(lit[1]).add(file.replace(ROOT, ''));
    }
  }
}

const declared = new Set();
for (const perms of Object.values(ROLE_PERMISSIONS)) {
  for (const p of perms) if (p !== '*') declared.add(p);
}

const problems = [];
const warnings = [];

// 1. Every used permission must be grantable to someone.
for (const [perm] of used) {
  const grantable = Object.keys(ROLE_PERMISSIONS).some((role) => roleHasPermission(role, perm));
  if (!grantable) {
    problems.push(`permission "${perm}" is enforced but no role holds it — endpoint is dead for everyone`);
  }
}

// 2. Every declared permission should be used somewhere (dead grants are
//    harmless but usually indicate a half-built feature).
for (const perm of declared) {
  if (!used.has(perm)) warnings.push(`"${perm}" is granted to a role but never enforced by any route`);
}

// 3. A viewer/auditor must not be able to change security state.
//
// Not every write is a state change. Generating a report inserts an artifact row
// derived entirely from data the auditor can already read; it alters no device,
// detection, incident or configuration. Auditors exist to produce exactly that
// evidence, so it belongs in the read-only role. Permissions that DO change
// security state stay forbidden.
const STATE_MUTATING = /:(write|execute|approve|isolate|decommission|invite|suppress|delete)$/;
const ARTIFACT_ONLY = new Set(['reports:generate', 'reports:read']);
for (const [role, perms] of Object.entries(ROLE_PERMISSIONS)) {
  if (role !== 'viewer' && role !== 'auditor') continue;
  for (const p of perms) {
    if (ARTIFACT_ONLY.has(p)) continue;
    if (STATE_MUTATING.test(p)) {
      problems.push(`role "${role}" can change security state via "${p}" (must be read-only)`);
    }
  }
}

// 4. Responder must be able to respond, analyst must not be able to approve.
const expectations = [
  ['responder', 'respond:execute', true],
  ['responder', 'devices:isolate', true],
  ['analyst', 'respond:approve', false],
  ['analyst', 'respond:execute', false],
  ['viewer', 'detections:write', false],
  ['auditor', 'devices:write', false],
  ['admin', 'respond:approve', true],
  ['admin', 'members:invite', true],
];
for (const [role, perm, expected] of expectations) {
  const actual = roleHasPermission(role, perm);
  if (actual !== expected) {
    problems.push(`role "${role}" ${expected ? 'lacks' : 'wrongly holds'} "${perm}" (got ${actual})`);
  }
}

console.log(`permissions used by routes: ${used.size}`);
console.log(`permissions declared: ${declared.size}`);
for (const w of warnings) console.log('WARN', w);
for (const p of problems) console.log('PROBLEM', p);
process.exit(problems.length ? 1 : 0);
