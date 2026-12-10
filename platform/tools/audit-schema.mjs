/**
 * Schema audit: prove every SQL statement the application ships parses against
 * the real schema.
 *
 * Static analysis of column names is guesswork once queries span lines or are
 * assembled from fragments. Asking PostgreSQL to plan each statement is exact:
 * `EXPLAIN <stmt>` resolves tables and columns without executing anything, so
 * a typo like `devices.decommissioned_at` (a column that never existed) fails
 * here instead of throwing inside a worker at 3am.
 *
 * Statements containing template interpolation are skipped: they are built at
 * runtime from allow-listed fragments and cannot be planned in isolation.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createDb, migrate } from '../api/lib/db.js';

const ROOT = new URL('..', import.meta.url).pathname;

function walk(dir, out = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) { if (e !== 'node_modules') walk(p, out); }
    else if (e.endsWith('.js')) out.push(p);
  }
  return out;
}

const db = await createDb({ memory: true });
await migrate(db);

let ok = 0;
let bad = 0;
let skipped = 0;
const failures = [];

const files = [
  ...walk(join(ROOT, 'api')),
  join(ROOT, 'tools', 'seed.js'),
  join(ROOT, 'tools', 'scenarios.js'),
];

for (const file of files) {
  if (file.includes('/tests/')) continue;
  const src = readFileSync(file, 'utf8');
  for (const m of src.matchAll(/`([^`]*(?:select|insert|update|delete)[^`]*)`/gis)) {
    const sql = m[1];
    // Skip fragments assembled at runtime, and prose that merely contains the
    // word "select" (comments in doc blocks are template literals too).
    if (/\$\{/.test(sql)) { skipped++; continue; }
    if (!/^\s*(select|with|insert|update|delete)\s/i.test(sql.trim())) { skipped++; continue; }
    const maxParam = Math.max(0, ...[...sql.matchAll(/\$(\d+)/g)].map((x) => Number(x[1])));
    const params = Array.from({ length: maxParam }, () => null);
    const line = src.slice(0, m.index).split('\n').length;
    try {
      await db.query(`explain ${sql}`, params);
      ok++;
    } catch (e) {
      if (/bind message supplies|parameter/i.test(e.message)) { skipped++; continue; }
      bad++;
      failures.push(`${file.replace(ROOT, '')}:${line} — ${e.message.split('\n')[0]}`);
    }
  }
}

console.log(`statements planned: ${ok}, failed: ${bad}, skipped (dynamic): ${skipped}`);
for (const f of failures) console.log('PROBLEM', f);
await db.close();
process.exit(bad ? 1 : 0);
