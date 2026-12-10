/**
 * Static check: every SQL statement must receive as many parameters as it has
 * `$n` placeholders, and the highest referenced index must equal the count.
 *
 * This catches the class of bug where a query is scoped by `$1` but called with
 * no parameter array — which only fails at runtime, in a worker, at 3am.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = process.argv[2] ?? new URL('..', import.meta.url).pathname;
function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    const st = statSync(p);
    if (st.isDirectory()) { if (entry !== 'node_modules') walk(p, out); }
    else if (entry.endsWith('.js') && !entry.startsWith('.')) out.push(p);
  }
  return out;
}

/**
 * Extract SQL template literals together with whatever follows them.
 *
 * Only `.query(...)` calls are inspected directly, but retention (and similar
 * code) funnels SQL through local helpers like `exec(label, sql, params)`. A
 * helper whose last argument is omitted is exactly how the missing-parameter
 * bug shipped, so `exec(` calls are inspected too.
 */
function extractCalls(src) {
  const calls = [];
  // Match a `query(`/`exec(` call and locate the SQL template literal that
  // follows it, tolerating a label argument and newlines between them.
  const re = /\b(query|exec)\(/g;
  let m;
  while ((m = re.exec(src))) {
    const open = m.index + m[0].length;
    // Find the first template literal at this call's argument depth.
    let i = open;
    let depth = 1;
    let found = -1;
    while (i < src.length && i < open + 400) {
      const ch = src[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      else if (ch === '`') { found = i; break; }
      else if (ch === "'" || ch === '"') {
        // skip a quoted label argument
        const quote = ch;
        i++;
        while (i < src.length && src[i] !== quote) { if (src[i] === '\\') i++; i++; }
      }
      if (depth === 0) break;
      i++;
    }
    if (found === -1) continue;
    // Walk to the end of the template literal.
    let j = found + 1;
    while (j < src.length) {
      if (src[j] === '\\') { j += 2; continue; }
      if (src[j] === '`') break;
      j++;
    }
    const tpl = src.slice(found, j + 1);
    const rest = src.slice(j + 1);
    calls.push({ tpl, rest, index: m.index });
  }
  return calls;
}

const problems = [];
let checked = 0;

for (const file of walk(ROOT)) {
  if (file.includes('/tests/') || file.includes('/tools/audit-sql')) continue;
  const src = readFileSync(file, 'utf8');
  for (const { tpl, rest, index } of extractCalls(src)) {
    const placeholders = [...tpl.matchAll(/\$(\d+)/g)].map((x) => Number(x[1]));
    if (placeholders.length === 0) continue;
    checked++;
    const max = Math.max(...placeholders);
    const distinct = new Set(placeholders).size;

    // Look at what follows the template literal: `, [params]` / `, params` / `)`.
    const after = rest.slice(0, 120);
    const hasParams = /^\s*,\s*[^)\s]/.test(after);
    const emptyArray = /^\s*,\s*\[\s*\]/.test(after);

    if (!hasParams || emptyArray) {
      const line = src.slice(0, index).split('\n').length;
      problems.push(`${file.replace(ROOT, '')}:${line} — ${max} placeholder(s) but no parameter array`);
      continue;
    }
    // `$n` must be contiguous 1..max so the positional array lines up.
    if (max !== distinct) {
      const line = src.slice(0, index).split('\n').length;
      problems.push(`${file.replace(ROOT, '')}:${line} — non-contiguous placeholders $1..$${max} (distinct ${distinct}) — gaps shift every parameter`);
    }
  }
}

console.log(`checked ${checked} parameterised statements`);
for (const p of problems) console.log('PROBLEM', p);
process.exit(problems.length ? 1 : 0);
