/**
 * Small query-building helpers used by repositories.
 *
 * Every tenant-scoped query MUST take tenantId as its first filter. These
 * helpers exist to make that the easy path: `whereTenant(tenantId)` always
 * produces `tenant_id = $n` and the resulting SQL never interpolates user input
 * (all values are bound parameters).
 */

export class ParamBag {
  constructor(values = []) {
    this.values = values;
  }

  /** Bind a value and return its positional placeholder ($1, $2, ...). */
  push(value) {
    this.values.push(value);
    return `$${this.values.length}`;
  }
}

/**
 * Build a WHERE clause from a list of conditions.
 * @param {(ParamBag) => Array<string|false|null|undefined>} builder
 * @param {unknown[]} initial
 */
export function buildWhere(builder, initial = []) {
  const bag = new ParamBag(initial);
  const parts = builder(bag).filter(Boolean);
  return {
    sql: parts.length ? `where ${parts.join(' and ')}` : '',
    values: bag.values,
  };
}

/** Keyset pagination helper: (created_at, id) cursor encoded as base64url JSON. */
export function encodeCursor(row, fields = ['created_at', 'id']) {
  const obj = {};
  for (const f of fields) obj[f] = row[f] instanceof Date ? row[f].toISOString() : row[f];
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

export function decodeCursor(cursor) {
  if (!cursor || typeof cursor !== 'string') return null;
  try {
    const obj = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (!obj || typeof obj !== 'object') return null;
    return obj;
  } catch {
    return null;
  }
}

/** Whitelisted ORDER BY builder — column names are never interpolated raw. */
export function orderBy(sort, allowed, fallback) {
  if (!sort || !allowed[sort]) return fallback;
  return allowed[sort];
}

/** Clamp pagination parameters. */
export function pageParams(query, { defaultLimit = 50, maxLimit = 200 } = {}) {
  const limit = Math.min(Math.max(Number(query?.limit) || defaultLimit, 1), maxLimit);
  const offset = Math.max(Number(query?.offset) || 0, 0);
  return { limit, offset };
}

/** Convert a pg/pglite row key style (snake_case) into camelCase for API output. */
export function camelize(obj) {
  if (Array.isArray(obj)) return obj.map(camelize);
  if (!obj || typeof obj !== 'object' || obj instanceof Date) return obj;
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const key = k.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
    out[key] = v && typeof v === 'object' && !(v instanceof Date) && !Array.isArray(v) ? camelize(v) : Array.isArray(v) ? camelize(v) : v;
  }
  return out;
}
