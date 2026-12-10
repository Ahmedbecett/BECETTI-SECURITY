/**
 * Database adapter.
 *
 * The platform targets PostgreSQL exclusively (Supabase in production), but
 * development, CI and the offline demo run on PGlite — the real PostgreSQL
 * engine compiled to WebAssembly — so every query, index, constraint, JSONB
 * expression and migration is exercised against genuine Postgres semantics.
 *
 * Two drivers implement one small interface:
 *
 *   const db = await createDb({ url });
 *   await db.query('select 1', []);
 *   await db.tx(async (tx) => { await tx.query(...); });
 *   await db.close();
 */
import { readFile, readdir } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));

/** Map positional $n parameters to a driver call. Both drivers accept ($1..$n). */
function normalizeRows(rows) {
  return Array.isArray(rows) ? rows : [];
}

class PgliteDriver {
  constructor(db) {
    this.db = db;
    this.dialect = 'postgres';
  }

  async query(sql, params = []) {
    const res = await this.db.query(sql, params);
    return { rows: normalizeRows(res.rows), rowCount: res.affectedRows ?? res.rows.length };
  }

  /** Execute a multi-statement SQL script (no parameters). */
  async exec(sql) {
    await this.db.exec(sql);
    return { rows: [] };
  }

  async tx(fn) {
    await this.db.exec('BEGIN');
    try {
      const result = await fn(this);
      await this.db.exec('COMMIT');
      return result;
    } catch (err) {
      await this.db.exec('ROLLBACK');
      throw err;
    }
  }

  async close() {
    await this.db.close();
  }
}

class PgDriver {
  constructor(pool) {
    this.pool = pool;
    this.dialect = 'postgres';
  }

  async query(sql, params = []) {
    const res = await this.pool.query(sql, params);
    return { rows: res.rows, rowCount: res.rowCount };
  }

  /** Execute a multi-statement SQL script (no parameters). */
  async exec(sql) {
    await this.pool.query(sql);
    return { rows: [] };
  }

  async tx(fn) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const scoped = {
        query: async (sql, params = []) => {
          const res = await client.query(sql, params);
          return { rows: res.rows, rowCount: res.rowCount };
        },
        exec: async (sql) => {
          await client.query(sql);
          return { rows: [] };
        },
      };
      const result = await fn(scoped);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async close() {
    await this.pool.end();
  }
}

/**
 * @param {{url?: string, memory?: boolean}} opts
 *   url: a postgres:// URL (uses the pg driver) or a directory path for a
 *        persistent PGlite database. Omit/":memory:" for an in-memory PGlite.
 */
export async function createDb(opts = {}) {
  const url = opts.url ?? process.env.DATABASE_URL ?? ':memory:';

  if (url.startsWith('postgres://') || url.startsWith('postgresql://')) {
    let pg;
    try {
      pg = await import('pg');
    } catch {
      throw new Error(
        'DATABASE_URL points at a real PostgreSQL server but the optional "pg" driver is not installed. Run: npm install pg'
      );
    }
    const pool = new pg.Pool({ connectionString: url, max: opts.poolMax ?? 10 });
    return new PgDriver(pool);
  }

  const { PGlite } = await import('@electric-sql/pglite');
  const memory = opts.memory === true || url === ':memory:' || url === 'memory';
  const dataDir = memory ? undefined : url;
  const db = await PGlite.create(dataDir ? { dataDir } : undefined);
  return new PgliteDriver(db);
}

/** Location of the SQL migration files. */
export const MIGRATIONS_DIR = join(HERE, '..', '..', 'db', 'migrations');

/**
 * Apply every migration file in lexical order, recording each in
 * schema_migrations. Idempotent: already-applied files are skipped.
 * Each file runs inside its own transaction so a failure leaves no
 * half-applied migration behind.
 */
export async function migrate(db, { dir = MIGRATIONS_DIR, logger, includeOptional = process.env.ENABLE_SUPABASE_EXTRAS === '1' } = {}) {
  await db.query(`
    create table if not exists schema_migrations (
      version     text primary key,
      applied_at  timestamptz not null default now(),
      checksum    text not null
    )`);

  const files = (await readdir(dir))
    .filter((f) => f.endsWith('.sql'))
    // 900_* files are optional Supabase-only extras.
    .filter((f) => includeOptional || !f.startsWith('900_'))
    .sort();
  const applied = new Map((await db.query('select version, checksum from schema_migrations')).rows.map((r) => [r.version, r.checksum]));
  const executed = [];

  for (const file of files) {
    const version = file.replace(/\.sql$/, '');
    const sql = await readFile(join(dir, file), 'utf8');
    const checksum = await hash(sql);

    if (applied.has(version)) {
      if (applied.get(version) !== checksum) {
        throw new Error(
          `Migration ${file} was modified after being applied (checksum mismatch). ` +
            'Create a new migration instead of editing an applied one.'
        );
      }
      continue;
    }

    // PGlite cannot nest multi-statement exec inside a JS transaction easily
    // across drivers, so migrations use explicit BEGIN/COMMIT in SQL text.
    await db.exec(`BEGIN`);
    try {
      await db.exec(sql);
      await db.query('insert into schema_migrations(version, checksum) values ($1, $2)', [version, checksum]);
      await db.exec('COMMIT');
    } catch (err) {
      await db.exec('ROLLBACK');
      throw new Error(`Migration ${file} failed: ${err.message}`);
    }
    executed.push(version);
    logger?.info?.(`migration applied: ${version}`);
  }
  return { executed, total: files.length };
}

async function hash(text) {
  const { createHash } = await import('node:crypto');
  return createHash('sha256').update(text).digest('hex');
}
