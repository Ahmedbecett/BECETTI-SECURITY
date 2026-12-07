/**
 * Password hashing.
 *
 * Bcrypt (the format the existing .NET API already uses, `$2a$/$2b$`) is
 * produced here with a constant-time scrypt fallback when the optional `bcrypt`
 * native module is not installed. Hashes are self-describing, so accounts
 * created by either the .NET service or this platform verify transparently.
 *
 * Format produced by the fallback:   $scrypt$N=16384,r=8,p=1$<salt b64>$<hash b64>
 * Format verified:                   $2a/$2b bcrypt (via bcryptjs/bcrypt if present)
 *                                    or $scrypt$...
 */
import { randomBytes, scrypt as scryptCb, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
export const MIN_PASSWORD_LENGTH = 10;
export const MAX_PASSWORD_LENGTH = 128;

let bcryptImpl;
async function getBcrypt() {
  if (bcryptImpl !== undefined) return bcryptImpl;
  for (const mod of ['bcrypt', 'bcryptjs']) {
    try {
      bcryptImpl = await import(mod);
      return bcryptImpl;
    } catch {
      /* try next */
    }
  }
  bcryptImpl = null;
  return null;
}

/** Returns null when the password is acceptable, else a machine-readable reason. */
export function validatePassword(password, email) {
  if (typeof password !== 'string') return 'password_required';
  if (password.length < MIN_PASSWORD_LENGTH) return 'password_too_short';
  if (password.length > MAX_PASSWORD_LENGTH) return 'password_too_long';
  if (/\s{2,}/.test(password)) return 'password_repeated_whitespace';
  const lower = password.toLowerCase();
  if (email && lower.includes(String(email).split('@')[0].toLowerCase())) return 'password_contains_email';
  const common = new Set([
    'password', 'password1', '12345678', '123456789', '1234567890', 'qwertyuiop', 'letmein123',
    'welcome123', 'admin12345', 'iloveyou', 'monkey123', 'dragon123', 'football', 'baseball',
    'sunshine', 'princess', 'superman', 'trustno1', 'passw0rd', 'p@ssw0rd', 'changeme',
    'password123', 'admin', 'administrator', 'qwerty', 'abc123', 'letmein', 'welcome',
    'iloveyou1', 'starwars', 'whatever', 'freedom', 'computer', 'michelle', 'jennifer',
    'secret', 'access', 'master', 'shadow', 'michael', 'jordan', 'harley', 'ranger',
    'buster', 'soccer', 'hockey', 'killer', 'george', 'sexy', 'andrew', 'charlie',
    'thomas', 'robert', 'daniel', 'matthew', 'joshua', 'amanda', 'ashley', 'nicole',
    'chelsea', 'biteme', 'summer', 'winter', 'spring', 'autumn', 'sample', 'testing',
    'default', 'guest', 'root', 'toor', 'admin123', 'password1234', 'azerty', 'qwerty123',
  ]);
  // Match the bare word and the ubiquitous "word + digits/symbols" pattern
  // ("password123", "Password1!", "sunshine99"). Attackers try these first, so
  // a dictionary hit must survive suffix padding.
  if (common.has(lower)) return 'password_common';
  const stripped = lower.replace(/[^a-z]+$/g, '').replace(/^[^a-z]+/g, '');
  if (stripped.length >= 5 && common.has(stripped)) return 'password_common';
  if (/^(.)\1+$/.test(password)) return 'password_repeated';
  if (/^(0123|1234|abcd|qwer|asdf)/.test(lower)) return 'password_sequence';
  return null;
}

/**
 * Estimate entropy in bits (informational; never used to reject).
 * Counts the character classes present and applies the Shannon estimate on
 * adjacent character pairs, which tracks real human-chosen passwords better
 * than a raw length×log2(alphabet) formula.
 */
export function estimateStrength(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return { bits: 0, label: 'empty' };
  }
  let classes = 0;
  if (/[a-z]/.test(password)) classes += 26;
  if (/[A-Z]/.test(password)) classes += 26;
  if (/[0-9]/.test(password)) classes += 10;
  if (/[^A-Za-z0-9]/.test(password)) classes += 33;
  const naive = password.length * Math.log2(Math.max(classes, 2));
  // Bigram repetition penalty
  const bigrams = new Map();
  for (let i = 0; i < password.length - 1; i++) {
    const bg = password.slice(i, i + 2);
    bigrams.set(bg, (bigrams.get(bg) ?? 0) + 1);
  }
  const repeats = [...bigrams.values()].reduce((n, c) => n + Math.max(0, c - 1), 0);
  const bits = Math.max(0, Math.round(naive - repeats * 1.5));
  const label = bits < 28 ? 'very_weak' : bits < 40 ? 'weak' : bits < 60 ? 'fair' : bits < 80 ? 'strong' : 'excellent';
  return { bits, label };
}

/** Hash a password using bcrypt when available, scrypt otherwise. */
export async function hashPassword(password) {
  const bcrypt = await getBcrypt();
  if (bcrypt) {
    const fn = bcrypt.hash ?? bcrypt.default?.hash;
    if (typeof fn === 'function') return await fn(password, 12);
  }
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `$scrypt$N=${SCRYPT.N},r=${SCRYPT.r},p=${SCRYPT.p}$${salt.toString('base64')}$${derived.toString('base64')}`;
}

/** Verify a password against a stored hash. Constant-time for scrypt. */
export async function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string' || stored.length === 0) return false;
  if (stored.startsWith('$2')) {
    const bcrypt = await getBcrypt();
    if (!bcrypt) {
      // A bcrypt hash exists but no bcrypt implementation is installed: fail
      // closed and let the deployment error surface in health checks.
      return false;
    }
    const fn = bcrypt.compare ?? bcrypt.default?.compare;
    return typeof fn === 'function' ? await fn(password, stored) : false;
  }
  if (stored.startsWith('$scrypt$')) {
    const m = stored.match(/^\$scrypt\$N=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$/);
    if (!m) return false;
    const [, N, r, p, saltB64, hashB64] = m;
    const expected = Buffer.from(hashB64, 'base64');
    const derived = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, {
      N: Number(N),
      r: Number(r),
      p: Number(p),
    });
    return expected.length === derived.length && timingSafeEqual(expected, derived);
  }
  return false;
}

/** Identify which scheme produced a hash (for rehash-on-login migrations). */
export function hashScheme(stored) {
  if (typeof stored !== 'string') return 'unknown';
  if (stored.startsWith('$2a$') || stored.startsWith('$2b$') || stored.startsWith('$2y$')) return 'bcrypt';
  if (stored.startsWith('$scrypt$')) return 'scrypt';
  if (stored.startsWith('$argon2')) return 'argon2';
  return 'unknown';
}

/** Generate a high-entropy opaque token (API keys, refresh tokens). */
export function generateToken(prefix, bytes = 32) {
  const raw = randomBytes(bytes).toString('base64url');
  return prefix ? `${prefix}_${raw}` : raw;
}

/** SHA-256 digest used for storing tokens/keys at rest. */
export function sha256(value) {
  return createHash('sha256').update(String(value)).digest('hex');
}
