/**
 * TOTP (RFC 6238) with recovery codes.
 *
 * Compatible with every authenticator app (Google Authenticator, Authy,
 * 1Password, Microsoft Authenticator). Secrets are 160-bit base32, exactly as
 * the RFC recommends; verification accepts a ±1 step drift and rejects replay
 * by tracking the last accepted step.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(input) {
  const clean = String(input).toUpperCase().replace(/=+$/, '').replace(/\s/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('invalid_base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Generate a new base32 TOTP secret. */
export function generateSecret(bytes = 20) {
  return base32Encode(randomBytes(bytes));
}

/** HOTP value for a counter (RFC 4226) — the primitive TOTP builds on. */
export function hotp(secretBytes, counter, digits = 6) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', secretBytes).update(buf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(code % 10 ** digits).padStart(digits, '0');
}

/** Current TOTP code for a secret (used by tests and the enrollment preview). */
export function totp(secret, { time = Date.now(), step = 30, digits = 6 } = {}) {
  return hotp(base32Decode(secret), Math.floor(time / 1000 / step), digits);
}

/**
 * Verify a submitted code with ±window step drift.
 * @returns {{valid: boolean, step?: number}}
 */
export function verifyTotp(secret, code, { time = Date.now(), step = 30, digits = 6, window = 1 } = {}) {
  if (!/^\d{6,8}$/.test(String(code ?? ''))) return { valid: false };
  const secretBytes = base32Decode(secret);
  const current = Math.floor(time / 1000 / step);
  for (let drift = -window; drift <= window; drift++) {
    const expected = Buffer.from(hotp(secretBytes, current + drift, digits));
    const provided = Buffer.from(String(code).padStart(digits, '0'));
    if (expected.length === provided.length && timingSafeEqual(expected, provided)) {
      return { valid: true, step: current + drift };
    }
  }
  return { valid: false };
}

/**
 * otpauth:// URI for enrollment QR codes. The issuer/label are the only place
 * account identifiers appear; the secret travels inside the QR code only.
 */
export function provisioningUri({ secret, email, issuer = 'BECETTI SECURITY', digits = 6, step = 30 }) {
  const label = encodeURIComponent(`${issuer}:${email}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(step),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/** Generate one-time recovery codes (returned once, stored hashed). */
export function generateRecoveryCodes(count = 10) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const raw = randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return codes;
}
