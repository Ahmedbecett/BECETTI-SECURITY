/**
 * Application-level encryption for sensitive fields (webhook signing secrets,
 * TOTP seeds). AES-256-GCM with a per-ciphertext random IV; the key comes from
 * ENCRYPTION_KEY and never touches the database.
 *
 * Ciphertext format: `v1.<iv b64>.<tag b64>.<ciphertext b64>`
 */
import { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual, createHmac } from 'node:crypto';

const VERSION = 'v1';

export function createCryptoBox(keyMaterial) {
  if (!keyMaterial || String(keyMaterial).length < 32) {
    throw new Error('ENCRYPTION_KEY must be at least 32 characters of high-entropy material.');
  }
  const key = Buffer.from(String(keyMaterial).padEnd(32, '0')).subarray(0, 32);

  function encrypt(plaintext) {
    if (plaintext === undefined || plaintext === null) return null;
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return [VERSION, iv.toString('base64'), tag.toString('base64'), ct.toString('base64')].join('.');
  }

  function decrypt(blob) {
    if (typeof blob !== 'string' || !blob.startsWith(`${VERSION}.`)) return null;
    const [, ivB64, tagB64, ctB64] = blob.split('.');
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
      decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
      return Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64')), decipher.final()]).toString('utf8');
    } catch {
      return null;
    }
  }

  /** HMAC signature used for webhook payloads and the audit hash chain. */
  function sign(payload) {
    return createHmac('sha256', key).update(typeof payload === 'string' ? payload : JSON.stringify(payload)).digest('hex');
  }

  function verifySignature(payload, signature) {
    const expected = Buffer.from(sign(payload));
    const provided = Buffer.from(String(signature ?? ''));
    return expected.length === provided.length && timingSafeEqual(expected, provided);
  }

  return { encrypt, decrypt, sign, verifySignature };
}

/** Deterministic dev box used only when no key is configured outside production. */
export function devCryptoBox() {
  return createCryptoBox('becetti-development-encryption-key-32b');
}
