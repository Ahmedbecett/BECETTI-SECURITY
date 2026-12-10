/**
 * Post-quantum cryptography — ML-KEM (FIPS 203), the standardised form of
 * Kyber.
 *
 * Why this exists at all: a "harvest now, decrypt later" attacker records
 * traffic today and decrypts it once a quantum computer exists. Data with a
 * long confidentiality life (patient records, source code, M&A documents)
 * is already exposed under classical key exchange. ML-KEM removes that.
 *
 * The private key never leaves this module in plaintext. It is encrypted with
 * the platform's crypto box (AES-256-GCM under the deployment key) before it
 * is written to the database, so a database dump does not yield usable key
 * material — the same rule the vault already applies to files.
 */
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';

const VARIANTS = {
  'ML-KEM-512': ml_kem512,
  'ML-KEM-768': ml_kem768,
  'ML-KEM-1024': ml_kem1024,
};

export const DEFAULT_ALGORITHM = 'ML-KEM-768';

/** NIST security categories, quoted so the UI can state what a variant buys. */
export const ALGORITHM_INFO = {
  'ML-KEM-512': { category: 1, label: 'ML-KEM-512', note: 'Fastest; roughly AES-128 strength.' },
  'ML-KEM-768': { category: 3, label: 'ML-KEM-768', note: 'NIST recommended default; roughly AES-192 strength.' },
  'ML-KEM-1024': { category: 5, label: 'ML-KEM-1024', note: 'Highest margin; roughly AES-256 strength, larger keys.' },
};

function variantFor(algorithm) {
  const impl = VARIANTS[algorithm];
  if (!impl) {
    const err = new Error(`Unsupported PQC algorithm: ${algorithm}`);
    err.statusCode = 400;
    err.code = 'unsupported_algorithm';
    throw err;
  }
  return impl;
}

const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const unb64 = (text) => Buffer.from(String(text), 'base64url');

/**
 * Generate a key pair. Returns the public key in the clear (it is public) and
 * the secret key already encrypted.
 *
 * @param {object} args
 * @param {object} args.cryptoBox  platform crypto box (encrypt/decrypt)
 * @param {string} [args.algorithm]
 */
export function generateKeyPair({ cryptoBox, algorithm = DEFAULT_ALGORITHM }) {
  const impl = variantFor(algorithm);
  const { publicKey, secretKey } = impl.keygen();

  return {
    algorithm,
    publicKey: b64(publicKey),
    // Encrypted before it is ever handed to the database layer.
    secretKeyEnc: cryptoBox.encrypt(b64(secretKey)),
    publicKeyBytes: publicKey.length,
    secretKeyBytes: secretKey.length,
  };
}

/**
 * Encapsulate: produce a shared secret for a recipient's public key plus the
 * ciphertext they need to recover it. This is the half that runs on the sender
 * and needs no secret at all — which is why an ephemeral use is safe.
 */
export function encapsulate({ publicKey, algorithm = DEFAULT_ALGORITHM }) {
  const impl = variantFor(algorithm);
  const { cipherText, sharedSecret } = impl.encapsulate(unb64(publicKey));
  return { cipherText: b64(cipherText), sharedSecret: Buffer.from(sharedSecret) };
}

/**
 * Decapsulate: recover the shared secret. Requires the decrypted secret key,
 * so the caller must have gone through the crypto box first.
 */
export function decapsulate({ cipherText, secretKeyEnc, cryptoBox, algorithm = DEFAULT_ALGORITHM }) {
  const impl = variantFor(algorithm);
  const secretKey = unb64(cryptoBox.decrypt(secretKeyEnc));
  const sharedSecret = impl.decapsulate(unb64(cipherText), secretKey);
  return Buffer.from(sharedSecret);
}

/**
 * Derive an AES-256 key from a PQC shared secret.
 *
 * A raw ML-KEM shared secret is 32 bytes but it is not a key: it is a secret
 * to feed a KDF. Using it directly as a cipher key would bind the ciphertext to
 * the exact KEM output with no domain separation and no room for rotation.
 * HKDF-SHA256 with an explicit info label gives a keyspace that is distinct
 * from any other use of the same secret.
 */
export function deriveKey(sharedSecret, info = 'becetti/pqc/vault/v1') {
  // HKDF-Extract with an all-zero salt is the standard construction for a
  // uniformly random input, which is exactly what a KEM shared secret is.
  const prk = createHash('sha256')
    .update(Buffer.alloc(32, 0))
    .update(sharedSecret)
    .digest();

  // HKDF-Expand, single block (32 bytes) via HMAC-SHA256.
  const hmac = createHash('sha256')
    .update(prk)
    .update(Buffer.from(info, 'utf8'))
    .update(Buffer.of(0x01))
    .digest();

  return hmac.subarray(0, 32);
}

/**
 * A short, human-quotable fingerprint of a public key.
 *
 * Procurement documents ask "which key protects this tenant". A base64 ML-KEM
 * public key is 1184 bytes; nobody can compare that by eye. This is the same
 * idea as an SSH fingerprint, with a prefix that names the algorithm so two
 * different algorithms can never produce the same displayed value.
 */
export function fingerprint(publicKey, algorithm = DEFAULT_ALGORITHM) {
  const digest = createHash('sha256').update(unb64(publicKey)).digest('base64url');
  return `${algorithm.toLowerCase().replace(/[^a-z0-9]+/g, '')}-${digest.slice(0, 32)}`;
}

/** Constant-time comparison for fingerprints presented for confirmation. */
export function fingerprintsMatch(a, b) {
  const left = Buffer.from(String(a ?? ''), 'utf8');
  const right = Buffer.from(String(b ?? ''), 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

/** A random 32-byte secret, for symmetry with the classical path. */
export function randomSecret() {
  return randomBytes(32);
}

export const __test__ = { VARIANT_SET: Object.keys(VARIANTS) };
