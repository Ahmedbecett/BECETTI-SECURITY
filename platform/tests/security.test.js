/**
 * Security primitive tests: password hashing, TOTP, JWT key rotation, RBAC,
 * encryption, audit chain, rate limiting, SSRF guards and hunt query safety.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  hashPassword, verifyPassword, validatePassword, estimateStrength,
  generateToken, sha256, hashScheme,
} from '../api/lib/password.js';
import { generateSecret, totp, verifyTotp, provisioningUri, base32Encode, base32Decode, generateRecoveryCodes } from '../api/lib/totp.js';
import { buildKeyring, roleHasPermission, ROLE_PERMISSIONS } from '../api/lib/auth.js';
import { createCryptoBox } from '../api/lib/crypto-box.js';
import { createRateLimiter } from '../api/lib/rate-limit.js';
import { isDeliverableUrl, signPayload } from '../api/workers/webhook-worker.js';
import { compileHunt } from '../api/routes/hunt.js';
import { canonicalJson } from '../api/lib/audit.js';
import { normalizeIndicatorValue, parseFeedContent } from '../api/routes/intel.js';

describe('password hashing', () => {
  test('hash/verify round-trip and rejects wrong password', async () => {
    const hash = await hashPassword('Correct-Horse-Battery-9');
    assert.ok(hash.startsWith('$scrypt$'));
    assert.equal(await verifyPassword('Correct-Horse-Battery-9', hash), true);
    assert.equal(await verifyPassword('wrong-password', hash), false);
  });

  test('hashes are salted (same password → different hash)', async () => {
    const [a, b] = await Promise.all([hashPassword('Same-Password-123'), hashPassword('Same-Password-123')]);
    assert.notEqual(a, b);
  });

  test('detects schemes for migration-on-login', () => {
    assert.equal(hashScheme('$2b$12$abcdefghijklmnopqrstuv'), 'bcrypt');
    assert.equal(hashScheme('$scrypt$N=16384,r=8,p=1$x$y'), 'scrypt');
    assert.equal(hashScheme('plaintext'), 'unknown');
  });

  test('policy rejects weak, common and email-derived passwords', () => {
    assert.equal(validatePassword('short'), 'password_too_short');
    assert.equal(validatePassword('1234567890'), 'password_common');
    assert.equal(validatePassword('aaaaaaaaaaaa'), 'password_repeated');
    assert.equal(validatePassword('alice-wonderland-1', 'alice@example.com'), 'password_contains_email');
    assert.equal(validatePassword('V9!kLm#qTz2@Wp'), null);
  });

  test('strength estimate ranks strong above weak', () => {
    assert.ok(estimateStrength('V9!kLm#qTz2@Wp').bits > estimateStrength('password').bits);
    assert.equal(estimateStrength('').label, 'empty');
  });

  test('tokens are unique and hashed deterministically', () => {
    const t1 = generateToken('bck');
    const t2 = generateToken('bck');
    assert.notEqual(t1, t2);
    assert.ok(t1.startsWith('bck_'));
    assert.equal(sha256('abc'), sha256('abc'));
    assert.notEqual(sha256('abc'), sha256('abd'));
  });
});

describe('TOTP (RFC 6238)', () => {
  test('base32 round-trips', () => {
    const buf = Buffer.from('hello world!!');
    assert.deepEqual(base32Decode(base32Encode(buf)), buf);
  });

  test('generates and verifies a code at a fixed time', () => {
    const secret = generateSecret();
    const time = 1_765_000_000_000;
    const code = totp(secret, { time });
    assert.match(code, /^\d{6}$/);
    assert.equal(verifyTotp(secret, code, { time }).valid, true);
    assert.equal(verifyTotp(secret, code, { time: time + 30_000 }).valid, true); // ±1 step
    assert.equal(verifyTotp(secret, code, { time: time + 300_000 }).valid, false);
    assert.equal(verifyTotp(secret, '000000', { time }).valid, false);
  });

  test('provisioning URI is scannable', () => {
    const uri = provisioningUri({ secret: 'JBSWY3DPEHPK3PXP', email: 'a@b.com' });
    assert.ok(uri.startsWith('otpauth://totp/'));
    assert.ok(uri.includes('secret=JBSWY3DPEHPK3PXP'));
    assert.ok(uri.includes('issuer='));
  });

  test('recovery codes are unique and formatted', () => {
    const codes = generateRecoveryCodes(10);
    assert.equal(new Set(codes).size, 10);
    for (const c of codes) assert.match(c, /^[0-9A-F]{5}-[0-9A-F]{5}$/);
  });
});

describe('JWT keyring', () => {
  const env = { JWT_SIGNING_KEYS: 'k2:second-signing-key-at-least-32-chars-long!,k1:first-signing-key-at-least-32-chars-long!!' };

  test('signs with the current key and verifies', async () => {
    const ring = buildKeyring(env);
    assert.equal(ring.currentKid, 'k2');
    const token = await ring.sign({ userId: 'u1', tenantId: 't1', role: 'analyst', sessionId: 's1' });
    const payload = await ring.verify(token);
    assert.equal(payload.sub, 'u1');
    assert.equal(payload.tid, 't1');
    assert.equal(payload.role, 'analyst');
  });

  test('rejects tampered tokens', async () => {
    const ring = buildKeyring(env);
    const token = await ring.sign({ userId: 'u1', tenantId: 't1', role: 'owner', sessionId: 's1' });
    const [h, p, s] = token.split('.');
    const tampered = `${h}.${p}.${s.slice(0, -3)}xxx`;
    await assert.rejects(() => ring.verify(tampered));
  });

  test('refuses to build without a long enough key in production', () => {
    assert.throws(() => buildKeyring({ JWT_SIGNING_KEYS: '', NODE_ENV: 'production' }));
    assert.throws(() => buildKeyring({ JWT_SIGNING_KEYS: 'short', NODE_ENV: 'production' }));
  });
});

describe('RBAC', () => {
  test('owner has every permission', () => {
    for (const p of ['tenant:write', 'billing:read', 'anything:at-all']) {
      assert.equal(roleHasPermission('owner', p), true);
    }
  });

  test('viewer cannot mutate', () => {
    assert.equal(roleHasPermission('viewer', 'detections:read'), true);
    assert.equal(roleHasPermission('viewer', 'detections:write'), false);
    assert.equal(roleHasPermission('viewer', 'respond:execute'), false);
  });

  test('auditor is read + audit only', () => {
    assert.equal(roleHasPermission('auditor', 'audit:read'), true);
    assert.equal(roleHasPermission('auditor', 'members:write'), false);
  });

  test('unknown roles have no permissions', () => {
    assert.equal(roleHasPermission('hacker', 'tenant:read'), false);
    assert.deepEqual(ROLE_PERMISSIONS.owner, ['*']);
  });
});

describe('field encryption (AES-256-GCM)', () => {
  const box = createCryptoBox('a-very-secret-encryption-key-32chars!');

  test('round-trips and produces distinct ciphertexts', () => {
    const a = box.encrypt('webhook-secret');
    const b = box.encrypt('webhook-secret');
    assert.notEqual(a, b);
    assert.equal(box.decrypt(a), 'webhook-secret');
    assert.equal(box.decrypt(b), 'webhook-secret');
  });

  test('detects tampering (auth tag)', () => {
    const c = box.encrypt('sensitive');
    const parts = c.split('.');
    parts[3] = Buffer.from('tampered').toString('base64');
    assert.equal(box.decrypt(parts.join('.')), null);
  });

  test('HMAC signature verifies and rejects', () => {
    const sig = box.sign({ a: 1 });
    assert.equal(box.verifySignature({ a: 1 }, sig), true);
    assert.equal(box.verifySignature({ a: 2 }, sig), false);
  });

  test('rejects a weak key', () => {
    assert.throws(() => createCryptoBox('short'));
  });
});

describe('rate limiter', () => {
  test('allows up to capacity then blocks with retry hint', () => {
    let now = 0;
    const rl = createRateLimiter({ capacity: 3, refillPerSecond: 1, now: () => now });
    assert.equal(rl.take('k').allowed, true);
    assert.equal(rl.take('k').allowed, true);
    assert.equal(rl.take('k').allowed, true);
    const blocked = rl.take('k');
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSeconds >= 1);
  });

  test('refills continuously and isolates keys', () => {
    let now = 0;
    const rl = createRateLimiter({ capacity: 2, refillPerSecond: 1, now: () => now });
    rl.take('a'); rl.take('a');
    assert.equal(rl.take('a').allowed, false);
    assert.equal(rl.take('b').allowed, true);
    now = 2000; // two seconds → two tokens
    assert.equal(rl.take('a').allowed, true);
  });

  test('presets isolate auth floods from general traffic', () => {
    let now = 0;
    const rl = createRateLimiter({ capacity: 100, refillPerSecond: 10, now: () => now });
    for (let i = 0; i < 10; i++) assert.equal(rl.check('ip', 'auth').allowed, true);
    assert.equal(rl.check('ip', 'auth').allowed, false);
    assert.equal(rl.check('ip', 'default').allowed, true);
  });
});

describe('webhook delivery guards (SSRF)', () => {
  test('accepts only https public URLs', () => {
    assert.equal(isDeliverableUrl('https://hooks.slack.com/services/x'), true);
    assert.equal(isDeliverableUrl('http://hooks.slack.com/x'), false);
    assert.equal(isDeliverableUrl('https://localhost/hook'), false);
    assert.equal(isDeliverableUrl('https://127.0.0.1/x'), false);
    assert.equal(isDeliverableUrl('https://10.0.0.5/x'), false);
    assert.equal(isDeliverableUrl('https://192.168.1.1/x'), false);
    assert.equal(isDeliverableUrl('file:///etc/passwd'), false);
  });

  test('signature is stable HMAC-SHA256', () => {
    const s1 = signPayload('secret', '{"a":1}');
    const s2 = signPayload('secret', '{"a":1}');
    assert.equal(s1, s2);
    assert.match(s1, /^sha256=[0-9a-f]{64}$/);
    assert.notEqual(s1, signPayload('other', '{"a":1}'));
  });
});

describe('hunt query compiler (injection safety)', () => {
  test('compiles allowed fields into parameterised SQL', () => {
    const { where, values } = compileHunt({
      eventTypes: ['process.start'],
      where: [{ field: 'process.name', op: 'eq', value: 'cmd.exe' }],
    }, 'tenant-1');
    assert.match(where, /e\.tenant_id = \$1/);
    assert.match(where, /event_type = any\(\$2::text\[\]\)/);
    assert.match(where, /data #>> '\{process,name\}' = \$3/);
    assert.equal(values[2], 'cmd.exe');
  });

  test('rejects unknown fields (no SQL injection surface)', () => {
    assert.throws(() => compileHunt({ where: [{ field: 'process.name; drop table users', op: 'eq', value: 'x' }] }, 't'), /Unsupported hunt field/);
    assert.throws(() => compileHunt({ where: [{ field: "1=1 or 'x'", op: 'eq', value: 'x' }] }, 't'), /Unsupported hunt field/);
  });

  test('contains/startsWith/endsWith parameterise wildcards (no string concat into SQL)', () => {
    const { where, values } = compileHunt({ where: [{ field: 'process.name', op: 'contains', value: 'cmd' }] }, 't');
    assert.ok(where.includes('ilike'));
    // The value is a bound parameter, never interpolated into the SQL text.
    assert.equal(values[values.length - 1], '%cmd%');
    assert.ok(!where.includes('cmd'));

    const prefix = compileHunt({ where: [{ field: 'process.name', op: 'startsWith', value: 'pw' }] }, 't');
    assert.equal(prefix.values[prefix.values.length - 1], 'pw%');

    const suffix = compileHunt({ where: [{ field: 'process.name', op: 'endsWith', value: '.exe' }] }, 't');
    assert.equal(suffix.values[suffix.values.length - 1], '%.exe');
  });
});

describe('audit canonicalisation', () => {
  test('is order-independent and stable', () => {
    assert.equal(canonicalJson({ b: 1, a: 2 }), canonicalJson({ a: 2, b: 1 }));
    assert.equal(canonicalJson({ nested: { z: 1, y: 2 } }), canonicalJson({ nested: { y: 2, z: 1 } }));
    assert.notEqual(canonicalJson({ a: 1 }), canonicalJson({ a: 2 }));
  });
});

describe('threat intel normalisation', () => {
  test('canonicalises values per kind', () => {
    assert.equal(normalizeIndicatorValue('domain', 'https://Sub.Example.COM/path'), 'example.com');
    assert.equal(normalizeIndicatorValue('sha256', 'A'.repeat(64)), 'a'.repeat(64));
    assert.equal(normalizeIndicatorValue('sha256', 'nothex'), null);
    assert.equal(normalizeIndicatorValue('ip', ' 1.2.3.4 '), '1.2.3.4');
  });

  test('parses line/CSV/JSON feeds', () => {
    assert.equal(parseFeedContent('1.1.1.1\n2.2.2.2\n# comment', 'lines', 'ip').length, 2);
    assert.equal(parseFeedContent('evil.com,malware\nbad.org,phish', 'csv', 'domain').length, 2);
    assert.equal(parseFeedContent(JSON.stringify({ indicators: [{ value: 'x.com' }] }), 'json', 'domain').length, 1);
  });
});
