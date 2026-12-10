/**
 * LLM firewall — data-loss prevention for generative-AI tools.
 *
 * The threat is not malware. An engineer pastes a customer table into ChatGPT
 * to "just format it", and the company has shipped regulated data to a
 * third party with no contract and no audit trail. No endpoint antivirus sees
 * this, because nothing malicious executed.
 *
 * Two design decisions worth stating:
 *
 *  1. **Detection runs on the endpoint, not here.** This module provides the
 *     rules and the scoring, but the agent evaluates a prompt before it leaves
 *     the machine. Sending every prompt to the platform for inspection would
 *     create the exact copy of the data the product exists to prevent.
 *
 *  2. **The platform stores findings, never prompts.** A DLP record contains a
 *     category, a severity and a redacted excerpt. Storing the prompt would
 *     make the platform the largest leak surface in the deployment.
 */

/** Built-in rules, seeded per tenant on first use. */
export const BUILTIN_RULES = [
  {
    name: 'Cloud provider API keys',
    kind: 'regex',
    pattern: '(AKIA|ASIA)[0-9A-Z]{16}',
    category: 'credentials',
    severity: 'critical',
    action: 'block',
    description: 'AWS access key identifiers. Immediate credential compromise if pasted.',
  },
  {
    name: 'OpenAI / Anthropic style keys',
    kind: 'regex',
    pattern: '\\b(sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,})\\b',
    category: 'credentials',
    severity: 'critical',
    action: 'block',
    description: 'Model provider API keys.',
  },
  {
    name: 'Private key blocks',
    kind: 'regex',
    pattern: '-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----',
    category: 'credentials',
    severity: 'critical',
    action: 'block',
    description: 'PEM private keys, including SSH host keys.',
  },
  {
    name: 'Database connection strings with passwords',
    kind: 'regex',
    pattern: '(postgres|postgresql|mysql|mongodb|redis|amqp)://[^\\s:@]+:[^\\s@]+@',
    category: 'credentials',
    severity: 'critical',
    action: 'block',
    description: 'A URI with an inline password.',
  },
  {
    name: 'Payment card numbers',
    kind: 'card',
    category: 'financial',
    severity: 'critical',
    action: 'block',
    description: 'A 16-digit number passing the Luhn check (not an arbitrary long number).',
  },
  {
    name: 'IBAN account numbers',
    kind: 'iban',
    category: 'financial',
    severity: 'high',
    action: 'alert',
    description: 'International bank account numbers with a valid checksum.',
  },
  {
    name: 'Source code with secrets in it',
    kind: 'regex',
    pattern: '(password|passwd|pwd|secret|token|api[_-]?key)\\s*[:=]\\s*["\'][^"\']{8,}["\']',
    category: 'source_code',
    severity: 'high',
    action: 'alert',
    description: 'A hardcoded credential in configuration or source.',
  },
  {
    name: 'High-entropy strings (probable secrets)',
    kind: 'entropy',
    category: 'credentials',
    severity: 'high',
    action: 'alert',
    description: 'A long random-looking token that matches no known provider format.',
  },
  {
    name: 'Customer database dump',
    kind: 'regex',
    pattern: '\\b(INSERT INTO|COPY\\s+\\w+\\s+FROM|SELECT \\* FROM)\\b[^\\n]{0,200}\\b(email|ssn|phone|address)\\b',
    category: 'personal_data',
    severity: 'critical',
    action: 'block',
    description: 'Bulk personal data leaving as a SQL statement.',
  },
  {
    name: 'Trade-secret marker',
    kind: 'keyword',
    pattern: 'confidential|proprietary|internal only|trade secret|do not distribute',
    category: 'trade_secret',
    severity: 'medium',
    action: 'alert',
    description: 'Documents already marked confidential.',
  },
  {
    name: 'Patient health information',
    kind: 'regex',
    pattern: '\\b(diagnosis|ICD-10|medical record|MRN|prescription)\\b[^\\n]{0,80}\\b\\d',
    category: 'patient_data',
    severity: 'high',
    action: 'alert',
    description: 'Clinical identifiers paired with values.',
  },
  {
    name: 'Protected personal identifiers',
    kind: 'pii',
    category: 'personal_data',
    severity: 'medium',
    action: 'alert',
    description: 'A US social security number or a passport-like pattern.',
  },
];

/** Luhn checksum — the difference between "16 digits" and "a card number". */
export function luhnValid(digits) {
  const clean = String(digits).replace(/[^0-9]/g, '');
  if (clean.length < 12 || clean.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = clean.length - 1; i >= 0; i -= 1) {
    let d = Number(clean[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** IBAN mod-97 checksum (ISO 13616). */
export function ibanValid(value) {
  const clean = String(value).replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const piece = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of piece) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

/**
 * Shannon entropy in bits per character. A random 32-character token sits near
 * 5 bits/char; English prose sits near 3.
 */
export function shannonEntropy(text) {
  const value = String(text ?? '');
  if (value.length === 0) return 0;
  const counts = new Map();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Find high-entropy tokens that look like credentials but match no known
 * provider format — internal service tokens, signing keys, session secrets.
 *
 * The thresholds are deliberate: 20+ characters and 4.2+ bits/char. Prose
 * almost never reaches that, and a UUID (4.0 bits) is excluded, because UUIDs
 * appear legitimately in code questions.
 */
export function findHighEntropyTokens(text) {
  const candidates = String(text ?? '').match(/[A-Za-z0-9+/=_-]{20,}/g) ?? [];
  const findings = [];
  for (const token of candidates) {
    if (/^[0-9a-fA-F-]{32,}$/.test(token)) continue;          // UUID / hash, usually legitimate
    if (/^[A-Za-z]+$/.test(token)) continue;                    // a long word or identifier
    if (!(/[a-z]/.test(token) && /[A-Z]/.test(token) && /[0-9]/.test(token))) continue;
    const entropy = shannonEntropy(token);
    if (entropy >= 4.2) findings.push({ token, entropy: Math.round(entropy * 100) / 100 });
  }
  return findings;
}

/** Simple structural PII: SSN and passport-like identifiers. */
const SSN = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/;
const PASSPORT = /\b[A-Z]{1,2}\d{6,9}\b/;

/**
 * Evaluate one prompt against a rule set. Pure function so it can be unit
 * tested and, importantly, so the same code can be embedded in the agent.
 *
 * @param {string} prompt
 * @param {Array} rules  rows shaped like ai_dlp_rules
 * @returns {{findings: Array, action: 'allowed'|'warned'|'blocked', severity: string, categories: string[]}}
 */
export function evaluatePrompt(prompt, rules) {
  const text = String(prompt ?? '');
  const findings = [];

  for (const rule of rules) {
    if (rule.enabled === false) continue;

    const hit = matchRule(rule, text);
    if (!hit) continue;

    findings.push({
      ruleId: rule.id ?? null,
      name: rule.name,
      category: rule.category,
      severity: rule.severity,
      action: rule.action ?? 'alert',
      matchCount: hit.count,
      excerpt: redactExcerpt(text, hit.index, hit.length),
    });
  }

  const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const severity = findings.reduce(
    (worst, f) => (rank[f.severity] > rank[worst] ? f.severity : worst),
    'info',
  );

  const shouldBlock = findings.some((f) => f.action === 'block' && rank[f.severity] >= rank.high);
  const action = shouldBlock ? 'blocked' : findings.length > 0 ? 'warned' : 'allowed';

  return {
    findings,
    action,
    severity,
    categories: [...new Set(findings.map((f) => f.category))],
  };
}

function matchRule(rule, text) {
  try {
    switch (rule.kind) {
      case 'regex':
      case 'keyword': {
        const re = new RegExp(rule.pattern, 'gi');
        const matches = [...text.matchAll(re)];
        if (matches.length === 0) return null;
        return { count: matches.length, index: matches[0].index, length: matches[0][0].length };
      }
      case 'card': {
        const candidates = text.match(/\b\d[\d -]{11,21}\d\b/g) ?? [];
        const hit = candidates.find((c) => luhnValid(c));
        return hit ? { count: 1, index: text.indexOf(hit), length: hit.length } : null;
      }
      case 'iban': {
        const candidates = text.match(/\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g) ?? [];
        const hit = candidates.find((c) => ibanValid(c));
        return hit ? { count: 1, index: text.indexOf(hit), length: hit.length } : null;
      }
      case 'entropy': {
        const hits = findHighEntropyTokens(text);
        if (hits.length === 0) return null;
        return { count: hits.length, index: text.indexOf(hits[0].token), length: hits[0].token.length };
      }
      case 'pii': {
        const ssn = SSN.exec(text);
        if (ssn) return { count: 1, index: ssn.index, length: ssn[0].length };
        const passport = PASSPORT.exec(text);
        return passport ? { count: 1, index: passport.index, length: passport[0].length } : null;
      }
      default:
        return null;
    }
  } catch {
    // A tenant-authored regex can be invalid or catastrophically backtracking.
    // A broken rule must not take down prompt inspection, and it must not
    // silently pass either: it is skipped here and surfaced by validation.
    return null;
  }
}

/**
 * Keep 6 leading characters and mask the rest. Enough for an analyst to
 * recognise which secret leaked ("AKIA…" vs "sk-…"), useless to an attacker
 * who can read the platform database.
 */
export function redactExcerpt(text, index, length) {
  if (index < 0 || index == null) return null;
  const raw = String(text).slice(index, index + Math.max(length, 1));
  if (raw.length <= 8) return '*'.repeat(raw.length);
  const start = String(text).slice(Math.max(0, index - 20), index).replace(/\s+/g, ' ');
  return `${start}${raw.slice(0, 6)}${'*'.repeat(Math.max(4, raw.length - 6))}`.trim();
}

/** Validate a tenant-supplied regex before it is stored. */
export function validatePattern(kind, pattern) {
  if (!pattern || typeof pattern !== 'string') return { valid: false, reason: 'Pattern is empty.' };
  if (!['regex', 'keyword'].includes(kind)) return { valid: true };
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern);
  } catch (err) {
    return { valid: false, reason: `Not a valid regular expression: ${err.message}` };
  }
  if (pattern.length > 500) return { valid: false, reason: 'Pattern is too long (max 500 characters).' };
  // Reject nested quantifiers, the classic catastrophic-backtracking shape.
  if (/\([^)]*[+*][^)]*\)[+*]/.test(pattern)) {
    return { valid: false, reason: 'Pattern contains nested quantifiers, which can hang the endpoint.' };
  }
  return { valid: true };
}

export const __test__ = { matchRule, SSN, PASSPORT };
