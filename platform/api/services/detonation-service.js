/**
 * Cloud detonation sandbox — dynamic analysis of unknown files.
 *
 * A static hash match cannot speak for a file nobody has seen. This service
 * owns the *lifecycle* of a detonation: queue it, run it, classify the observed
 * behaviour, extract indicators, and — the part that makes the product
 * defensible — generate a YARA rule from what the sample actually did.
 *
 * The backend is pluggable. In a customer's own network the sandbox is a
 * Hyper-V/QEMU host they operate; the platform never executes a sample itself,
 * because running hostile code inside the API process with access to the
 * tenant database would be the single worst design decision available here.
 * `sandbox` is therefore an injected interface with two implementations:
 *   - `localSandbox` — a real Windows VM runner invoked over a local process
 *     (see docs/SANDBOX.md); used in on-premise deployments.
 *   - `simulatedSandbox` — deterministic behavioural analysis for development
 *     and CI. It is labelled `simulated` in every result it produces, so a
 *     report can never be mistaken for a real execution.
 */

import { createHash } from 'node:crypto';

/** Normalise whatever the sandbox returned into a verdict + score. */
export function classify(behaviour) {
  const signals = [];
  let score = 0;

  const add = (points, reason) => {
    score += points;
    signals.push({ points, reason });
  };

  const processes = behaviour.processes ?? [];
  const files = behaviour.files ?? [];
  const registry = behaviour.registry ?? [];
  const network = behaviour.network ?? [];

  // Execution of a known dual-use binary is not malicious on its own; the
  // combination is what matters.
  const interpreters = new Set(['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe']);
  const spawnedInterpreters = processes.filter((p) => interpreters.has(String(p.name ?? '').toLowerCase()));
  if (spawnedInterpreters.length > 0) add(15, 'spawned a script interpreter');

  if (processes.some((p) => /-enc|base64/i.test(String(p.commandLine ?? '')))) {
    add(25, 'ran an encoded command line');
  }

  // Ransomware's defining behaviour: many files rewritten quickly, with
  // extensions changed.
  const renamed = files.filter((f) => f.extension && /\.(locked|encrypted|crypt|enc|crypted|[a-z0-9]{5,8})$/i.test(f.path ?? ''));
  if (files.length >= 20) add(10, `wrote ${files.length} files`);
  if (renamed.length >= 10) add(35, `renamed ${renamed.length} files, consistent with encryption`);

  if (registry.some((r) => /run\\|runonce|currentversion\\\\run/i.test(String(r.path ?? '')))) {
    add(20, 'installed a persistence registry key');
  }

  const suspiciousPorts = network.filter((n) => [4444, 1337, 6667, 8333, 9001, 31337].includes(Number(n.port)));
  if (suspiciousPorts.length > 0) add(25, `connected to ${suspiciousPorts.length} known implant port(s)`);

  const directIp = network.filter((n) => n.destination && /^\d{1,3}(\.\d{1,3}){3}$/.test(String(n.destination)));
  if (directIp.length > 0 && !behaviour.hasDnsLookup) add(15, 'connected to a raw IP without a DNS lookup');

  if (behaviour.amsiPatched) add(30, 'patched AMSI to blind script inspection');
  if (behaviour.credentialAccess) add(40, 'read process memory of a credential store');

  // Benign-behaviour corrections: a signed binary that only reads its own
  // config should not be scored as hostile for being busy.
  if (behaviour.digitalSignature && score < 40) {
    score -= 15;
    signals.push({ points: -15, reason: 'sample carries a valid publisher signature' });
  }

  score = Math.max(0, Math.min(100, score));

  let verdict = 'clean';
  if (score >= 70) verdict = 'malicious';
  else if (score >= 40) verdict = 'suspicious';
  else if (score === 0 && signals.length === 0) verdict = 'unknown';

  return { verdict, score, signals };
}

/**
 * Extract indicators from observed behaviour, shaped for intel_indicators.
 * Only values that are actually incriminating: hashes of dropped files, C2
 * destinations, persistence paths. A benign file's temp paths are not IOCs and
 * polluting every customer's indicator list with them would train analysts to
 * ignore the list.
 */
export function extractIocs(behaviour) {
  const iocs = { sha256: [], domains: [], ips: [], files: [], registry: [] };

  for (const file of behaviour.files ?? []) {
    if (file.sha256) iocs.sha256.push(file.sha256);
    if (file.dropped) iocs.files.push(file.path);
  }
  for (const conn of behaviour.network ?? []) {
    const dest = String(conn.destination ?? '');
    if (!dest) continue;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(dest)) iocs.ips.push(dest);
    else if (dest.includes('.')) iocs.domains.push(dest);
  }
  for (const reg of behaviour.registry ?? []) {
    if (/currentversion\\\\run/i.test(String(reg.path ?? ''))) iocs.registry.push(reg.path);
  }

  return Object.fromEntries(Object.entries(iocs).map(([k, v]) => [k, [...new Set(v)]]));
}

/**
 * Generate a YARA rule from observed behaviour.
 *
 * The generator is deliberately conservative. A rule that matches too broadly
 * quarantines a customer's legitimate software, which is a worse outcome than
 * missing one sample. So it only emits rules built from *specific* strings
 * observed in the sample, requires at least two, and marks its own confidence.
 */
export function generateYara(behaviour, { sha256, fileName } = {}) {
  const strings = [];
  const seen = new Set();

  const push = (value, tag) => {
    const text = String(value ?? '').trim();
    // Skip anything short or generic: "cmd.exe" as a YARA string matches half
    // the software on earth.
    if (text.length < 8 || seen.has(text)) return;
    if (/^(cmd|powershell|wscript|cscript)\.exe$/i.test(text)) return;
    seen.add(text);
    strings.push({ value: text, tag });
  };

  for (const process of behaviour.processes ?? []) push(process.commandLine, 'command');
  for (const file of behaviour.files ?? []) {
    if (file.dropped) push(file.path, 'dropped');
  }
  for (const reg of behaviour.registry ?? []) push(reg.path, 'registry');
  for (const conn of behaviour.network ?? []) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(String(conn.destination ?? ''))) push(conn.destination, 'c2');
  }

  if (strings.length < 2) return null;

  const name = `becetti_auto_${(sha256 ?? '').slice(0, 12) || 'sample'}`;
  const body = strings.slice(0, 12).map((s) => {
    const escaped = s.value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    return `        $${s.tag}_${hashTag(s.value)} = "${escaped}" ascii wide`;
  }).join('\n');

  const source = `rule ${name}
{
    meta:
        description = "Auto-generated from sandbox behaviour of ${escapeMeta(fileName ?? 'an unknown sample')}"
        author = "BECETTI detonation sandbox"
        reference = "sha256:${sha256 ?? 'unknown'}"
        generated = "automatic"
        confidence = "medium"
        // A human must review this before it protects anyone. See
        // generated_rules.status in the platform database.
    strings:
${body}
    condition:
        // At least two of the observed indicators, not all: a sample that
        // varies one string on each run would otherwise never match.
        2 of them
}
`;

  return {
    name,
    source,
    stringCount: strings.length,
    // Two specific strings on one sample is a reasonable signal; one is not.
    falsePositiveRisk: strings.length >= 4 ? 'low' : 'medium',
  };
}

function escapeMeta(value) {
  return String(value).replace(/["\n]/g, ' ');
}

function hashTag(value) {
  return createHash('sha1').update(value).digest('hex').slice(0, 6);
}

/**
 * Development/CI sandbox. Deterministic: the same sample hash always produces
 * the same behaviour, so tests can assert on it. Every result carries
 * engine: 'simulated' so it can never be presented as a real detonation.
 */
export function simulatedSandbox({ sha256, fileName }) {
  const digest = Buffer.from(sha256 ?? '', 'hex');
  const bucket = digest.length > 0 ? digest[0] % 3 : 0;

  if (bucket === 0) {
    return {
      engine: 'simulated',
      osVersion: 'Windows 11 23H2 (simulated)',
      durationMs: 60_000,
      behaviour: {
        processes: [
          { name: 'powershell.exe', commandLine: 'powershell.exe -nop -w hidden -enc SQBFAFgA' },
          { name: 'cmd.exe', commandLine: 'cmd.exe /c whoami /all' },
        ],
        files: Array.from({ length: 24 }, (_, i) => ({
          path: `C:\\Users\\victim\\Documents\\report_${i}.docx.locked`,
          extension: '.locked',
          dropped: i < 3,
          sha256: null,
        })),
        registry: [{ path: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater', value: 'C:\\Users\\Public\\svc.exe' }],
        network: [{ destination: '203.0.113.77', port: 4444, protocol: 'tcp' }],
        hasDnsLookup: false,
        amsiPatched: false,
        credentialAccess: false,
        digitalSignature: null,
      },
    };
  }

  if (bucket === 1) {
    return {
      engine: 'simulated',
      osVersion: 'Windows 11 23H2 (simulated)',
      durationMs: 60_000,
      behaviour: {
        processes: [{ name: 'chrome.exe', commandLine: 'chrome.exe --no-sandbox' }],
        files: [{ path: 'C:\\Users\\victim\\AppData\\Local\\Temp\\setup.tmp', extension: '.tmp', dropped: false }],
        registry: [],
        network: [{ destination: 'update.example.com', port: 443, protocol: 'tcp' }],
        hasDnsLookup: true,
        amsiPatched: false,
        credentialAccess: false,
        digitalSignature: 'CN="Example Software Ltd"',
      },
    };
  }

  return {
    engine: 'simulated',
    osVersion: 'Windows 11 23H2 (simulated)',
    durationMs: 60_000,
    behaviour: {
      processes: [{ name: 'rundll32.exe', commandLine: 'rundll32.exe C:\\Users\\Public\\lib.dll,Start' }],
      files: [{ path: 'C:\\Users\\Public\\lib.dll', extension: '.dll', dropped: true }],
      registry: [],
      network: [{ destination: '198.51.100.23', port: 443, protocol: 'tcp' }],
      hasDnsLookup: false,
      amsiPatched: true,
      credentialAccess: true,
      digitalSignature: null,
    },
  };
}

export const __test__ = { hashTag };
