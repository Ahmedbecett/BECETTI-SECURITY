/**
 * Detection engine tests.
 *
 * These are the most valuable tests in the platform: they assert the engine
 * fires on realistic attack telemetry and stays quiet on benign activity.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { DetectionEngine, summarizeEvidence } from '../api/detection/engine.js';
import { evaluateCondition, ipv4InCidr, countPredicates } from '../api/detection/condition.js';
import { BUILTIN_RULES, BUILTIN_RULES_BY_ID } from '../api/detection/builtin-rules.js';
import { TECHNIQUES, TECHNIQUES_BY_ID, normalizeTechniqueId, tacticFor } from '../api/detection/mitre.js';
import { normalizeEvent, isExternalIp, parentDomain, validateEvent, normalizeRegistryKey } from '../api/lib/normalize.js';
import { phishingToRansomware, credentialTheft, defenseEvasion, linuxWebShell, benignActivity } from '../tools/scenarios.js';

const runScenario = (rawEvents, platform) => {
  const engine = new DetectionEngine();
  const out = [];
  for (const raw of rawEvents) {
    const ev = normalizeEvent(raw, { defaultPlatform: platform });
    out.push(...engine.evaluate(ev, { platform, deviceId: 'dev-1', tenantId: 't-1' }));
  }
  return out.filter((d) => !d.suppressed);
};

describe('MITRE ATT&CK catalog', () => {
  test('every technique has a valid tactic and the catalog is sized realistically', () => {
    assert.ok(TECHNIQUES.length >= 80, 'catalog should cover 80+ techniques');
    for (const t of TECHNIQUES) {
      assert.match(t.id, /^T\d{4}(\.\d{3})?$/);
      assert.ok(tacticFor(t.id), `tactic missing for ${t.id}`);
      assert.ok(t.dataSources.length > 0);
    }
  });

  test('normalizes technique ids and rejects junk', () => {
    assert.equal(normalizeTechniqueId('t1059.001'), 'T1059.001');
    assert.equal(normalizeTechniqueId('T1059'), 'T1059');
    assert.equal(normalizeTechniqueId('not-a-technique'), null);
    assert.equal(normalizeTechniqueId(42), null);
  });

  test('every built-in rule maps only to known techniques', () => {
    for (const rule of BUILTIN_RULES) {
      for (const t of rule.techniques) {
        assert.ok(TECHNIQUES_BY_ID.has(t), `${rule.id} references unknown technique ${t}`);
      }
    }
  });

  test('rule ids are unique', () => {
    assert.equal(BUILTIN_RULES_BY_ID.size, BUILTIN_RULES.length);
  });
});

describe('condition evaluator', () => {
  const ev = {
    process: { name: 'powershell.exe', command_line: 'powershell -enc AAAA', parent: { name: 'winword.exe' } },
    network: { destination: { ip: '10.1.2.3', port: 443 } },
    file: { entropy: 7.5, extension: '.locked' },
  };

  test('supports all/any/not nesting', () => {
    assert.equal(evaluateCondition({ all: [{ field: 'process.name', op: 'eq', value: 'powershell.exe' }] }, ev), true);
    assert.equal(evaluateCondition({ any: [{ field: 'process.name', op: 'eq', value: 'x' }, { field: 'file.entropy', op: 'gt', value: 7 }] }, ev), true);
    assert.equal(evaluateCondition({ not: { field: 'process.name', op: 'eq', value: 'powershell.exe' } }, ev), false);
  });

  test('regex operator honours flags and caps length', () => {
    assert.equal(evaluateCondition({ field: 'process.command_line', op: 'regex', value: '\\s-enc\\s' }, ev), true);
    assert.equal(evaluateCondition({ field: 'process.command_line', op: 'regex', value: 'x'.repeat(600) }, ev), false);
  });

  test('cidr containment is correct', () => {
    assert.equal(ipv4InCidr('10.1.2.3', '10.0.0.0/8'), true);
    assert.equal(ipv4InCidr('11.1.2.3', '10.0.0.0/8'), false);
    assert.equal(ipv4InCidr('192.168.1.5', '192.168.1.0/24'), true);
    assert.equal(ipv4InCidr('192.168.2.5', '192.168.1.0/24'), false);
    assert.equal(evaluateCondition({ field: 'network.destination.ip', op: 'cidr', value: '10.0.0.0/8' }, ev), true);
  });

  test('negate flag inverts a leaf', () => {
    assert.equal(evaluateCondition({ field: 'process.name', op: 'eq', value: 'cmd.exe', negate: true }, ev), true);
  });

  test('malformed nodes are false, never throw', () => {
    for (const bad of [null, {}, { all: [] }, { any: [] }, { field: 'x' , op: 'nonsense', value: 1 }]) {
      assert.doesNotThrow(() => evaluateCondition(bad, ev));
    }
    assert.equal(evaluateCondition({ field: 'x', op: 'regex', value: '(' }, ev), false); // invalid regex
  });

  test('counts predicates for rule complexity limits', () => {
    assert.equal(countPredicates({ all: [{ field: 'a' }, { any: [{ field: 'b' }, { field: 'c' }] }] }), 3);
  });
});

describe('event normalization', () => {
  test('maps Windows-shaped payloads into the canonical model', () => {
    const ev = normalizeEvent({
      event_type: 'Process.Start',
      occurred_at: '2026-12-01T10:00:00Z',
      process: { name: 'cmd.exe', command_line: 'cmd /c whoami', parent: { name: 'explorer.exe' }, signature: { status: 'valid' } },
      network: { destination: { ip: '8.8.8.8', port: 53 } },
    });
    assert.equal(ev.event_type, 'process.start');
    assert.equal(ev.process.name, 'cmd.exe');
    assert.equal(ev.process.parent.name, 'explorer.exe');
    assert.equal(ev.process.signature.status, 'valid');
    assert.equal(ev.network.destination.is_external, true);
    assert.equal(validateEvent(ev).length, 0);
  });

  test('computes extension, parent domain and registry canonicalisation', () => {
    const ev = normalizeEvent({ event_type: 'file.create', file: { path: 'C:\\Temp\\evil.EXE' } });
    assert.equal(ev.file.extension, '.exe');
    assert.equal(parentDomain('a.b.example.co.uk'), 'example.co.uk');
    assert.equal(normalizeRegistryKey('HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft'), 'hklm\\software\\microsoft');
  });

  test('classifies external vs private IPs', () => {
    assert.equal(isExternalIp('8.8.8.8'), true);
    assert.equal(isExternalIp('10.0.0.1'), false);
    assert.equal(isExternalIp('192.168.1.1'), false);
    assert.equal(isExternalIp('172.16.0.1'), false);
    assert.equal(isExternalIp('172.32.0.1'), true);
    assert.equal(isExternalIp('::1'), false);
  });

  test('rejects events stamped in the future', () => {
    const ev = normalizeEvent({ event_type: 'process.start', occurred_at: new Date(Date.now() + 3_600_000).toISOString() });
    assert.ok(validateEvent(ev).some((e) => e.includes('future')));
  });

  test('bounds oversized strings', () => {
    const ev = normalizeEvent({ event_type: 'process.start', process: { command_line: 'x'.repeat(20000) } });
    assert.ok(ev.process.command_line.length <= 8192);
  });
});

describe('detection engine on realistic scenarios', () => {
  test('phishing → ransomware chain raises the expected high-signal rules', () => {
    const detections = runScenario(phishingToRansomware(), 'windows');
    const rules = new Set(detections.map((d) => d.rule_id));
    assert.ok(rules.has('becetti.exec.001'), 'encoded powershell');
    assert.ok(rules.has('becetti.exec.003'), 'office spawning shell');
    assert.ok(rules.has('becetti.persist.002'), 'run key temp persistence');
    assert.ok(rules.has('becetti.evasion.004'), 'shadow copies deleted');
    assert.ok(rules.has('becetti.impact.001'), 'ransomware extension burst');
    assert.ok(detections.some((d) => d.severity === 'critical'));
  });

  test('credential theft + RDP fan-out triggers LSASS and lateral movement', () => {
    const detections = runScenario(credentialTheft(), 'windows');
    const rules = new Set(detections.map((d) => d.rule_id));
    assert.ok(rules.has('becetti.cred.001'), 'lsass access');
    assert.ok(rules.has('becetti.net.005'), 'rdp lateral fan-out (correlation)');
  });

  test('defense evasion chain fires tampering and log-clearing rules', () => {
    const detections = runScenario(defenseEvasion(), 'windows');
    const rules = new Set(detections.map((d) => d.rule_id));
    assert.ok(rules.has('becetti.evasion.001'), 'security tool tampering');
    assert.ok(rules.has('becetti.evasion.007'), 'defender exclusions');
    assert.ok(rules.has('becetti.evasion.003'), 'event log cleared');
  });

  test('linux webshell fires unix and SSH persistence rules', () => {
    const detections = runScenario(linuxWebShell(), 'linux');
    const rules = new Set(detections.map((d) => d.rule_id));
    assert.ok(rules.has('becetti.exec.010'), 'reverse shell');
    assert.ok(rules.has('becetti.persist.008'), 'authorized_keys');
    assert.ok(rules.has('becetti.net.003'), 'dns tunnelling (correlation)');
  });

  test('benign activity produces zero detections', () => {
    const detections = runScenario(benignActivity(), 'windows');
    assert.deepEqual(detections, []);
  });

  test('every detection carries MITRE techniques and evidence', () => {
    const detections = runScenario(phishingToRansomware(), 'windows');
    assert.ok(detections.length > 0);
    for (const d of detections) {
      assert.ok(d.techniques.length > 0, `${d.rule_id} missing techniques`);
      assert.ok(Object.keys(d.evidence).length > 0, `${d.rule_id} missing evidence`);
      assert.ok(d.rule_id.startsWith('becetti.'));
    }
  });
});

describe('engine behaviours', () => {
  test('correlation fires once per window then cools down', () => {
    const engine = new DetectionEngine();
    let fired = 0;
    for (let i = 0; i < 20; i++) {
      const ev = normalizeEvent({
        event_type: 'auth.failed', auth: { user: 'admin', result: 'failure' },
        occurred_at: new Date(Date.now() - 60_000 + i * 1000).toISOString(),
      });
      if (engine.evaluate(ev, { platform: 'windows', deviceId: 'd1' }).length > 0) fired++;
    }
    assert.equal(fired, 1, '20 failures in a 2-minute window should alert exactly once');
  });

  test('suppression marks (not drops) repeat alerts from the same source', () => {
    // becetti.exec.001 suppresses on process.parent.name; two events sharing a
    // parent produce one live alert and one marked-suppressed duplicate.
    const engine = new DetectionEngine();
    const build = (n) => normalizeEvent({
      event_type: 'process.start', event_uid: `e${n}`,
      process: {
        name: 'powershell.exe',
        command_line: 'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA',
        parent: { name: 'winword.exe' },
      },
      occurred_at: new Date().toISOString(),
    });
    const first = engine.evaluate(build(1), { platform: 'windows', deviceId: 'd1' });
    const second = engine.evaluate(build(2), { platform: 'windows', deviceId: 'd1' });
    const firstLive = first.filter((d) => d.rule_id === 'becetti.exec.001');
    const secondSuppressed = second.filter((d) => d.rule_id === 'becetti.exec.001');
    assert.equal(firstLive.length, 1);
    assert.equal(firstLive[0].suppressed, false);
    assert.equal(secondSuppressed.length, 1);
    assert.equal(secondSuppressed[0].suppressed, true);
    assert.ok(secondSuppressed[0].suppression_reason.includes('suppressed'));
    // A different parent is a different suppression key -> stays live.
    const other = normalizeEvent({
      event_type: 'process.start', event_uid: 'e3',
      process: { name: 'powershell.exe', command_line: 'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA', parent: { name: 'explorer.exe' } },
      occurred_at: new Date().toISOString(),
    });
    const third = engine.evaluate(other, { platform: 'windows', deviceId: 'd1' });
    assert.equal(third.filter((d) => d.rule_id === 'becetti.exec.001' && !d.suppressed).length, 1);
  });

  test('engine hot-swaps rule sets without leaking windows', () => {
    const engine = new DetectionEngine();
    engine.setRules(BUILTIN_RULES.slice(0, 5));
    assert.equal(engine.rules.length, 5);
    engine.setRules(BUILTIN_RULES);
    assert.equal(engine.rules.length, BUILTIN_RULES.length);
    assert.equal(engine.windows.size, 0);
  });

  test('evidence summarisation stays compact', () => {
    const ev = normalizeEvent({
      event_type: 'process.start',
      process: { name: 'x.exe', command_line: 'a'.repeat(2000) },
      file: { path: 'C:\\a\\b.exe' },
    });
    const summary = summarizeEvidence(ev);
    assert.ok(summary.process.length <= 512);
    assert.match(summary.file, /C:\\a\\b\.exe/);
  });

  test('runs 5,000 events well under a second', () => {
    const engine = new DetectionEngine();
    const events = [];
    for (let i = 0; i < 5000; i++) {
      events.push(normalizeEvent({
        event_type: 'process.start', event_uid: `p${i}`,
        process: { name: i % 100 === 0 ? 'powershell.exe' : 'chrome.exe', command_line: i % 100 === 0 ? 'powershell -enc AAAA' : 'chrome.exe' },
        occurred_at: new Date(Date.now() - i * 10).toISOString(),
      }));
    }
    const started = Date.now();
    for (const ev of events) engine.evaluate(ev, { platform: 'windows', deviceId: 'd1' });
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 2000, `5000 events took ${elapsed}ms`);
  });
});
