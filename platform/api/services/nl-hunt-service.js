/**
 * Natural-language threat hunting.
 *
 * An IT manager asks "did any machine run something from Downloads in the last
 * day?" and gets a real answer. The translation runs entirely on the platform —
 * no LLM API call, no data leaving the deployment — because the question itself
 * is sensitive ("is anyone exfiltrating our payroll?").
 *
 * Two hard constraints shape this:
 *
 *  1. **Never a language model as authority.** A model that emits a hunt spec
 *     can emit a plausible-looking one that silently answers a different
 *     question. Here every phrase maps to a fixed rule, the mapping is shown to
 *     the user, and an unmatched question says so instead of guessing.
 *
 *  2. **Never interpolate into SQL.** The output is a `hunt` spec that
 *     routes/hunt.js already compiles through its allow-listed field map. This
 *     service produces data, never SQL.
 */

/**
 * Vocabulary. Each entry maps a phrase a human would type to a structured
 * constraint. Order matters: the first match wins, so specific phrases come
 * before general ones ("failed" before "logon").
 */
const PROCESS_FIELDS = new Set(['process.name', 'process.image', 'process.command_line', 'process.sha256', 'process.parent.name']);
const FILE_FIELDS = new Set(['file.path', 'file.extension', 'file.sha256']);

/**
 * A phrase → constraint rule.
 * `test` receives the normalised question; `apply` returns partial constraints.
 */
const RULES = [
  // ---------------------------------------------------------------- time --
  {
    id: 'time-24h',
    match: /\b(last|past)\s+(24\s*h(ours?)?|day)\b|\btoday\b|\btodya\b/i,
    build: () => ({ sinceHours: 24 }),
    explain: 'limited to the last 24 hours',
  },
  {
    id: 'time-7d',
    match: /\b(last|past)\s+(7\s*d(ays?)?|week)\b|\bthis week\b/i,
    build: () => ({ sinceHours: 168 }),
    explain: 'limited to the last 7 days',
  },
  {
    id: 'time-30d',
    match: /\b(last|past)\s+(30\s*d(ays?)?|month)\b|\bthis month\b/i,
    build: () => ({ sinceHours: 720 }),
    explain: 'limited to the last 30 days',
  },

  // ------------------------------------------------------------- location --
  {
    id: 'from-downloads',
    match: /\bdownloads?\s*(folder|directory|dir)?\b/i,
    build: () => ({
      // Two clauses, because "from Downloads" means different things for a
      // process and for a file. Matching only the command line silently missed
      // downloaded files — which is precisely the risky case.
      where: [
        { field: 'process.command_line', op: 'contains', value: '\\Downloads\\' },
        { field: 'file.path', op: 'contains', value: '\\Downloads\\' },
      ],
      eventTypes: ['process.start', 'file.create'],
    }),
    explain: 'processes and files whose path points into a Downloads folder',
  },
  {
    id: 'from-temp',
    match: /\b(temp|tmp)\s*(folder|directory|dir)?\b/i,
    build: () => ({
      where: [{ field: 'process.command_line', op: 'contains', value: '\\Temp\\' }],
      eventTypes: ['process.start'],
    }),
    explain: 'processes started from a Temp directory',
  },
  {
    id: 'from-usb',
    match: /\b(usb|removable|flash\s*drive|thumb\s*drive)\b/i,
    build: () => ({
      where: [{ field: 'process.command_line', op: 'contains', value: '\\Removable' }],
      eventTypes: ['process.start'],
    }),
    explain: 'processes launched from removable media',
  },

  // ---------------------------------------------------------------- verbs --
  {
    id: 'ran-executed',
    match: /\b(ran|run|running|executed?|launched?|started?|opened?)\b/i,
    build: () => ({ eventTypes: ['process.start'] }),
    explain: 'process start events',
  },
  {
    id: 'failed-logon',
    match: /\bfailed\b.*\b(log\s*-?\s*on|logon|login|sign\s*-?\s*in)\b|\bfailed\s+log/i,
    build: () => ({ eventTypes: ['logon.failure'] }),
    explain: 'failed logon attempts',
  },
  {
    id: 'network-connect',
    match: /\b(connected|connection|connect|network|outbound|c2|callback)\b/i,
    build: () => ({ eventTypes: ['network.connect'] }),
    explain: 'outbound network connections',
  },
  {
    id: 'deleted',
    match: /\b(deleted?|removed?|wiped?)\b/i,
    build: () => ({ eventTypes: ['file.delete'] }),
    explain: 'file deletions',
  },
  {
    id: 'wrote-created',
    match: /\b(wrote|written|created?|dropped?)\b/i,
    build: () => ({ eventTypes: ['file.write'] }),
    explain: 'files created or modified',
  },

  // --------------------------------------------------------------- tools --
  {
    id: 'powershell',
    match: /\bpowershell|pwsh\b/i,
    build: () => ({
      eventTypes: ['process.start'],
      where: [{ field: 'process.name', op: 'eq', value: 'powershell.exe' }],
    }),
    explain: 'PowerShell process starts',
  },
  {
    id: 'encoded-command',
    match: /\b(encoded|base64|-enc\b|obfuscated)\b/i,
    build: () => ({
      where: [{ field: 'process.command_line', op: 'contains', value: '-enc' }],
    }),
    explain: 'a command line containing an encoded payload',
  },
  {
    id: 'cmd-shell',
    match: /\b(cmd|command\s*prompt|cmd\.exe)\b/i,
    build: () => ({
      eventTypes: ['process.start'],
      where: [{ field: 'process.name', op: 'eq', value: 'cmd.exe' }],
    }),
    explain: 'cmd.exe process starts',
  },
  {
    id: 'office-spawning',
    match: /\b(word|excel|office|outlook|macro)\b/i,
    build: () => ({
      eventTypes: ['process.start'],
      where: [{ field: 'process.parent.name', op: 'contains', value: 'winword' }],
    }),
    explain: 'programs launched by Word',
  },
  {
    id: 'script-host',
    match: /\b(wscript|cscript|mshta|rundll32|regsvr32)\b/i,
    build: () => ({
      eventTypes: ['process.start'],
      where: [{ field: 'process.name', op: 'contains', value: 'script' }],
    }),
    explain: 'script-host processes',
  },
  {
    id: 'lsass-credential',
    match: /\b(lsass|credential|password|hashdump|mimikatz)\b/i,
    build: () => ({
      where: [{ field: 'process.command_line', op: 'contains', value: 'lsass' }],
    }),
    explain: 'anything touching the credential store',
  },

  // ------------------------------------------------------------ severity --
  {
    id: 'critical-only',
    match: /\bcritical\b/i,
    build: () => ({ severity: ['critical'] }),
    explain: 'critical severity only',
  },
  {
    id: 'high-and-above',
    match: /\b(high|severe|serious)\b/i,
    build: () => ({ severity: ['critical', 'high'] }),
    explain: 'high or critical severity',
  },

  // -------------------------------------------------------------- output --
  {
    id: 'per-host',
    match: /\b(which|how\s+many|count)\b.*\b(machines?|hosts?|computers?|endpoints?|devices?)\b|\bper\s+(machine|host|device|endpoint)\b|\bby\s+(machine|host|device|endpoint)\b/i,
    build: () => ({ groupBy: 'host.hostname' }),
    explain: 'counted per endpoint',
  },
  {
    id: 'per-process',
    match: /\bper\s+process\b|\bby\s+process\b|\bwhich\s+process\b/i,
    build: () => ({ groupBy: 'process.name' }),
    explain: 'counted per process',
  },
  {
    id: 'per-user',
    match: /\bhow\s+many\s+users?\b|\bper\s+user\b|\bby\s+user\b|\bwhich\s+users?\b/i,
    build: () => ({ groupBy: 'user.name' }),
    explain: 'counted per user',
  },
];

/** Words that carry no constraint; used to decide whether the question landed. */
const NOISE = new Set((
  'did any was were has have where what when which how many all the a an is are '
  + 'machine machines host hosts computer computers endpoint endpoints device devices '
  + 'in on from to of for and or with during that this there our we they it '
  + 'files file process processes program programs anything something suspicious '
  + 'please show find list'
).split(/\s+/));

const DEFAULT_HOURS = 168; // one week, matching the hunt API default

/**
 * Translate a question into a hunt spec.
 *
 * @param {string} question
 * @returns {{spec: object, matched: Array<{id:string,explain:string}>, understood: boolean, note: string|null}}
 */
export function translateQuestion(question) {
  const text = String(question ?? '').trim();
  if (text.length < 3) {
    return { spec: { sinceHours: DEFAULT_HOURS, limit: 500 }, matched: [], understood: false, note: 'Ask a question about activity across your endpoints.' };
  }

  const matched = [];
  let eventTypes = null;
  let severity = null;
  let groupBy = null;
  let sinceHours = null;
  const where = [];
  const seenFields = new Set();

  for (const rule of RULES) {
    if (!rule.match.test(text)) continue;

    // A rule that only refines output (grouping, severity) must not be
    // suppressed by an event-type rule that matched earlier.
    const partial = rule.build();

    if (partial.eventTypes) {
      // The first event-type rule wins: "ran" + "connected" in one sentence
      // would otherwise produce an impossible AND of two event types.
      if (!eventTypes) eventTypes = partial.eventTypes;
      else continue;
    }
    if (partial.severity) {
      if (!severity) severity = partial.severity;
      else continue;
    }
    if (partial.groupBy) {
      if (!groupBy) groupBy = partial.groupBy;
      else continue;
    }
    if (partial.sinceHours) {
      if (!sinceHours) sinceHours = partial.sinceHours;
      else continue;
    }
    if (partial.where) {
      // Two conditions on the same field are almost always a parse mistake
      // ("Downloads" and "Temp" in one sentence) — keep the first.
      const fresh = partial.where.filter((w) => !seenFields.has(w.field));
      if (fresh.length === 0) continue;
      for (const condition of fresh) {
        seenFields.add(condition.field);
        where.push(condition);
      }
    }

    matched.push({ id: rule.id, explain: rule.explain });
  }

  const understood = matched.length > 0 || hasMeaningfulWords(text);

  const spec = {
    sinceHours: sinceHours ?? DEFAULT_HOURS,
    limit: 500,
  };
  if (eventTypes) spec.eventTypes = eventTypes;
  if (severity) spec.severity = severity;
  if (groupBy) spec.groupBy = groupBy;
  if (where.length) spec.where = where;

  // A question with no recognisable constraint would scan a week of every
  // event and return noise. Say so rather than pretending it understood.
  if (matched.length === 0) {
    return {
      spec,
      matched: [],
      understood: false,
      note: 'No specific constraint was recognised, so this would scan all events for a week. Add what to look for, for example "processes from Downloads" or "failed logons per host".',
    };
  }

  return {
    spec,
    matched,
    understood,
    note: understood ? null : 'Asked without a recognisable subject; the constraints below are what could be inferred.',
  };
}

/** True when the question contains a word that is not filler. */
function hasMeaningfulWords(text) {
  const words = text.toLowerCase().match(/[a-z0-9]{3,}/g) ?? [];
  return words.some((word) => !NOISE.has(word));
}

/**
 * Turn a hunt result into a one-paragraph answer a manager can act on.
 * Deliberately plain: the number, what it means, and the next step.
 */
export function summariseResult(spec, result) {
  // The route hands over its own response: { mode, results, count? }.
  const rows = result?.results ?? (Array.isArray(result) ? result : []);
  const mode = result?.mode;

  if (rows.length === 0) {
    return 'No matching activity. Nothing in this fleet did that in the selected window.';
  }

  if (mode === 'aggregate') {
    const top = [...rows].sort((a, b) => b.count - a.count).slice(0, 3);
    const biggest = top[0];
    const unit = spec?.groupBy === 'host.hostname' ? 'endpoint'
      : spec?.groupBy === 'user.name' ? 'account'
        : spec?.groupBy === 'event_type' ? 'event type'
          : spec?.groupBy === 'process.name' ? 'process'
            : 'value';
    // "3 distinct endpoints matched" plus the leader is the sentence an analyst
    // would say out loud. Earlier this reported the leader's count as the total.
    const others = top.length > 1 ? ` Also: ${top.slice(1).map((r) => `${r.bucket} (${r.count})`).join(', ')}.` : '';
    return `${rows.length} distinct ${unit}${rows.length === 1 ? '' : 's'} matched. ${biggest.bucket} was busiest with ${biggest.count} event${biggest.count === 1 ? '' : 's'}.${others}`;
  }

  const hosts = new Set(rows.map((r) => r.hostname).filter(Boolean));
  return `${rows.length} matching event${rows.length === 1 ? '' : 's'} across ${hosts.size} endpoint${hosts.size === 1 ? '' : 's'}.`;
}
