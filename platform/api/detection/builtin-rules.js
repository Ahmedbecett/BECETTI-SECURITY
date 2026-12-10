/**
 * Built-in detection rule catalog.
 *
 * Every rule is a declarative condition tree evaluated against normalized
 * telemetry by ./engine.js. Rules are grouped by tactic-like category and are
 * written the way a detection engineer would write them: a precise condition,
 * a documented false-positive profile, and explicit MITRE mapping.
 *
 * Design rules for this catalog:
 *  - No rule depends on a field the agent does not actually send.
 *  - Severity reflects potential impact, not confidence (confidence is what an
 *    analyst adds; the platform stays honest about it).
 *  - Correlation rules (e.g. 5 failed logons in 2 minutes) declare their window
 *    explicitly and are evaluated statefully by the engine.
 *  - Suppression keys stop alert floods from a single noisy host.
 */

/** @typedef {import('./engine.js').Rule} Rule */

const rule = (r) => Object.freeze(r);

/**
 * Path-pattern helpers.
 *
 * Windows paths are full of backslashes, and writing them inside regex string
 * literals is a notorious source of over-escaping bugs (one wrong level turns a
 * rule into one that can never match). These helpers take plain path segments
 * and produce a correct regex, so rule authors never write a backslash literal
 * by hand.
 *
 *   winPath(['temp'])            -> matches "...\temp\..."
 *   winKey(['currentversion','run']) -> matches "...\currentversion\run..."
 */
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export function winPath(segments, { trailing = true, leading = true } = {}) {
  const body = segments.map(escapeRe).join('\\\\');
  return `${leading ? '\\\\' : ''}${body}${trailing ? '\\\\' : ''}`;
}
export function winKey(segments, { trailing = false } = {}) {
  return winPath(segments, { trailing, leading: true });
}

export const BUILTIN_RULES = [
  // ───────────────────────────────────────────────────────────── Execution ──
  rule({
    id: 'becetti.exec.001',
    name: 'Encoded PowerShell Command',
    description:
      'PowerShell started with -EncodedCommand/-enc or a base64 blob in the command line. ' +
      'The most common execution primitive for delivery-stage payloads.',
    severity: 'high',
    category: 'execution',
    techniques: ['T1059.001', 'T1027'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'regex', value: `${winPath(['powershell'], {trailing:true})}(_ise)?${winPath(['powershell.exe'], {trailing:false}).slice(1)}|^powershell(_ise)?\\.exe$` },
        {
          any: [
            { field: 'process.command_line', op: 'regex', value: '\\s-(e|enc|enco|encod|encodedcommand)\\s+[A-Za-z0-9+/=]{20,}' },
            { field: 'process.command_line', op: 'regex', value: 'frombase64string' },
          ],
        },
      ],
    },
    falsePositives: ['Some management scripts legitimately use -EncodedCommand; baseline per host.'],
    references: ['https://attack.mitre.org/techniques/T1059/001/'],
    tags: ['powershell', 'execution'],
    suppression: { seconds: 300, key: 'process.parent.name' },
  }),
  rule({
    id: 'becetti.exec.002',
    name: 'PowerShell Download Cradle',
    description: 'PowerShell invoking web download primitives (IWR, DownloadString, bitstransfer) to execute or stage a payload.',
    severity: 'critical',
    category: 'execution',
    techniques: ['T1059.001', 'T1105'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'regex', value: `${winPath(['powershell'], {trailing:true})}(_ise)?${winPath(['powershell.exe'], {trailing:false}).slice(1)}|^powershell(_ise)?\\.exe$` },
        {
          any: [
            { field: 'process.command_line', op: 'regex', value: '(invoke-webrequest|iwr\\s|downloadstring|downloadfile|net\\.webclient|bitstransfer)' },
            { field: 'process.command_line', op: 'regex', value: '(http|https)://[^\s"]+' },
          ],
        },
      ],
    },
    falsePositives: ['Package managers and provisioning scripts.'],
    references: ['https://attack.mitre.org/techniques/T1105/'],
    tags: ['powershell', 'download'],
  }),
  rule({
    id: 'becetti.exec.003',
    name: 'Office Application Spawning a Shell',
    description: 'A document application (Word/Excel/PowerPoint/Outlook) spawned cmd, PowerShell or wscript — a classic macro or exploit chain.',
    severity: 'critical',
    category: 'execution',
    techniques: ['T1203', 'T1204.002', 'T1059'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.parent.name', op: 'regex', value: '(winword|excel|powerpnt|outlook|msaccess)\\.exe$' },
        {
          any: [
            { field: 'process.name', op: 'in', value: ['cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe'] },
            { field: 'process.name', op: 'endsWith', value: '.scr' },
          ],
        },
      ],
    },
    falsePositives: ['Add-ins that shell out to internal tooling (rare; allowlist explicitly).'],
    references: ['https://attack.mitre.org/techniques/T1204/002/'],
    tags: ['office', 'macro'],
  }),
  rule({
    id: 'becetti.exec.004',
    name: 'Shell Executed From Temp or Download Directory',
    description: 'A shell was launched from %TEMP%, Downloads or a user-writable path — common in user-executed malware delivery.',
    severity: 'medium',
    category: 'execution',
    techniques: ['T1204.002', 'T1036.005'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'regex', value: '(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\\.exe$' },
        {
          any: [
            { field: 'process.image', op: 'regex', value: '(\\temp\\|\\tmp\\|\\downloads\\|\\\\appdata\\\\local\\temp\\\\)' },
          ],
        },
      ],
    },
    falsePositives: ['Installers that unpack helpers into temp.'],
    tags: ['delivery'],
    suppression: { seconds: 600, key: 'process.image' },
  }),
  rule({
    id: 'becetti.exec.005',
    name: 'WMIC Process Creation',
    description: 'WMI used to create a process — frequently abused for lateral execution and defence evasion.',
    severity: 'medium',
    category: 'execution',
    techniques: ['T1047'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'in', value: ['wmic.exe', 'wmiprvse.exe'] },
        { field: 'process.command_line', op: 'regex', value: '(process\\s+call\\s+create|call\\s+create)' },
      ],
    },
    falsePositives: ['Legacy management scripts.'],
    tags: ['wmi'],
  }),
  rule({
    id: 'becetti.exec.006',
    name: 'Mshta Remote Payload',
    description: 'mshta.exe opening a remote HTA/URL instead of a local file.',
    severity: 'high',
    category: 'execution',
    techniques: ['T1218.005', 'T1105'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'eq', value: 'mshta.exe' },
        { field: 'process.command_line', op: 'regex', value: '(https?|ftp)://' },
      ],
    },
    falsePositives: ['Internal legacy HTA apps — allowlist by URL.'],
    tags: ['lolbin'],
  }),
  rule({
    id: 'becetti.exec.007',
    name: 'Regsvr32 Squiblydoo',
    description: 'regsvr32 /i: scriptlet execution (Squiblydoo) — signed binary proxy execution.',
    severity: 'high',
    category: 'execution',
    techniques: ['T1218.010'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'eq', value: 'regsvr32.exe' },
        { field: 'process.command_line', op: 'regex', value: '(scrobj\\.dll|/i:|/u\\s+/s)' },
      ],
    },
    falsePositives: ['Rare legacy COM registration scripts.'],
    tags: ['lolbin'],
  }),
  rule({
    id: 'becetti.exec.008',
    name: 'Certutil Download or Decode',
    description: 'certutil used to fetch a URL or decode a base64 payload — LOLBin staging.',
    severity: 'high',
    category: 'execution',
    techniques: ['T1140', 'T1105'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'eq', value: 'certutil.exe' },
        { field: 'process.command_line', op: 'regex', value: '(-urlcache|-decode|-decodehex|-f\\s+https?)' },
      ],
    },
    falsePositives: ['Certificate operations in IT provisioning scripts (baseline them).'],
    tags: ['lolbin'],
  }),
  rule({
    id: 'becetti.exec.009',
    name: 'BITS Transfer Job Abuse',
    description: 'bitsadmin/Start-BitsTransfer used to pull a remote file — stealthy delivery channel.',
    severity: 'medium',
    category: 'execution',
    techniques: ['T1105', 'T1197'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'in', value: ['bitsadmin.exe', 'powershell.exe', 'pwsh.exe'] },
        { field: 'process.command_line', op: 'regex', value: '(bitsadmin|start-bitstransfer|/transfer)' },
        { field: 'process.command_line', op: 'regex', value: 'https?://' },
      ],
    },
    falsePositives: ['Software deployment tooling that uses BITS.'],
    tags: ['lolbin', 'download'],
  }),
  rule({
    id: 'becetti.exec.010',
    name: 'Unix Reverse Shell Pattern',
    description: 'A shell one-liner that opens an outbound connection with a TTY (bash -i >& /dev/tcp, nc -e, python pty).',
    severity: 'critical',
    category: 'execution',
    techniques: ['T1059.004', 'T1071'],
    platforms: ['linux', 'macos'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        {
          any: [
            { field: 'process.parent.name', op: 'in', value: ['bash', 'sh', 'zsh', 'dash', 'python3', 'python', 'perl', 'nc', 'ncat', 'php-fpm', 'httpd', 'nginx', 'java', 'node'] },
            { field: 'process.parent.name', op: 'exists', value: false },
          ],
        },
        {
          any: [
            { field: 'process.command_line', op: 'regex', value: '(/dev/tcp/|nc\\s+(-e|--exec)|ncat\\s+(-e|--exec)|bash\\s+-i)' },
            { field: 'process.command_line', op: 'regex', value: '(pty\\.spawn|socket\\.socket|os\\.dup2)' },
          ],
        },
      ],
    },
    falsePositives: ['Penetration-test tooling on authorized hosts.'],
    tags: ['unix', 'reverse-shell'],
  }),

  // ──────────────────────────────────────────────────────────── Persistence ──
  rule({
    id: 'becetti.persist.001',
    name: 'Run Key Persistence',
    description: 'A value was written under a Run/RunOnce autorun key — the most common userland persistence.',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1547.001'],
    platforms: ['windows'],
    eventTypes: ['registry.set'],
    condition: {
      all: [
        {
          field: 'registry.key',
          op: 'regex',
          value: '(\\currentversion\\run(once)?(ex)?\\|\\currentversion\\policies\\explorer\\run\\|\\winlogon\\shell$|\\winlogon\\userinit$)',
        },
        { field: 'registry.value', op: 'ne', value: '' },
      ],
    },
    falsePositives: ['Legitimate auto-start applications; correlate with signer and path.'],
    tags: ['autorun'],
  }),
  rule({
    id: 'becetti.persist.002',
    name: 'Autorun Points at Temp or User-Writable Path',
    description: 'A Run key value references a binary in temp, appdata or a download folder — strong persistence signal.',
    severity: 'critical',
    category: 'persistence',
    techniques: ['T1547.001', 'T1036.005'],
    platforms: ['windows'],
    eventTypes: ['registry.set'],
    condition: {
      all: [
        { field: 'registry.key', op: 'regex', value: `${winPath(['currentversion'])}r(un(once)?(ex)?)?` },
        { field: 'registry.value_data', op: 'regex', value: `(${winPath(['temp'])}|${winPath(['tmp'])}|${winPath(['appdata'])}|${winPath(['downloads'])}|${winPath(['programdata'])})` },
        { field: 'registry.value_data', op: 'endsWith', value: '.exe' },
      ],
    },
    falsePositives: ['Some installers self-register from appdata; baseline.'],
    tags: ['autorun', 'delivery'],
  }),
  rule({
    id: 'becetti.persist.003',
    name: 'Scheduled Task Created With Suspicious Action',
    description: 'A scheduled task was created whose action executes a shell or a temp-dir binary.',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1053.005'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'service.install'],
    condition: {
      all: [
        { field: 'process.name', op: 'eq', value: 'schtasks.exe' },
        { field: 'process.command_line', op: 'regex', value: '(/?create|/create|create\\s+/tn)' },
            { field: 'process.command_line', op: 'regex', value: winPath(['temp']) },
      ],
    },
    falsePositives: ['Software deployment tasks.'],
    tags: ['scheduled-task'],
  }),
  rule({
    id: 'becetti.persist.004',
    name: 'New Service Binary in User-Writable Path',
    description: 'A Windows service was installed pointing at a binary in temp/appdata — service-hijack persistence.',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1543.003'],
    platforms: ['windows'],
    eventTypes: ['service.install', 'registry.set'],
    condition: {
      all: [
        { field: 'service.image_path', op: 'regex', value: '(\\temp\\|\\tmp\\|\\\\appdata\\|\\downloads\\\\)' },
        { field: 'service.name', op: 'exists', value: true },
      ],
    },
    falsePositives: ['Legacy vendors that install per-user services from appdata.'],
    tags: ['service'],
  }),
  rule({
    id: 'becetti.persist.005',
    name: 'Winlogon Helper Hijack',
    description: 'Winlogon Shell/Userinit was modified — a high-confidence persistence technique.',
    severity: 'critical',
    category: 'persistence',
    techniques: ['T1547.004'],
    platforms: ['windows'],
    eventTypes: ['registry.set'],
    condition: {
      all: [
        { field: 'registry.key', op: 'regex', value: '\\winlogon$' },
        { field: 'registry.value', op: 'in', value: ['Shell', 'Userinit', 'Taskman', 'VmApplet'] },
        { field: 'registry.value_data', op: 'notIn', value: ['explorer.exe', 'C:\\Windows\\system32\\userinit.exe,', 'explorer.exe,', ''] },
      ],
    },
    falsePositives: ['Corporate logon scripts replacing the shell (allowlist by value hash).'],
    tags: ['winlogon'],
  }),
  rule({
    id: 'becetti.persist.006',
    name: 'IFEO Debugger Injection',
    description: 'Image File Execution Options gained a Debugger value — execution redirection or a security tool kill.',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1546.012'],
    platforms: ['windows'],
    eventTypes: ['registry.set'],
    condition: {
      all: [
        { field: 'registry.key', op: 'regex', value: 'image file execution options' },
        { field: 'registry.value', op: 'eq', value: 'Debugger' },
      ],
    },
    falsePositives: ['One-off debugger attachments by developers.'],
    tags: ['ifeo'],
  }),
  rule({
    id: 'becetti.persist.007',
    name: 'AppInit_DLLs Load',
    description: 'AppInit_DLLs was set to load a user-writable DLL into every user process.',
    severity: 'critical',
    category: 'persistence',
    techniques: ['T1546.010'],
    platforms: ['windows'],
    eventTypes: ['registry.set', 'dll.load'],
    condition: {
      all: [
        { field: 'registry.key', op: 'regex', value: 'windows\\currentversion\\windows$' },
        { field: 'registry.value', op: 'eq', value: 'AppInit_DLLs' },
        { field: 'registry.value_data', op: 'ne', value: '' },
      ],
    },
    falsePositives: ['None known outside malware and extreme legacy shims.'],
    tags: ['appinit'],
  }),
  rule({
    id: 'becetti.persist.008',
    name: 'SSH Authorized Keys Modified',
    description: 'A key was appended to a user authorized_keys file (Unix persistence).',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1098.004'],
    platforms: ['linux', 'macos'],
    eventTypes: ['file.modify', 'file.create'],
    condition: {
      all: [
        { field: 'file.path', op: 'regex', value: '(/|\\\\)\.ssh(\\\\|/)authorized_keys$' },
        { field: 'file.direction', op: 'in', value: ['write', 'append', 'create'] },
      ],
    },
    falsePositives: ['Configuration management (Ansible) writing keys — baseline by process.'],
    tags: ['unix', 'ssh'],
  }),
  rule({
    id: 'becetti.persist.009',
    name: 'Cron Job With Shell or Temp Path',
    description: 'A crontab entry was created that runs a shell from temp — common Linux persistence.',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1053.003'],
    platforms: ['linux', 'macos'],
    eventTypes: ['file.modify', 'process.start'],
    condition: {
      any: [
        { all: [
            { field: 'file.path', op: 'regex', value: '\\/etc\\/cron|\\/var\\/spool\\/cron|crontab' },
            { field: 'file.content_snippet', op: 'regex', value: '(\(/tmp/\|/dev/shm/|curl\s|wget\s|base64))' },
          ] },
        { all: [
            { field: 'process.name', op: 'eq', value: 'crontab' },
            { field: 'process.command_line', op: 'regex', value: '(\/tmp\/|\/dev\/shm/)' },
          ] },
      ],
    },
    falsePositives: ['Legitimate cron deployments referencing temp during builds.'],
    tags: ['unix', 'cron'],
  }),
  rule({
    id: 'becetti.persist.010',
    name: 'Startup Folder File Drop',
    description: 'An executable or script landed in a Startup folder for the current or all users.',
    severity: 'high',
    category: 'persistence',
    techniques: ['T1547.001'],
    platforms: ['windows'],
    eventTypes: ['file.create'],
    condition: {
      all: [
        { field: 'file.path', op: 'regex', value: `${winPath(['start menu'])}[^]*${winPath(['programs'])}[^]*${winPath(['startup'])}` },
        { field: 'file.extension', op: 'in', value: ['.exe', '.lnk', '.bat', '.cmd', '.vbs', '.js', '.ps1', '.scr'] },
      ],
    },
    falsePositives: ['Approved startup shortcuts.'],
    tags: ['startup'],
  }),

  // ──────────────────────────────────────────────── Defense evasion ──
  rule({
    id: 'becetti.evasion.001',
    name: 'Security Tool Tampering',
    description: 'An attempt to stop, disable or reconfigure Defender or the BECETTI agent was observed.',
    severity: 'critical',
    category: 'defense-evasion',
    techniques: ['T1562.001'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'registry.set', 'service.stop'],
    condition: {
      any: [
        { all: [
            { field: 'process.name', op: 'in', value: ['sc.exe', 'net.exe', 'net1.exe', 'powershell.exe', 'pwsh.exe', 'taskkill.exe'] },
            { field: 'process.command_line', op: 'regex', value: '(windefend|winmgmt\\b.*stop|stop-service.*win|set-mppreference|mpcmdrun.*-removedefinitions|begitti|becetti)' },
          ] },
        { all: [
            { field: 'registry.key', op: 'regex', value: '(\\windows defender\\|\\\\policies\\\\microsoft\\windows defender)' },
            { field: 'registry.value', op: 'in', value: ['DisableAntiSpyware', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring'] },
            { field: 'registry.value_data', op: 'in', value: ['1', 'dword:00000001'] },
          ] },
      ],
    },
    falsePositives: ['Authorized AV migration projects (would be allowlisted ahead of time).'],
    tags: ['tamper', 'defender'],
    suppression: { seconds: 900, key: 'device.id' },
  }),
  rule({
    id: 'becetti.evasion.002',
    name: 'Firewall Disabled via Netsh',
    description: 'The Windows firewall profile state was turned off from the command line.',
    severity: 'critical',
    category: 'defense-evasion',
    techniques: ['T1562.004'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'registry.set'],
    condition: {
      any: [
        { all: [
            { field: 'process.name', op: 'in', value: ['netsh.exe', 'powershell.exe', 'pwsh.exe'] },
            { field: 'process.command_line', op: 'regex', value: '(advfirewall.*(state\\s+off|disable)|set-netfirewallprofile.*enabled\\s+false)' },
          ] },
        { all: [
            { field: 'registry.key', op: 'regex', value: '\\firewallpolicy\\standardprofile$' },
            { field: 'registry.value', op: 'eq', value: 'EnableFirewall' },
            { field: 'registry.value_data', op: 'in', value: ['0', 'dword:00000000'] },
          ] },
      ],
    },
    falsePositives: ['Network troubleshooting runbooks that re-enable immediately; verify with a follow-up event.'],
    tags: ['firewall'],
  }),
  rule({
    id: 'becetti.evasion.003',
    name: 'Event Log Cleared',
    description: 'wevtutil or Clear-EventLog wiped a Windows event log — anti-forensics.',
    severity: 'high',
    category: 'defense-evasion',
    techniques: ['T1070.001'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'log.clear'],
    condition: {
      any: [
        { all: [
            { field: 'process.name', op: 'in', value: ['wevtutil.exe', 'powershell.exe', 'pwsh.exe'] },
            { field: 'process.command_line', op: 'regex', value: '(wevtutil(\\.exe)?\\s+cl\\b|clear-eventlog)' },
          ] },
        { field: 'event_type', op: 'eq', value: 'log.clear' },
      ],
    },
    falsePositives: ['Approved log maintenance windows.'],
    tags: ['anti-forensics'],
  }),
  rule({
    id: 'becetti.evasion.004',
    name: 'Shadow Copies Deleted',
    description: 'vssadmin/wmic deleted volume shadow copies — hallmark ransomware preparation.',
    severity: 'critical',
    category: 'defense-evasion',
    techniques: ['T1490'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'in', value: ['vssadmin.exe', 'wmic.exe', 'powershell.exe', 'pwsh.exe', 'wbadmin.exe'] },
        {
          any: [
            { field: 'process.command_line', op: 'regex', value: 'delete\\s+shadows' },
            { field: 'process.command_line', op: 'regex', value: '(shadowcopy\\s+delete|wbadmin\\s+delete\\s+catalog)' },
          ],
        },
      ],
    },
    falsePositives: ['Storage maintenance — verify change ticket.'],
    tags: ['ransomware-prep'],
  }),
  rule({
    id: 'becetti.evasion.005',
    name: 'AMSI or ETW Patching Indicators',
    description: 'Command line contains AMSI/ETW patching artefacts used to blind script logging.',
    severity: 'critical',
    category: 'defense-evasion',
    techniques: ['T1562.006', 'T1027'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'script.block'],
    condition: {
      any: [
        { field: 'process.command_line', op: 'regex', value: '(amsiutils|amsiinitfailed|amsi\\s*=\\s*null|amsiScanBuffer|amsiContext)' },
        { field: 'process.command_line', op: 'regex', value: '(etweventwrite|etwpatch|nttraceevent)' },
      ],
    },
    falsePositives: ['Security research tooling.'],
    tags: ['amsi', 'etw'],
  }),
  rule({
    id: 'becetti.evasion.006',
    name: 'Masquerading as System Binary',
    description: 'A process launched from a non-system path while using a protected system binary name (svchost/lsass/services).',
    severity: 'high',
    category: 'defense-evasion',
    techniques: ['T1036.005'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'in', value: ['svchost.exe', 'lsass.exe', 'services.exe', 'winlogon.exe', 'csrss.exe'] },
        { field: 'process.image', op: 'startsWith', value: 'C:\\Windows\\', negate: true },
      ],
    },
    falsePositives: ['None — genuine system binaries run from System32 (or WinSxS with the same name).'],
    tags: ['masquerade'],
  }),
  rule({
    id: 'becetti.evasion.007',
    name: 'Defender Exclusions Added',
    description: 'A path/process exclusion was added to Defender — typical before a payload drop.',
    severity: 'high',
    category: 'defense-evasion',
    techniques: ['T1562.001'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'registry.set'],
    condition: {
      any: [
        { all: [
            { field: 'process.name', op: 'in', value: ['powershell.exe', 'pwsh.exe', 'cmd.exe'] },
            { field: 'process.command_line', op: 'regex', value: '(add-mppreference.*exclusion|set-mppreference.*exclusion)' },
          ] },
        { all: [
            { field: 'registry.key', op: 'regex', value: '(\\windows defender\\\\exclusions\\\\)' },
            { field: 'registry.value', op: 'exists', value: true },
          ] },
      ],
    },
    falsePositives: ['Admin exclusion management — correlate with change tickets.'],
    tags: ['defender', 'exclusion'],
  }),

  // ────────────────────────────────────────────── Credential access ──
  rule({
    id: 'becetti.cred.001',
    name: 'LSASS Memory Access',
    description: 'A non-allowlisted process opened LSASS with read rights — credential dumping (Mimikatz, comsvcs).',
    severity: 'critical',
    category: 'credential-access',
    techniques: ['T1003.001'],
    platforms: ['windows'],
    eventTypes: ['process.access', 'api.call'],
    condition: {
      all: [
        { field: 'process.target.name', op: 'eq', value: 'lsass.exe' },
        { field: 'process.name', op: 'notIn', value: ['MsMpEng.exe', 'csrss.exe', 'services.exe', 'svchost.exe', 'lsass.exe'] },
        { field: 'process.granted_access', op: 'regex', value: '(0x1010|0x1410|0x1438|0x143a|read)' },
      ],
    },
    falsePositives: ['EDR/AV products (allowlist by signer) and some backup agents.'],
    tags: ['lsass', 'credential-dump'],
  }),
  rule({
    id: 'becetti.cred.002',
    name: 'Browser Credential Store Access',
    description: 'A process accessed the Chrome/Edge/Firefox credential databases — infostealer behaviour.',
    severity: 'high',
    category: 'credential-access',
    techniques: ['T1555.003'],
    platforms: ['windows', 'macos'],
    eventTypes: ['file.read', 'process.start'],
    condition: {
      all: [
        { field: 'file.path', op: 'regex', value: '(login data|logins\\.json|cookies\\.sqlite|web data|local state)$' },
        { field: 'process.name', op: 'notIn', value: ['chrome.exe', 'msedge.exe', 'brave.exe', 'firefox.exe', 'opera.exe', 'vivaldi.exe'] },
      ],
    },
    falsePositives: ['Password managers that import browser data with user consent.'],
    tags: ['infostealer'],
  }),
  rule({
    id: 'becetti.cred.003',
    name: 'SAM or NTDS Hive Access',
    description: 'The SAM registry hive or an NTDS.dit database was read or copied.',
    severity: 'critical',
    category: 'credential-access',
    techniques: ['T1003.002', 'T1003.003'],
    platforms: ['windows'],
    eventTypes: ['file.read', 'file.create', 'process.start'],
    condition: {
      any: [
        { field: 'file.path', op: 'regex', value: '(\\\\config\\sam$|\\ntds\\ntds\\.dit$)' },
        { field: 'process.command_line', op: 'regex', value: '(reg\\s+save\\s+hklm\\sam|reg\\s+save\\s+hklm\\security|ntdsutil)' },
      ],
    },
    falsePositives: ['Domain controllers doing legitimate backup.'],
    tags: ['sam', 'ntds'],
  }),
  rule({
    id: 'becetti.cred.004',
    name: 'Brute Force Logon Burst',
    description: 'Repeated failed logons for the same account from the same device inside a short window — password spraying or brute force.',
    severity: 'high',
    category: 'credential-access',
    techniques: ['T1110'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['auth.failed', 'auth.failure'],
    correlation: { windowSeconds: 120, threshold: 5, groupBy: 'auth.user' },
    condition: { field: 'auth.result', op: 'in', value: ['failure', 'failed', 'denied'] },
    falsePositives: ['Users mistyping after a password change; check subsequent success.'],
    tags: ['bruteforce'],
  }),
  rule({
    id: 'becetti.cred.005',
    name: 'Password Dumped to Command Line',
    description: 'A command line carries an inline credential (user:pass / -p / --password) — leaked in process telemetry.',
    severity: 'medium',
    category: 'credential-access',
    techniques: ['T1552.001'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.command_line', op: 'regex', value: '(--password|--passwd|-p\\s+\\S+|password=)' },
        { field: 'process.command_line', op: 'regex', value: '[A-Za-z0-9!@#$%^&*_+]{8,}' },
      ],
    },
    falsePositives: ['Legitimate CLI tooling with an explicit flag; still worth remediating.'],
    tags: ['hygiene'],
  }),

  // ─────────────────────────────────────────────────── Network / C2 ──
  rule({
    id: 'becetti.net.001',
    name: 'Beaconing to Rare External Host',
    description: 'A process made repeated connections to the same external IP/host at a regular cadence — C2 beacon profile.',
    severity: 'high',
    category: 'command-and-control',
    techniques: ['T1071.001'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['network.connect'],
    correlation: { windowSeconds: 600, threshold: 8, groupBy: 'network.destination.ip' },
    condition: { field: 'network.destination.is_external', op: 'eq', value: true },
    falsePositives: ['Telemetry SDKs and update checkers — baseline by process + destination.'],
    tags: ['c2', 'beacon'],
  }),
  rule({
    id: 'becetti.net.002',
    name: 'Connection to Tor Exit or Known Malicious IP',
    description: 'An outbound connection hit a threat-intel indicator (Tor exit, malware C2, abuse-listed IP).',
    severity: 'critical',
    category: 'command-and-control',
    techniques: ['T1090.003', 'T1071'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['network.connect', 'dns.query'],
    condition: { field: 'network.destination.threat.intel_match', op: 'eq', value: true },
    falsePositives: ['Rare IPS signatures; require corroboration before containment.'],
    tags: ['intel', 'tor'],
  }),
  rule({
    id: 'becetti.net.003',
    name: 'DNS Tunneling Indicators',
    description: 'High-volume TXT or long-label DNS queries to a single parent domain — classic exfil/C2 over DNS.',
    severity: 'high',
    category: 'command-and-control',
    techniques: ['T1071.004', 'T1048'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['dns.query'],
    correlation: { windowSeconds: 300, threshold: 30, groupBy: 'dns.parent_domain' },
    condition: {
      any: [
        { field: 'dns.query_type', op: 'eq', value: 'TXT' },
        { field: 'dns.label_max_length', op: 'gte', value: 40 },
      ],
    },
    falsePositives: ['Some CDNs and telemetry providers; compare entropy and destination reputation.'],
    tags: ['dns', 'exfil'],
  }),
  rule({
    id: 'becetti.net.004',
    name: 'Large Outbound Transfer to Rare Destination',
    description: 'A single upload (>25 MB) to an external destination never seen for this tenant — exfiltration signal.',
    severity: 'high',
    category: 'exfiltration',
    techniques: ['T1041', 'T1567'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['network.close'],
    condition: {
      all: [
        { field: 'network.bytes_out', op: 'gte', value: 26214400 },
        { field: 'network.destination.is_external', op: 'eq', value: true },
      ],
    },
    falsePositives: ['Legitimate backups to cloud storage — baseline destinations.'],
    tags: ['exfil'],
  }),
  rule({
    id: 'becetti.net.005',
    name: 'SMB / RDP Lateral Movement Fan-Out',
    description: 'A device initiated SMB (445) or RDP (3389) connections to five or more peers within ten minutes — lateral spread.',
    severity: 'high',
    category: 'lateral-movement',
    techniques: ['T1021.001', 'T1021.002'],
    platforms: ['windows'],
    eventTypes: ['network.connect'],
    correlation: { windowSeconds: 600, threshold: 5, distinctBy: 'network.destination.ip' },
    condition: { field: 'network.destination.port', op: 'in', value: [445, 3389, 135, 5985, 5986] },
    falsePositives: ['Management servers and vulnerability scanners — allowlist their source devices.'],
    tags: ['lateral'],
  }),
  rule({
    id: 'becetti.net.006',
    name: 'Newly Registered Domain Contacted',
    description: 'A DNS query resolved a domain registered less than 14 days ago — strong phishing/malware signal.',
    severity: 'medium',
    category: 'command-and-control',
    techniques: ['T1587.001', 'T1566.002'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['dns.query'],
    condition: { field: 'dns.domain_age_days', op: 'lte', value: 14 },
    falsePositives: ['Corporate spin-offs and marketing domains registered internally.'],
    tags: ['nrd'],
  }),

  // ───────────────────────────────────────────────── Ransomware/Impact ──
  rule({
    id: 'becetti.impact.001',
    name: 'Ransomware Extension Rewrite Burst',
    description: 'Mass file modifications with high-entropy writes and common ransomware extensions in a short window.',
    severity: 'critical',
    category: 'impact',
    techniques: ['T1486'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['file.modify'],
    correlation: { windowSeconds: 60, threshold: 5, groupBy: 'process.name' },
    condition: {
      any: [
        { field: 'file.extension', op: 'in', value: ['.locked', '.enc', '.encrypted', '.crypt', '.crypto', '.locky', '.cerber', '.wncry', '.wnry', '.wcry', '.zzz', '.ransom', '.pay'] },
        { all: [
            { field: 'file.entropy', op: 'gte', value: 7.2 },
            { field: 'file.size_delta', op: 'lte', value: 4096 },
          ] },
      ],
    },
    falsePositives: ['Encryption products doing bulk re-encryption (verify change ticket).'],
    tags: ['ransomware'],
  }),
  rule({
    id: 'becetti.impact.002',
    name: 'Security Service Mass Stop',
    description: 'Five or more security-relevant services were stopped within a minute — ransomware pre-encryption step.',
    severity: 'critical',
    category: 'impact',
    techniques: ['T1489'],
    platforms: ['windows'],
    eventTypes: ['service.stop'],
    correlation: { windowSeconds: 60, threshold: 5, groupBy: 'device.id' },
    condition: { field: 'service.name', op: 'regex', value: '(defend|security|backup|sql|veeam|begitti|becetti|sophos|sentinel|carbon)' },
    falsePositives: ['Major upgrade windows that stop multiple services.'],
    tags: ['ransomware-prep'],
  }),
  rule({
    id: 'becetti.impact.003',
    name: 'Backup Destruction',
    description: 'Backup catalog/files were deleted or the backup service stopped — recovery inhibition.',
    severity: 'critical',
    category: 'impact',
    techniques: ['T1490', 'T1485'],
    platforms: ['windows', 'linux'],
    eventTypes: ['file.delete', 'process.start', 'service.stop'],
    condition: {
      any: [
        { field: 'file.path', op: 'regex', value: '(\\.bkf$|\\.vbk$|\\/backup\\/|\\backup\\\\)' },
        { field: 'process.command_line', op: 'regex', value: '(wbadmin\\s+delete|backup\\s+delete|rm\\s+-rf\\s+/backup)' },
      ],
    },
    falsePositives: ['Retention policies doing legitimate pruning.'],
    tags: ['ransomware-prep'],
  }),

  // ─────────────────────────────────────────────────────────── Discovery ──
  rule({
    id: 'becetti.disc.001',
    name: 'Recon Command Sequence',
    description: 'Three or more discovery commands (whoami, net user, systeminfo, ipconfig, tasklist) from the same parent within two minutes.',
    severity: 'low',
    category: 'discovery',
    techniques: ['T1057', 'T1016', 'T1082'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    correlation: { windowSeconds: 120, threshold: 3, groupBy: 'process.parent.name' },
    condition: { field: 'process.name', op: 'in', value: ['whoami.exe', 'net.exe', 'net1.exe', 'systeminfo.exe', 'ipconfig.exe', 'tasklist.exe', 'nltest.exe', 'arp.exe', 'route.exe', 'nslookup.exe', 'qwinsta.exe', 'query.exe'] },
    falsePositives: ['IT support sessions and login scripts — correlate with the parent process.'],
    tags: ['recon'],
  }),
  rule({
    id: 'becetti.disc.002',
    name: 'Account Enumeration',
    description: 'Domain/local account enumeration commands executed — pre-lateral-movement reconnaissance.',
    severity: 'medium',
    category: 'discovery',
    techniques: ['T1087.001', 'T1087.002'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'in', value: ['net.exe', 'net1.exe', 'nltest.exe', 'dsquery.exe', 'adfind.exe'] },
        { field: 'process.command_line', op: 'regex', value: '(\\s+(user|group|localgroup|accounts)\\s|\\s+/domain|dclist|trusteddomains)' },
      ],
    },
    falsePositives: ['Admin scripts; baseline.'],
    tags: ['recon'],
  }),

  // ──────────────────────────────────────────────────────── misc ──
  rule({
    id: 'becetti.lolbin.001',
    name: 'Rundll32 With Suspicious Arguments',
    description: 'rundll32 invoked an exported function from a temp-dir DLL or a remote/script payload.',
    severity: 'high',
    category: 'defense-evasion',
    techniques: ['T1218.011'],
    platforms: ['windows'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.name', op: 'eq', value: 'rundll32.exe' },
        {
          any: [
            { field: 'process.command_line', op: 'regex', value: '(javascript:|vbscript:|\\.dll,\s*#\d+)' },
            { field: 'process.command_line', op: 'regex', value: winPath(['temp']) },
          ],
        },
      ],
    },
    falsePositives: ['Driver/installer helper DLLs in temp — check signer.'],
    tags: ['lolbin'],
  }),
  rule({
    id: 'becetti.hunt.001',
    name: 'Known Malicious Hash',
    description: 'A process image or dropped file matched a threat-intel hash (MalwareBazaar / local IOC store).',
    severity: 'critical',
    category: 'execution',
    techniques: ['T1204.002'],
    platforms: ['windows', 'linux', 'macos'],
    eventTypes: ['process.start', 'file.create', 'yara.match'],
    condition: { field: 'file.threat.intel_match', op: 'eq', value: true },
    falsePositives: ['None when the IOC store is curated; verify hash source.'],
    tags: ['intel', 'ioc'],
  }),
  rule({
    id: 'becetti.hunt.002',
    name: 'YARA Rule Match',
    description: 'A YARA rule fired on a file or process memory region on the endpoint.',
    severity: 'high',
    category: 'execution',
    techniques: ['T1027'],
    platforms: ['windows'],
    eventTypes: ['yara.match'],
    condition: { field: 'yara.rule', op: 'exists', value: true },
    falsePositives: ['Depends on rule quality; review every match in context.'],
    tags: ['yara'],
  }),
  rule({
    id: 'becetti.hunt.003',
    name: 'Unsigned Binary Executed From User Path',
    description: 'An unsigned executable ran from a user-writable directory with no reputation data.',
    severity: 'medium',
    category: 'execution',
    techniques: ['T1036.005', 'T1553.002'],
    platforms: ['windows', 'macos'],
    eventTypes: ['process.start'],
    condition: {
      all: [
        { field: 'process.signature.status', op: 'in', value: ['unsigned', 'invalid', 'unknown'] },
        { field: 'process.image', op: 'regex', value: '(\\\\appdata\\|\\temp\\|\\downloads\\|\\/Users\\/)' },
      ],
    },
    falsePositives: ['Developer tools, open-source utilities.'],
    tags: ['unsigned'],
    suppression: { seconds: 1800, key: 'process.sha256' },
  }),
  rule({
    id: 'becetti.usb.001',
    name: 'Removable Media Auto-Execution',
    description: 'An executable launched directly from removable media with autorun artefacts present.',
    severity: 'high',
    category: 'initial-access',
    techniques: ['T1091', 'T1204.002'],
    platforms: ['windows'],
    eventTypes: ['process.start', 'file.create'],
    condition: {
      all: [
        { field: 'device.removable', op: 'eq', value: true },
        { field: 'file.extension', op: 'in', value: ['.exe', '.lnk', '.bat', '.vbs', '.ps1', '.scr', '.jar'] },
      ],
    },
    falsePositives: ['Authorized USB-delivered appliances.'],
    tags: ['usb'],
  }),
  rule({
    id: 'becetti.screen.001',
    name: 'Screen Capture Tool Execution',
    description: 'A known screen-grab or clipboard-scrape tool executed — collection stage.',
    severity: 'medium',
    category: 'collection',
    techniques: ['T1113', 'T1115'],
    platforms: ['windows', 'macos'],
    eventTypes: ['process.start'],
    condition: { field: 'process.name', op: 'regex', value: '(snippingtool|screenshot|sharex|greenshot|lightshot|screenpresso|clipboard.*grab)' },
    falsePositives: ['Support staff taking screenshots — baseline.'],
    tags: ['collection'],
  }),
];

/** Index by id for O(1) rule lookups. */
export const BUILTIN_RULES_BY_ID = new Map(BUILTIN_RULES.map((r) => [r.id, r]));

/** Return rules applicable to a given event type and platform (prefilter). */
export function rulesForEvent(eventType, platform) {
  return BUILTIN_RULES.filter((r) => {
    const typeOk = !r.eventTypes || r.eventTypes.length === 0 || r.eventTypes.includes(eventType);
    const platformOk = !r.platforms || r.platforms.length === 0 || r.platforms.includes(platform);
    return typeOk && platformOk;
  });
}
