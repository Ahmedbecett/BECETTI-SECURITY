/**
 * MITRE ATT&CK technique catalog (Enterprise subset used by the platform).
 *
 * Each entry carries the tactic it belongs to, platforms, the data sources it
 * needs, and — for the console — a short defensive note. This catalog is the
 * join key between detections, telemetry and the coverage matrix: a rule that
 * emits `T1059.001` automatically contributes to coverage for that cell.
 *
 * The list is curated to the techniques the BECETTI agent can actually observe
 * (process, file, network, registry, auth telemetry). Techniques requiring
 * kernel ETW providers that the agent does not collect are deliberately absent
 * so coverage numbers are never inflated.
 */
export const TACTICS = [
  { id: 'TA0001', name: 'Initial Access', shortName: 'initial-access' },
  { id: 'TA0002', name: 'Execution', shortName: 'execution' },
  { id: 'TA0003', name: 'Persistence', shortName: 'persistence' },
  { id: 'TA0004', name: 'Privilege Escalation', shortName: 'privilege-escalation' },
  { id: 'TA0005', name: 'Defense Evasion', shortName: 'defense-evasion' },
  { id: 'TA0006', name: 'Credential Access', shortName: 'credential-access' },
  { id: 'TA0007', name: 'Discovery', shortName: 'discovery' },
  { id: 'TA0008', name: 'Lateral Movement', shortName: 'lateral-movement' },
  { id: 'TA0009', name: 'Collection', shortName: 'collection' },
  { id: 'TA0010', name: 'Exfiltration', shortName: 'exfiltration' },
  { id: 'TA0011', name: 'Command and Control', shortName: 'command-and-control' },
  { id: 'TA0040', name: 'Impact', shortName: 'impact' },
  { id: 'TA0042', name: 'Resource Development', shortName: 'resource-development' },
  { id: 'TA0043', name: 'Reconnaissance', shortName: 'reconnaissance' },
];

const t = (id, name, tactic, platforms, dataSources, note) => ({ id, name, tactic, platforms, dataSources, note });

export const TECHNIQUES = [
  // Execution
  t('T1059', 'Command and Scripting Interpreter', 'TA0002', ['windows', 'macos', 'linux'], ['process'], 'Monitor for shell/interpreter parentage anomalies.'),
  t('T1059.001', 'PowerShell', 'TA0002', ['windows'], ['process', 'script'], 'Flag -enc, -nop, download cradles and unusual parent processes.'),
  t('T1059.003', 'Windows Command Shell', 'TA0002', ['windows'], ['process'], 'cmd.exe spawning network tools or LOLBins.'),
  t('T1059.004', 'Unix Shell', 'TA0002', ['macos', 'linux'], ['process'], 'curl|sh patterns and reverse shell one-liners.'),
  t('T1059.005', 'Visual Basic', 'TA0002', ['windows'], ['process', 'script'], 'wscript/cscript launching Office-dropped scripts.'),
  t('T1059.007', 'JavaScript', 'TA0002', ['windows', 'macos'], ['process', 'script'], 'mshta and node executing obfuscated payloads.'),
  t('T1106', 'Native API', 'TA0002', ['windows'], ['process', 'api'], 'Direct syscalls bypassing userland hooks.'),
  t('T1204.002', 'Malicious File', 'TA0002', ['windows', 'macos', 'linux'], ['file', 'process'], 'User-launched payloads from temp/download paths.'),
  t('T1047', 'Windows Management Instrumentation', 'TA0002', ['windows'], ['process'], 'wmic process call create used for lateral execution.'),
  t('T1569.002', 'Service Execution', 'TA0002', ['windows'], ['process', 'service'], 'PsExec-style service creation.'),
  t('T1203', 'Exploitation for Client Execution', 'TA0002', ['windows', 'macos'], ['process', 'file'], 'Office/browser child process anomalies.'),
  // Persistence
  t('T1547.001', 'Registry Run Keys / Startup Folder', 'TA0003', ['windows'], ['registry', 'file'], 'Run/RunOnce keys and Startup folder drops.'),
  t('T1547.004', 'Winlogon Helper DLL', 'TA0003', ['windows'], ['registry'], 'Userinit/Shell hijack in Winlogon.'),
  t('T1543.003', 'Windows Service', 'TA0003', ['windows'], ['service'], 'Services created with unsigned binaries.'),
  t('T1053.005', 'Scheduled Task', 'TA0003', ['windows'], ['process', 'service'], 'schtasks /create with obfuscated actions.'),
  t('T1053.003', 'Cron', 'TA0003', ['linux', 'macos'], ['process', 'file'], 'Crontab entries pointing at world-writable dirs.'),
  t('T1546.012', 'Image File Execution Options Injection', 'TA0003', ['windows'], ['registry'], 'Debugger subkeys redirecting trusted binaries.'),
  t('T1546.010', 'AppInit DLLs', 'TA0003', ['windows'], ['registry'], 'AppInit_DLLs loading user-writable DLLs.'),
  t('T1136.001', 'Local Account Creation', 'TA0003', ['windows', 'linux'], ['process', 'auth'], 'net user /add and useradd spikes.'),
  t('T1098', 'Account Manipulation', 'TA0003', ['windows', 'linux', 'macos'], ['auth', 'process'], 'Group membership and SSH key changes.'),
  t('T1547.014', 'Active Setup', 'TA0003', ['windows'], ['registry'], 'StubPath launching binaries at logon.'),
  // Privilege escalation
  t('T1068', 'Exploitation for Privilege Escalation', 'TA0004', ['windows', 'linux'], ['process'], 'Unpatched local privilege escalation attempts.'),
  t('T1548.002', 'Bypass User Account Control', 'TA0004', ['windows'], ['process', 'registry'], 'UAC bypass patterns (fodhelper, eventvwr).'),
  t('T1134', 'Access Token Manipulation', 'TA0004', ['windows'], ['process', 'api'], 'Token theft and impersonation.'),
  // Defense evasion
  t('T1562.001', 'Disable or Modify Tools', 'TA0005', ['windows', 'macos', 'linux'], ['process', 'registry', 'service'], 'Defender/agent tampering — high priority.'),
  t('T1562.004', 'Disable or Modify System Firewall', 'TA0005', ['windows', 'linux'], ['process', 'registry'], 'netsh advfirewall set state off.'),
  t('T1562.006', 'Indicator Blocking', 'TA0005', ['windows'], ['registry', 'process'], 'ETW/AMSI patching.'),
  t('T1070.001', 'Clear Windows Event Logs', 'TA0005', ['windows'], ['process', 'log'], 'wevtutil cl / Clear-EventLog.'),
  t('T1070.004', 'File Deletion', 'TA0005', ['windows', 'macos', 'linux'], ['file'], 'Self-deletion of droppers from temp.'),
  t('T1036.005', 'Match Legitimate Name or Location', 'TA0005', ['windows', 'macos', 'linux'], ['process', 'file'], 'Masquerading as svchost/lsass.'),
  t('T1027', 'Obfuscated Files or Information', 'TA0005', ['windows', 'macos', 'linux'], ['file', 'script'], 'High-entropy payloads and base64 blobs.'),
  t('T1140', 'Deobfuscate/Decode Files or Information', 'TA0005', ['windows'], ['process', 'script'], 'certutil -decode staging.'),
  t('T1218.011', 'Rundll32', 'TA0005', ['windows'], ['process'], 'LOLBin execution chains.'),
  t('T1218.005', 'Mshta', 'TA0005', ['windows'], ['process'], 'Remote HTA execution.'),
  t('T1218.010', 'Regsvr32', 'TA0005', ['windows'], ['process'], 'Squiblydoo COM scriptlet execution.'),
  t('T1620', 'Reflective Code Loading', 'TA0005', ['windows'], ['process', 'memory'], 'In-memory PE loading.'),
  t('T1497.001', 'System Checks', 'TA0005', ['windows', 'macos', 'linux'], ['process'], 'Sandbox/VM fingerprinting.'),
  // Credential access
  t('T1003.001', 'LSASS Memory', 'TA0006', ['windows'], ['process', 'api'], 'LSASS handle access by non-allowlisted tools.'),
  t('T1003.002', 'Security Account Manager', 'TA0006', ['windows'], ['file', 'process'], 'SAM hive access.'),
  t('T1003.003', 'NTDS', 'TA0006', ['windows'], ['file', 'process'], 'ntds.dit exfiltration.'),
  t('T1555', 'Credentials from Password Stores', 'TA0006', ['windows', 'macos', 'linux'], ['file', 'process'], 'Browser credential DB access.'),
  t('T1552.001', 'Credentials In Files', 'TA0006', ['windows', 'linux'], ['file'], 'Config files containing secrets.'),
  t('T1110', 'Brute Force', 'TA0006', ['windows', 'linux', 'macos'], ['auth'], 'Failed logon bursts.'),
  t('T1558.003', 'Kerberoasting', 'TA0006', ['windows'], ['auth'], 'SPN ticket requests with RC4.'),
  // Discovery
  t('T1057', 'Process Discovery', 'TA0007', ['windows', 'macos', 'linux'], ['process'], 'tasklist/ps used before lateral movement.'),
  t('T1082', 'System Information Discovery', 'TA0007', ['windows', 'linux'], ['process'], 'systeminfo/wmic os get.'),
  t('T1016', 'System Network Configuration Discovery', 'TA0007', ['windows', 'linux'], ['process'], 'ipconfig/netstat chaining.'),
  t('T1087.002', 'Domain Account', 'TA0007', ['windows'], ['process', 'auth'], 'net user /domain enumeration.'),
  t('T1046', 'Network Service Discovery', 'TA0007', ['windows', 'linux'], ['network'], 'Port scanning from endpoints.'),
  t('T1083', 'File and Directory Discovery', 'TA0007', ['windows', 'linux', 'macos'], ['process'], 'dir/tree bursts.'),
  // Lateral movement
  t('T1021.001', 'Remote Desktop Protocol', 'TA0008', ['windows'], ['network', 'auth'], 'RDP source fan-out.'),
  t('T1021.002', 'SMB/Windows Admin Shares', 'TA0008', ['windows'], ['network', 'file'], 'C$ admin share access.'),
  t('T1021.004', 'SSH', 'TA0008', ['linux', 'macos'], ['network', 'process'], 'Outbound SSH bursts to new hosts.'),
  t('T1570', 'Lateral Tool Transfer', 'TA0008', ['windows', 'linux'], ['network', 'file'], 'Tool copies to remote shares.'),
  // Collection
  t('T1005', 'Data from Local System', 'TA0009', ['windows', 'linux', 'macos'], ['file'], 'Mass file reads by unknown process.'),
  t('T1560.001', 'Archive via Utility', 'TA0009', ['windows', 'linux'], ['process', 'file'], 'rar/7z staging before exfil.'),
  // Exfiltration
  t('T1041', 'Exfiltration Over C2 Channel', 'TA0010', ['windows', 'linux'], ['network'], 'Large uploads to rare destinations.'),
  t('T1567.002', 'Exfiltration to Cloud Storage', 'TA0010', ['windows'], ['network', 'process'], 'Uploads to storage providers.'),
  t('T1048.003', 'Exfiltration Over Unencrypted Protocol', 'TA0010', ['windows', 'linux'], ['network'], 'FTP/TFTP egress.'),
  // C2
  t('T1071', 'Application Layer Protocol', 'TA0011', ['windows', 'linux', 'macos'], ['network'], 'C2 over an application protocol (HTTP/DNS/mail).'),
  t('T1071.001', 'Web Protocols', 'TA0011', ['windows', 'linux'], ['network'], 'HTTP beacons with jitter.'),
  t('T1071.004', 'DNS', 'TA0011', ['windows', 'linux'], ['dns'], 'TXT/NXDOMAIN tunneling indicators.'),
  t('T1571', 'Non-Standard Port', 'TA0011', ['windows', 'linux'], ['network'], 'TLS on 8081/8443/4443 beacons.'),
  t('T1095', 'Non-Application Layer Protocol', 'TA0011', ['windows'], ['network'], 'Raw sockets to external hosts.'),
  t('T1105', 'Ingress Tool Transfer', 'TA0011', ['windows', 'linux'], ['network', 'file'], 'certutil/bitsadmin downloads.'),
  // Impact
  t('T1486', 'Data Encrypted for Impact', 'TA0040', ['windows', 'macos', 'linux'], ['file', 'process'], 'Ransomware extension rewrite bursts.'),
  t('T1490', 'Inhibit System Recovery', 'TA0040', ['windows'], ['process', 'registry'], 'vssadmin delete shadows.'),
  t('T1489', 'Service Stop', 'TA0040', ['windows', 'linux'], ['process', 'service'], 'Mass security service stops.'),
  t('T1485', 'Data Destruction', 'TA0040', ['windows', 'linux'], ['file'], 'Overwrite/delete storms.'),
  t('T1197', 'BITS Jobs', 'TA0005', ['windows'], ['process'], 'Background Intelligent Transfer used to download/launch payloads.'),
  t('T1098.004', 'SSH Authorized Keys', 'TA0003', ['linux', 'macos'], ['file'], 'Keys appended to authorized_keys for persistence.'),
  t('T1555.003', 'Credentials from Web Browsers', 'TA0006', ['windows', 'macos', 'linux'], ['file'], 'Browser login/cookie databases read by non-browser processes.'),
  t('T1090.003', 'Multi-hop Proxy', 'TA0011', ['windows', 'linux', 'macos'], ['network'], 'Tor/proxy chains used to hide egress.'),
  t('T1567', 'Exfiltration Over Web Service', 'TA0010', ['windows', 'linux'], ['network'], 'Uploads to cloud storage / paste sites.'),
  t('T1587.001', 'Develop Capabilities: Malware', 'TA0042', ['windows', 'linux'], ['network'], 'Newly registered infrastructure serving payloads.'),
  t('T1566.002', 'Spearphishing Link', 'TA0001', ['windows', 'macos'], ['dns', 'network'], 'User clicks a link to attacker infrastructure.'),
  t('T1087.001', 'Local Account Discovery', 'TA0007', ['windows', 'linux', 'macos'], ['process'], 'Local account enumeration.'),
  t('T1553.002', 'Code Signing', 'TA0005', ['windows', 'macos'], ['process', 'file'], 'Abuse of code-signing to appear trusted.'),
  t('T1091', 'Replication Through Removable Media', 'TA0008', ['windows'], ['file', 'process'], 'Execution directly from removable media.'),
  t('T1113', 'Screen Capture', 'TA0009', ['windows', 'macos', 'linux'], ['process'], 'Screen-grab tooling used for collection.'),
  t('T1115', 'Clipboard Data', 'TA0009', ['windows', 'macos', 'linux'], ['process'], 'Clipboard scraping for credentials/data.'),
  t('T1048', 'Exfiltration Over Alternative Protocol', 'TA0010', ['windows', 'linux'], ['network'], 'Non-HTTP exfil channels, including DNS.'),
  // Initial access / recon
  t('T1566.001', 'Spearphishing Attachment', 'TA0001', ['windows', 'macos'], ['file', 'email'], 'Malicious attachment execution chain.'),
  t('T1190', 'Exploit Public-Facing Application', 'TA0001', ['windows', 'linux'], ['network', 'process'], 'Web server child shell spawns.'),
  t('T1595', 'Active Scanning', 'TA0043', ['windows', 'linux'], ['network'], 'Endpoint-originated scan activity.'),
];

/** Fast lookups. */
export const TECHNIQUES_BY_ID = new Map(TECHNIQUES.map((x) => [x.id, x]));
export const TACTICS_BY_ID = new Map(TACTICS.map((x) => [x.id, x]));

export function tacticFor(techniqueId) {
  const tech = TECHNIQUES_BY_ID.get(techniqueId);
  return tech ? TACTICS_BY_ID.get(tech.tactic) : undefined;
}

/** All technique ids rolled up under a tactic id. */
export function techniquesForTactic(tacticId) {
  return TECHNIQUES.filter((x) => x.tactic === tacticId).map((x) => x.id);
}

/** Normalise a raw MITRE id (sub-technique aware) to `Txxxx(.yyy)`. */
export function normalizeTechniqueId(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.trim().toUpperCase().match(/^T(\d{4})(?:\.(\d{3}))?$/);
  return m ? (m[2] ? `T${m[1]}.${m[2]}` : `T${m[1]}`) : null;
}

/** Validate that a technique id exists in the catalog. */
export function isKnownTechnique(raw) {
  const id = normalizeTechniqueId(raw);
  return id !== null && TECHNIQUES_BY_ID.has(id);
}
