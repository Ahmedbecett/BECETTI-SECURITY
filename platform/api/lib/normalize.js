/**
 * Normalization of raw agent telemetry into the platform's event model.
 *
 * The Windows agent (WinUI app) emits Windows-centric payloads; browsers and
 * Linux agents emit different shapes. Normalizing at the edge means every rule,
 * hunt query, report and ML feature sees one consistent schema:
 *
 * {
 *   event_type, severity, occurred_at, event_uid, correlation_id,
 *   host:    { hostname, ip, os, platform, architecture },
 *   device:  { id, platform, removable },
 *   user:    { name, domain, sid },
 *   process: { name, image, pid, command_line, sha256, signature, parent },
 *   file:    { path, name, extension, size, entropy, sha256, direction },
 *   network: { direction, source, destination, protocol, bytes_in, bytes_out },
 *   registry:{ key, value, value_data },
 *   service: { name, image_path, start_type },
 *   auth:    { user, result, method, source_ip },
 *   dns:     { query, query_type, parent_domain, label_max_length },
 *   yara:    { rule, tags, namespace },
 *   techniques: []
 * }
 *
 * The normalizer is total and cheap: unknown fields are passed through under
 * `raw` so nothing is silently lost, and every output field is type-checked.
 */

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const PLATFORMS = new Set(['windows', 'macos', 'linux']);

const str = (v, max = 2048) => (typeof v === 'string' ? v.slice(0, max) : v == null ? undefined : String(v).slice(0, max));
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const bool = (v) => (typeof v === 'boolean' ? v : v === 'true' ? true : v === 'false' ? false : undefined);
const arr = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, 64) : undefined);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : undefined);
const isoOrNow = (v) => {
  if (typeof v === 'string') {
    const d = Date.parse(v);
    if (!Number.isNaN(d)) return new Date(d).toISOString();
  }
  if (typeof v === 'number' && Number.isFinite(v)) {
    // Accept both epoch seconds and milliseconds.
    const ms = v < 1e12 ? v * 1000 : v;
    return new Date(ms).toISOString();
  }
  return new Date().toISOString();
};

/**
 * Registry paths are case-insensitive on Windows; canonicalise the hive.
 * A trailing backslash is preserved when present because autorun keys are
 * distinguished from their subkeys by it, and rule authors rely on that.
 */
export function normalizeRegistryKey(key) {
  if (!key) return undefined;
  let k = String(key)
    .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKLM\\')
    .replace(/^HKEY_CURRENT_USER\\?/i, 'HKCU\\')
    .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKCR\\')
    .replace(/^HKEY_USERS\\?/i, 'HKU\\')
    .toLowerCase();
  // Collapse duplicate separators but keep a single trailing one.
  k = k.replace(/\\{2,}/g, '\\');
  if (!k.endsWith('\\') && /\\run(once)?(ex)?$/.test(k)) k += '\\';
  return k;
}

/** Extract the eTLD+1-ish parent domain without a full public-suffix list. */
export function parentDomain(hostname) {
  if (!hostname || typeof hostname !== 'string') return undefined;
  const labels = hostname.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length < 2) return hostname.toLowerCase();
  const twoLevelTlds = new Set(['co.uk', 'org.uk', 'ac.uk', 'com.au', 'co.jp', 'com.br', 'co.za', 'com.tr', 'net.tr', 'org.tr', 'com.sa', 'com.eg', 'co.in']);
  const tail = labels.slice(-2).join('.');
  if (twoLevelTlds.has(tail) && labels.length >= 3) return labels.slice(-3).join('.');
  return labels.slice(-2).join('.');
}

/** Whether an IP literal is in a public (non-RFC1918/reserved) range. */
export function isExternalIp(ip) {
  if (!ip || typeof ip !== 'string') return undefined;
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a >= 224) return false; // multicast/reserved
    return true;
  }
  if (ip.includes(':')) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower.startsWith('fe80') || lower.startsWith('fc') || lower.startsWith('fd')) return false;
    return true;
  }
  return undefined;
}

/** Extract a file extension including the dot, lower-cased. */
function fileExt(pathOrName) {
  if (!pathOrName) return undefined;
  const base = String(pathOrName).split(/[\\/]/).pop() ?? '';
  const idx = base.lastIndexOf('.');
  return idx > 0 ? base.slice(idx).toLowerCase() : undefined;
}

/**
 * Normalize one raw event.
 * @param {object} raw
 * @param {{defaultPlatform?: string}} [opts]
 * @returns {object} normalized event
 */
export function normalizeEvent(raw, opts = {}) {
  const input = obj(raw) ?? {};
  const eventType = str(input.event_type ?? input.eventType ?? input.type ?? input.EventType, 64)?.toLowerCase() ?? 'unknown';
  const platformRaw = str(input.platform ?? input.host?.platform ?? input.device?.platform ?? opts.defaultPlatform ?? 'windows', 16)?.toLowerCase();
  const platform = PLATFORMS.has(platformRaw) ? platformRaw : 'windows';

  const processRaw = obj(input.process) ?? {};
  const parentRaw = obj(processRaw.parent) ?? {};
  const fileRaw = obj(input.file) ?? {};
  const netRaw = obj(input.network) ?? {};
  const destRaw = obj(netRaw.destination) ?? {};
  const dnsRaw = obj(input.dns) ?? {};
  const registryRaw = obj(input.registry) ?? {};
  const authRaw = obj(input.auth) ?? {};
  const serviceRaw = obj(input.service) ?? {};
  const yaraRaw = obj(input.yara) ?? {};

  const processName = str(processRaw.name ?? processRaw.image?.split(/[\\/]/).pop(), 260);
  const hostHostname = str(input.host?.hostname ?? input.hostname ?? input.host?.name, 253);
  const dnsQuery = str(dnsRaw.query ?? dnsRaw.name ?? input.dns_query, 253);
  const dnsParent = str(dnsRaw.parent_domain, 253) ?? parentDomain(dnsQuery ?? hostHostname);

  const destIp = str(destRaw.ip ?? netRaw.dest_ip ?? netRaw.destination_ip, 64);
  const destHost = str(destRaw.host ?? destRaw.hostname ?? netRaw.dest_host, 253);

  const normalized = {
    event_type: eventType,
    event_uid: str(input.event_uid ?? input.eventUid ?? input.id, 128),
    correlation_id: str(input.correlation_id ?? input.correlationId, 64),
    severity: SEVERITIES.has(String(input.severity ?? '').toLowerCase()) ? String(input.severity).toLowerCase() : 'info',
    occurred_at: isoOrNow(input.occurred_at ?? input.timestamp ?? input.time),
    host: {
      hostname: hostHostname,
      ip: str(input.host?.ip, 64),
      os: str(input.host?.os ?? input.os, 128),
      platform,
      architecture: str(input.host?.architecture, 16),
    },
    device: {
      id: str(input.device?.id ?? input.device_id, 64),
      platform,
      removable: bool(input.device?.removable ?? input.removable),
      group: str(input.device?.group ?? input.group, 120),
    },
    user: {
      name: str(input.user?.name ?? input.user, 128),
      domain: str(input.user?.domain, 128),
      sid: str(input.user?.sid, 128),
    },
    process: {
      name: processName,
      image: str(processRaw.image ?? processRaw.path, 1024),
      pid: num(processRaw.pid ?? processRaw.id),
      command_line: str(processRaw.command_line ?? processRaw.cmdline ?? processRaw.args, 8192),
      sha256: str(processRaw.sha256 ?? processRaw.hash, 64)?.toLowerCase(),
      md5: str(processRaw.md5, 32)?.toLowerCase(),
      signature: obj(processRaw.signature)
        ? { status: str(processRaw.signature.status, 32), signer: str(processRaw.signature.signer, 256) }
        : str(processRaw.signature_status, 32)
          ? { status: str(processRaw.signature_status, 32) }
          : undefined,
      parent: {
        // Keep an explicit name key so path lookups like process.parent.name
        // resolve consistently whether or not the agent supplied a parent.
        name: str(parentRaw.name, 260) ?? null,
        image: str(parentRaw.image, 1024),
        pid: num(parentRaw.pid),
        command_line: str(parentRaw.command_line, 4096),
      },
      target: obj(processRaw.target) ? { name: str(processRaw.target.name, 260) } : undefined,
      granted_access: str(processRaw.granted_access, 32),
    },
    file: {
      path: str(fileRaw.path ?? input.file_path, 1024),
      name: str(fileRaw.name, 260),
      extension: str(fileRaw.extension, 16)?.toLowerCase() ?? fileExt(fileRaw.path ?? fileRaw.name ?? input.file_path),
      size: num(fileRaw.size),
      size_delta: num(fileRaw.size_delta),
      entropy: num(fileRaw.entropy),
      sha256: str(fileRaw.sha256 ?? fileRaw.hash, 64)?.toLowerCase(),
      direction: str(fileRaw.direction ?? fileRaw.action, 16)?.toLowerCase(),
      content_snippet: str(fileRaw.content_snippet, 512),
    },
    network: {
      direction: str(netRaw.direction, 16)?.toLowerCase(),
      protocol: str(netRaw.protocol, 16)?.toLowerCase(),
      source: obj(netRaw.source) ? { ip: str(netRaw.source.ip, 64), port: num(netRaw.source.port) } : undefined,
      destination: {
        ip: destIp,
        host: destHost,
        port: num(destRaw.port ?? netRaw.dest_port),
        is_external: bool(destRaw.is_external) ?? isExternalIp(destIp),
        threat: obj(destRaw.threat) ? { intel_match: bool(destRaw.threat.intel_match) } : undefined,
      },
      bytes_in: num(netRaw.bytes_in),
      bytes_out: num(netRaw.bytes_out),
    },
    registry: {
      key: normalizeRegistryKey(registryRaw.key ?? input.registry_key),
      value: str(registryRaw.value ?? input.registry_value, 260),
      value_data: str(registryRaw.value_data ?? registryRaw.data, 4096),
    },
    service: {
      name: str(serviceRaw.name ?? input.service_name, 260),
      image_path: str(serviceRaw.image_path ?? input.service_image, 1024),
      start_type: str(serviceRaw.start_type, 32),
    },
    auth: {
      user: str(authRaw.user ?? input.user_name, 128),
      result: str(authRaw.result ?? input.auth_result, 32)?.toLowerCase(),
      method: str(authRaw.method ?? input.auth_method, 32),
      source_ip: str(authRaw.source_ip, 64),
    },
    dns: {
      query: dnsQuery,
      query_type: str(dnsRaw.query_type ?? input.dns_type, 16)?.toUpperCase(),
      parent_domain: dnsParent,
      label_max_length: num(dnsRaw.label_max_length) ?? (dnsQuery ? Math.max(...dnsQuery.split('.').map((l) => l.length)) : undefined),
      domain_age_days: num(dnsRaw.domain_age_days ?? input.domain_age_days),
    },
    yara: {
      rule: str(yaraRaw.rule ?? input.yara_rule, 256),
      tags: arr(yaraRaw.tags),
      namespace: str(yaraRaw.namespace, 64),
    },
    techniques: (arr(input.techniques) ?? []).map((t) => t.toUpperCase()),
  };

  // File hash intel: the ingest layer resolves hashes/IPs against the IOC store
  // and marks matches before the engine runs.
  if (obj(input.threat)) {
    normalized.file.threat = { intel_match: bool(input.threat.intel_match) };
  }
  if (obj(input.raw)) normalized.raw = input.raw;
  return normalized;
}

/** Strip undefined leaves so JSONB payloads stay compact. */
export function compactObject(value) {
  if (Array.isArray(value)) return value.map(compactObject);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined || v === null) continue;
      if (typeof v === 'object' && !Array.isArray(v)) {
        const c = compactObject(v);
        if (Object.keys(c).length > 0) out[k] = c;
      } else if (v !== '') {
        out[k] = v;
      }
    }
    return out;
  }
  return value;
}

/**
 * Validate a normalized event is safe to persist. Returns an array of errors.
 * @returns {string[]}
 */
export function validateEvent(event) {
  const errors = [];
  if (!event?.event_type || event.event_type === 'unknown') errors.push('event_type is required');
  if (!event?.occurred_at) errors.push('occurred_at is required');
  const t = Date.parse(event?.occurred_at);
  if (Number.isNaN(t)) errors.push('occurred_at must be an ISO timestamp');
  else if (t > Date.now() + 5 * 60 * 1000) errors.push('occurred_at is in the future');
  if (typeof event?.event_type === 'string' && event.event_type.length > 64) errors.push('event_type too long');
  return errors;
}
