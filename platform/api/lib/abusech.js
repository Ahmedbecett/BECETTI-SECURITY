/**
 * MalwareBazaar (abuse.ch) hash-reputation client — the VirusTotal-style
 * lookup the product surfaces, backed by the real MalwareBazaar Community
 * API (https://bazaar.abuse.ch/api/).
 *
 * Contract (as published by abuse.ch):
 *   POST https://mb-api.abuse.ch/api/v1/
 *   header  Auth-Key: <key>            (required; free at auth.abuse.ch)
 *   form    query=get_info & hash=<md5|sha1|sha256>
 *   json    { query_status, data: [ { sha256_hash, signature, tags, ... } ] }
 *
 * Honesty contract:
 *   - no key configured            → state 'not-configured' (never guessed);
 *   - hash not in the database     → state 'unknown' (not "clean" — unknown);
 *   - API/network failure          → state 'error' with the real reason;
 *   - sample DOWNLOADS are deliberately NOT implemented — this integration
 *     retrieves metadata only, never malware binaries;
 *   - the Community API is free under abuse.ch fair-use; results are cached
 *     (enrichment_cache) to respect those limits. Commercial use may require
 *     the paid enhanced API — NOT enabled here (no paid service without the
 *     operator's explicit approval).
 */

const HASH_RE = /^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/;
const DEFAULT_BASE = 'https://mb-api.abuse.ch/api/v1/';

/** Normalise one raw MalwareBazaar `data[]` entry into a stable shape. */
export function normalizeSample(raw = {}) {
  return {
    sha256: raw.sha256_hash ?? null,
    sha1: raw.sha1_hash ?? null,
    md5: raw.md5_hash ?? null,
    fileName: raw.file_name ?? null,
    fileSize: raw.file_size ?? null,
    fileType: raw.file_type ?? null,
    fileTypeMime: raw.file_type_mime ?? null,
    signature: raw.signature ?? null,
    tags: Array.isArray(raw.tags) ? raw.tags.slice(0, 30) : [],
    firstSeen: raw.first_seen ?? null,
    lastSeen: raw.last_seen ?? null,
    deliveryMethod: raw.delivery_method ?? null,
    reporter: raw.reporter ?? null,
    clamav: raw.intelligence?.clamd ?? null,
    vendorIntel: raw.vendor_intel ? Object.keys(raw.vendor_intel) : [],
    imphash: raw.imphash ?? null,
    tlsh: raw.tlsh ?? null,
    ssdeep: raw.ssdeep ?? null,
    downloads: raw.downloads ?? null,
  };
}

/**
 * Query the database for one hash. Returns a verdict object:
 *   { state: 'known'|'unknown'|'invalid-hash'|'not-configured'|'auth-error'|'error',
 *     hash, sample?, detail?, source: 'MalwareBazaar (abuse.ch)', fetchedAt }
 */
export async function lookupHash(hash, {
  apiKey = '',
  baseUrl = DEFAULT_BASE,
  fetchFn = globalThis.fetch,
  timeoutMs = 15000,
} = {}) {
  const value = String(hash ?? '').trim().toLowerCase();
  const fetchedAt = new Date().toISOString();
  const source = 'MalwareBazaar (abuse.ch)';
  if (!HASH_RE.test(value)) {
    return { state: 'invalid-hash', hash: value, source, fetchedAt,
      detail: 'Expected an MD5 (32), SHA-1 (40) or SHA-256 (64) hex digest.' };
  }
  if (!apiKey) {
    return { state: 'not-configured', hash: value, source, fetchedAt,
      detail: 'No ABUSECH_API_KEY configured. Get a free Auth-Key at https://auth.abuse.ch/ and set it as the ABUSECH_API_KEY environment variable.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const body = new URLSearchParams({ query: 'get_info', hash: value });
    const res = await fetchFn(baseUrl, {
      method: 'POST',
      headers: { 'Auth-Key': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: controller.signal,
    });
    if (!res.ok) {
      return { state: 'error', hash: value, source, fetchedAt,
        detail: `MalwareBazaar HTTP ${res.status}` };
    }
    const json = await res.json();
    const status = json?.query_status ?? 'unknown_response';
    if (status === 'ok' && Array.isArray(json.data) && json.data.length) {
      return { state: 'known', hash: value, source, fetchedAt,
        sample: normalizeSample(json.data[0]) };
    }
    if (status === 'no_results' || status === 'hash_not_found') {
      return { state: 'unknown', hash: value, source, fetchedAt,
        detail: 'The hash is not in the MalwareBazaar database. Unknown does NOT mean clean — combine with local YARA/Defender/ClamAV verdicts.' };
    }
    if (status === 'illegal_hash') {
      return { state: 'invalid-hash', hash: value, source, fetchedAt,
        detail: 'MalwareBazaar rejected the hash format.' };
    }
    if (status === 'no_api_key' || status === 'user_blacklisted') {
      return { state: 'auth-error', hash: value, source, fetchedAt,
        detail: `MalwareBazaar rejected the Auth-Key (query_status: ${status}).` };
    }
    return { state: 'error', hash: value, source, fetchedAt,
      detail: `Unexpected query_status: ${status}` };
  } catch (err) {
    return { state: 'error', hash: value, source, fetchedAt,
      detail: err?.name === 'AbortError'
        ? 'MalwareBazaar did not respond within the timeout.'
        : `MalwareBazaar unreachable: ${err?.message ?? err}` };
  } finally {
    clearTimeout(timer);
  }
}

// --------------------------------------------------------------------------
// Per-request client resolution. Tests inject a stub with setMbClientForTests
// so no network call is ever made from the suite.
// --------------------------------------------------------------------------
let overrideClient = null;

/** Build the default client bound to this deployment's configuration. */
export function mbClientFromConfig(config) {
  return {
    lookup: (hash) => lookupHash(hash, {
      apiKey: config?.abusech?.apiKey ?? '',
      baseUrl: config?.abusech?.baseUrl ?? DEFAULT_BASE,
    }),
  };
}

export function setMbClientForTests(client) {
  overrideClient = client;
}

export function getMbClient(config) {
  return overrideClient ?? mbClientFromConfig(config);
}

export { DEFAULT_BASE };
