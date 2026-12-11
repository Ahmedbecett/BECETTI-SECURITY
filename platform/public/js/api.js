/**
 * API client for the BECETTI SOC console.
 *
 * The only place in the console that knows about tokens. Everything else calls
 * `api.get('/devices')` and gets data or a thrown ApiError.
 *
 * Security properties that matter here:
 *  - The access token is held in memory only (a module variable), never in
 *    localStorage. An XSS cannot read it back from persistent storage and a
 *    stolen laptop does not leave a working SOC session on disk.
 *  - The refresh token is persisted so a page reload does not force a new
 *    login; that is the one long-lived secret and it is rotated by the server
 *    on every use (see routes/auth.js), so a leaked copy is single-use.
 *  - Concurrent 401s share one refresh attempt. Without single-flighting, a
 *    dashboard firing six parallel requests would rotate the refresh token six
 *    times; the server revokes the previous token on each rotation, so five of
 *    those requests would fail and log the user out mid-session.
 */

const BASE = '/api/v1';
const REFRESH_KEY = 'becetti.soc.refresh';
const WORKSPACE_KEY = 'becetti.soc.workspace';

export class ApiError extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

let accessToken = null;
let refreshing = null;
const listeners = new Set();

/** Subscribe to auth loss (401 after refresh failure). Returns a disposer. */
export function onAuthLost(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function emitAuthLost() {
  accessToken = null;
  try { localStorage.removeItem(REFRESH_KEY); } catch { /* storage disabled */ }
  for (const fn of listeners) fn();
}

export function setSession({ accessToken: token, refreshToken }) {
  accessToken = token ?? null;
  if (refreshToken) {
    try { localStorage.setItem(REFRESH_KEY, refreshToken); } catch { /* storage disabled */ }
  }
}

export function clearSession() {
  accessToken = null;
  try {
    localStorage.removeItem(REFRESH_KEY);
    localStorage.removeItem(WORKSPACE_KEY);
  } catch { /* storage disabled */ }
}

export function hasRefreshToken() {
  try { return Boolean(localStorage.getItem(REFRESH_KEY)); } catch { return false; }
}

export function storedWorkspace() {
  try { return localStorage.getItem(WORKSPACE_KEY); } catch { return null; }
}

export function rememberWorkspace(id) {
  try {
    if (id) localStorage.setItem(WORKSPACE_KEY, id);
    else localStorage.removeItem(WORKSPACE_KEY);
  } catch { /* storage disabled */ }
}

/**
 * Authorization header for the current access token.
 *
 * Exported for the two places that fetch a document instead of JSON — the
 * report HTML view and the report PDF — because a plain fetch() there would
 * omit the bearer token and fail with 401 even though the user is signed in.
 */
export function authHeaders() {
  return accessToken ? { authorization: `Bearer ${accessToken}` } : {};
}

async function readError(response) {
  let body = null;
  try { body = await response.json(); } catch { /* not JSON */ }
  const message = body?.error?.message ?? body?.message ?? `Request failed (${response.status})`;
  return new ApiError(message, response.status, body?.error?.code ?? null);
}

/**
 * Rotate the access token using the stored refresh token. Single-flighted:
 * every caller during the same window awaits the same promise.
 */
function refreshSession() {
  if (refreshing) return refreshing;

  refreshing = (async () => {
    let refreshToken = null;
    try { refreshToken = localStorage.getItem(REFRESH_KEY); } catch { /* storage disabled */ }
    if (!refreshToken) throw new ApiError('Session expired.', 401, 'not_authenticated');

    const response = await fetch(`${BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ refreshToken }),
    });

    if (!response.ok) {
      emitAuthLost();
      throw await readError(response);
    }

    const data = await response.json();
    setSession({ accessToken: data.accessToken ?? data.access_token, refreshToken: data.refreshToken ?? data.refresh_token });
    return data;
  })().finally(() => { refreshing = null; });

  return refreshing;
}

/**
 * Perform a request.
 * @param {string} method
 * @param {string} path   path under /api/v1, e.g. "/devices"
 * @param {{query?: object, body?: object, retryOnAuth?: boolean}} options
 */
export async function request(method, path, options = {}) {
  const { query, body, retryOnAuth = true } = options;

  const url = new URL(`${BASE}${path}`, window.location.origin);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value == null || value === '') continue;
      if (Array.isArray(value)) value.forEach((v) => url.searchParams.append(key, String(v)));
      else url.searchParams.set(key, String(value));
    }
  }

  const init = {
    method,
    headers: { accept: 'application/json', ...authHeaders() },
    credentials: 'include',
  };
  if (body !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  const response = await fetch(url, init);

  // Re-authenticate once, transparently. A second 401 means the refresh token
  // is gone or revoked, so the session is genuinely over.
  if (response.status === 401 && retryOnAuth && hasRefreshToken()) {
    await refreshSession();
    return request(method, path, { ...options, retryOnAuth: false });
  }

  if (response.status === 401) {
    emitAuthLost();
    throw await readError(response);
  }

  if (!response.ok) throw await readError(response);

  if (response.status === 204) return null;
  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.includes('application/json')) return response.text();
  return response.json();
}

export const api = {
  get: (path, query) => request('GET', path, { query }),
  post: (path, body, query) => request('POST', path, { body, query }),
  patch: (path, body) => request('PATCH', path, { body }),
  put: (path, body) => request('PUT', path, { body }),
  delete: (path) => request('DELETE', path),
  refresh: refreshSession,
};

/** Login. Throws ApiError with mfaRequired surfaced by the caller. */
export async function login({ email, password, tenantSlug }) {
  const body = { email, password };
  if (tenantSlug) body.tenantSlug = tenantSlug;
  const response = await fetch(`${BASE}/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify(body),
  });
  if (!response.ok) throw await readError(response);
  const data = await response.json();
  if (data.mfaRequired) return { mfaRequired: true, mfaToken: data.mfaToken };
  setSession({ accessToken: data.accessToken ?? data.access_token, refreshToken: data.refreshToken ?? data.refresh_token });
  return { mfaRequired: false, tenant: data.tenant ?? null, user: data.user ?? null };
}

/** Complete an MFA login challenge. */
export async function loginMfa({ mfaToken, code }) {
  const response = await fetch(`${BASE}/auth/mfa/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ mfaToken, code }),
  });
  if (!response.ok) throw await readError(response);
  const data = await response.json();
  setSession({ accessToken: data.accessToken ?? data.access_token, refreshToken: data.refreshToken ?? data.refresh_token });
  return data;
}

/** Try to mint an access token from the persisted refresh token. */
export async function resumeSession() {
  if (!hasRefreshToken()) return null;
  try {
    await refreshSession();
    const me = await api.get('/auth/me');
    return me;
  } catch {
    clearSession();
    return null;
  }
}

export async function logout() {
  // The server revokes the refresh family only when it is given the token, so a
  // plain POST /logout would leave a working refresh token on the machine.
  let refreshToken = null;
  try { refreshToken = localStorage.getItem(REFRESH_KEY); } catch { /* storage disabled */ }
  try { await api.post('/auth/logout', refreshToken ? { refreshToken } : {}); } catch { /* best effort */ }
  clearSession();
}

/**
 * Switch the active workspace. Returns the fresh tenant + tokens. The server
 * revokes the previous refresh token, so the old context cannot be refreshed
 * back into existence.
 */
export async function switchWorkspace(tenantId) {
  let refreshToken = null;
  try { refreshToken = localStorage.getItem(REFRESH_KEY); } catch { /* storage disabled */ }
  const data = await api.post(`/auth/workspaces/${tenantId}/switch`, refreshToken ? { refreshToken } : {});
  setSession({ accessToken: data.accessToken, refreshToken: data.refreshToken });
  rememberWorkspace(tenantId);
  return data.tenant;
}

/**
 * SSE-style live stream over fetch (not EventSource) so the bearer token
 * stays in headers and never lands in a URL or storage. Yields parsed
 * `event:` frames; the connection closes at the end of the stream.
 */
export async function stream(path, { onEvent, idle = 30 * 60 } = {}) {
  const base = BASE + path + (path.includes('?') ? '&' : '?') + `idle=${idle}`;
  const response = await fetch(base, { headers: authHeaders() });
  if (!response.ok) throw await readError(response);
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let split = buffer.indexOf('\n\n');
    while (split >= 0) {
      const frame = buffer.slice(0, split);
      buffer = buffer.slice(split + 2);
      if (!frame.startsWith(':') && frame.includes('data:')) {
        const type = (frame.match(/^event:\s*(.+)$/m) ?? [null, 'message'])[1];
        const payload = frame.split('data:').slice(1).join('data:').trim();
        try { onEvent?.(type, JSON.parse(payload)); } catch { /* skip malformed */ }
      }
      split = buffer.indexOf('\n\n');
    }
  }
}
