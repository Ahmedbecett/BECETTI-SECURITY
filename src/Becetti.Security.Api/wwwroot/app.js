/* BECETTI SECURITY admin console.
 *
 * A dependency-free single page app served by the API itself. It talks to the same REST API as
 * any other client (Bearer JWT + X-Organization-Id); nothing here has a private channel.
 *
 * Rules this file keeps:
 *  - every value that came from the API is written with textContent, never innerHTML;
 *  - tokens live in sessionStorage only, so closing the tab ends the session;
 *  - the UI hides what a role cannot do, and the API enforces it again.
 */
(() => {
  'use strict';

  const STORAGE = {
    access: 'becetti.accessToken',
    refresh: 'becetti.refreshToken',
    organization: 'becetti.organizationId'
  };

  const ROLE_RANK = { Owner: 4, Admin: 3, Analyst: 2, Viewer: 1 };
  const NAV = [
    { id: 'fleet', label: 'Fleet' },
    { id: 'alerts', label: 'Alerts' },
    { id: 'commands', label: 'Commands' },
    { id: 'policies', label: 'Policies' },
    { id: 'enrollment', label: 'Enrollment' },
    { id: 'compliance', label: 'Compliance' },
    { id: 'sla', label: 'Service level' },
    { id: 'audit', label: 'Audit', role: 3 },
    { id: 'billing', label: 'Billing' },
    { id: 'settings', label: 'Settings' }
  ];

  const state = {
    accessToken: sessionStorage.getItem(STORAGE.access),
    refreshToken: sessionStorage.getItem(STORAGE.refresh),
    organizationId: sessionStorage.getItem(STORAGE.organization),
    organizations: [],
    me: null,
    view: 'fleet',
    authMode: 'login',
    mfaPrompt: false,
    ssoMode: false,
    enrollmentSecret: null,
    alertStatus: '',
    alertSeverity: '',
    slaDays: 30,
    notice: null
  };

  // ------------------------------- DOM helpers -------------------------------

  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') el.className = value;
        else if (key === 'text') el.textContent = value;
        else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
        else if (key === 'value') el.value = value;
        else if (['checked', 'disabled', 'selected', 'required', 'readOnly'].includes(key)) el[key] = Boolean(value);
        else el.setAttribute(key, value);
      }
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      el.appendChild(typeof child === 'object' ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function field(label, control) {
    return h('div', { class: 'field' }, h('label', { text: label }), control);
  }

  function input(attrs) {
    return h('input', Object.assign({ type: 'text' }, attrs || {}));
  }

  function badge(text, kind) {
    return h('span', { class: 'badge ' + (kind || ''), text });
  }

  function pick(a, b) {
    return a !== undefined && a !== null ? a : b;
  }

  function fmtDate(value) {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
  }

  function fmtAgo(value) {
    if (!value) return 'never';
    const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000);
    if (!Number.isFinite(seconds)) return '—';
    if (seconds < 90) return 'just now';
    if (seconds < 3600) return Math.round(seconds / 60) + ' min ago';
    if (seconds < 86400) return Math.round(seconds / 3600) + ' h ago';
    return Math.round(seconds / 86400) + ' d ago';
  }

  function onOff(value) {
    if (value === null || value === undefined) return badge('n/a');
    return value ? badge('on', 'ok') : badge('off', 'bad');
  }

  function table(headers, rows, emptyText) {
    if (!rows.length) return h('div', { class: 'empty', text: emptyText || 'Nothing to show.' });
    return h('div', { class: 'table-wrap' },
      h('table', null,
        h('thead', null, h('tr', null, headers.map(title => h('th', { text: title })))),
        h('tbody', null, rows.map(cells => h('tr', null, cells.map(cell =>
          h('td', { class: typeof cell === 'string' ? 'nowrap' : '' }, cell)))))));
  }

  function can(rank) {
    return (ROLE_RANK[state.role] || 0) >= rank;
  }

  function currentOrganization() {
    return state.organizations.find(o => o.id === state.organizationId) || null;
  }

  // ------------------------------- API -------------------------------

  class ApiError extends Error {
    constructor(status, message, data) {
      super(message);
      this.status = status;
      this.data = data;
    }
  }

  function describeError(status, data) {
    if (data && typeof data === 'object') {
      if (typeof data.error === 'string') return data.error;
      if (data.errors && typeof data.errors === 'object') {
        const parts = Object.entries(data.errors).map(([key, value]) =>
          `${key}: ${Array.isArray(value) ? value.join(', ') : value}`);
        if (parts.length) return parts.join('; ');
      }
      if (typeof data.title === 'string') return data.title;
      if (typeof data.detail === 'string') return data.detail;
    }
    if (typeof data === 'string' && data) return data.slice(0, 300);
    return `The request failed (HTTP ${status}).`;
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    if (!opts.anonymous && state.accessToken) headers.Authorization = 'Bearer ' + state.accessToken;
    if (!opts.anonymous && state.organizationId) headers['X-Organization-Id'] = state.organizationId;

    let body = opts.body;
    if (body !== undefined && typeof body !== 'string') {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }

    const response = await fetch(path, { method: opts.method || 'GET', headers, body });
    if (response.status === 401 && !opts.anonymous && state.refreshToken && !opts.retried) {
      if (await refreshSession()) return api(path, Object.assign({}, opts, { retried: true }));
      signOut();
      throw new ApiError(401, 'Your session has ended. Sign in again.');
    }

    if (opts.raw) {
      if (!response.ok) throw new ApiError(response.status, describeError(response.status, null));
      return response;
    }

    const text = await response.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch { data = text; }
    }
    if (!response.ok) throw new ApiError(response.status, describeError(response.status, data), data);
    return response.status === 204 ? null : data;
  }

  async function refreshSession() {
    try {
      const response = await fetch('/api/v1/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken: state.refreshToken })
      });
      if (!response.ok) return false;
      const tokens = await response.json();
      storeTokens(tokens);
      return true;
    } catch {
      return false;
    }
  }

  function storeTokens(tokens) {
    state.accessToken = tokens.accessToken;
    state.refreshToken = tokens.refreshToken;
    sessionStorage.setItem(STORAGE.access, tokens.accessToken);
    sessionStorage.setItem(STORAGE.refresh, tokens.refreshToken);
  }

  function signOut() {
    const refreshToken = state.refreshToken;
    state.accessToken = null;
    state.refreshToken = null;
    state.organizationId = null;
    state.organizations = [];
    state.me = null;
    state.enrollmentSecret = null;
    state.notice = null;
    sessionStorage.removeItem(STORAGE.access);
    sessionStorage.removeItem(STORAGE.refresh);
    sessionStorage.removeItem(STORAGE.organization);
    if (refreshToken) {
      fetch('/api/v1/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken })
      }).catch(() => {});
    }
    render();
  }

  async function download(path, fallbackName) {
    const response = await api(path, { raw: true });
    const blob = await response.blob();
    if (!window.URL || !window.URL.createObjectURL) return;
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = /filename="?([^";]+)"?/i.exec(disposition);
    const url = window.URL.createObjectURL(blob);
    const anchor = h('a', { href: url, download: match ? match[1] : fallbackName });
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.URL.revokeObjectURL(url);
  }

  // ------------------------------- notices -------------------------------

  /** Shows a message above the view. It stays until the operator moves to another view. */
  function notify(kind, text) {
    state.notice = text ? { kind, text } : null;
    drawNotice();
  }

  function drawNotice() {
    const box = document.getElementById('notice');
    if (!box) return;
    clear(box);
    if (state.notice) box.appendChild(h('div', { class: 'notice ' + state.notice.kind, text: state.notice.text }));
  }

  function fail(error) {
    notify('error', error && error.message ? error.message : String(error));
  }

  // ------------------------------- sign in -------------------------------

  function authScreen() {
    const isLogin = state.authMode === 'login';
    const email = input({ type: 'email', required: true, autocomplete: 'username' });
    const password = input({ type: 'password', required: true, autocomplete: isLogin ? 'current-password' : 'new-password' });
    const mfa = input({ inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '6-digit code or recovery code' });
    const organization = input({ placeholder: 'Acme Security', minlength: 2 });

    const submit = async event => {
      event.preventDefault();
      try {
        const path = isLogin ? '/api/v1/auth/login' : '/api/v1/auth/register';
        const body = isLogin
          ? { email: email.value.trim(), password: password.value, mfaCode: mfa.value.trim() || null }
          : { email: email.value.trim(), password: password.value, organizationName: organization.value.trim() || null };
        const tokens = await api(path, { method: 'POST', body, anonymous: true });
        state.mfaPrompt = false;
        storeTokens(tokens);
        await bootstrap();
      } catch (error) {
        if (error.status === 401 && error.data && error.data.mfaRequired) state.mfaPrompt = true;
        fail(error);
        if (state.mfaPrompt) mfa.focus();
      }
    };

    const useSso = isLogin && state.ssoMode;
    const form = useSso ? ssoPanel() : h('form', { onsubmit: submit },
      field('E-mail', email),
      field('Password', password),
      !isLogin ? field('Organization name', organization) : null,
      isLogin && state.mfaPrompt ? field('Multi-factor code', mfa) : null,
      h('div', { class: 'actions mt-3' }, h('button', { class: 'primary', type: 'submit', text: isLogin ? 'Sign in' : 'Create organization' })));

    return h('div', { class: 'auth' },
      h('div', { class: 'auth-card' },
        h('div', { class: 'brand', text: 'BECETTI SECURITY' }),
        h('h1', { text: isLogin ? 'Sign in to the console' : 'Create your organization' }),
        h('div', { class: 'tabs' },
          h('button', { type: 'button', class: isLogin ? 'on' : '', text: 'Sign in', onclick: () => { state.authMode = 'login'; state.ssoMode = false; state.mfaPrompt = false; render(); } }),
          h('button', { type: 'button', class: isLogin ? '' : 'on', text: 'New organization', onclick: () => { state.authMode = 'register'; state.ssoMode = false; render(); } })),
        form,
        isLogin && !useSso ? h('div', { class: 'actions mt-3' },
          h('button', { type: 'button', text: 'Use single sign-on', onclick: () => { state.ssoMode = true; state.mfaPrompt = false; render(); } })) : null,
        h('div', { id: 'notice', class: 'mt-3' })));
  }

  // ------------------------------- single sign-on -------------------------------

  /** The identity provider this server is configured for decides who may sign in; see /api/v1/auth/sso. */
  function ssoPanel() {
    const email = input({ type: 'email', required: true, autocomplete: 'username', placeholder: 'you@company.com' });
    const choices = h('div', { class: 'mt-3' });

    const discover = async event => {
      event.preventDefault();
      clear(choices);
      try {
        const result = await api('/api/v1/auth/sso/discover?email=' + encodeURIComponent(email.value.trim()), { anonymous: true });
        const organizations = (result && result.organizations) || [];
        if (!organizations.length) {
          notify('error', 'No organization requires single sign-on for this e-mail address.');
          return;
        }
        const buttons = organizations.flatMap(organization => ssoButtons(organization));
        // Nothing to choose between: go straight to the provider.
        if (buttons.length === 1) {
          buttons[0].click();
          return;
        }
        choices.appendChild(h('p', { class: 'muted', text: 'Choose how to sign in:' }));
        choices.appendChild(h('div', { class: 'actions' }, buttons));
      } catch (error) {
        fail(error);
      }
    };

    return h('div', null,
      h('p', { class: 'muted', text: 'Sign in with the identity provider your organization uses.' }),
      h('form', { onsubmit: discover },
        field('Work e-mail', email),
        h('div', { class: 'actions mt-3' },
          h('button', { class: 'primary', type: 'submit', text: 'Continue' }),
          h('button', { type: 'button', text: 'Use a password', onclick: () => { state.ssoMode = false; render(); } }))),
      choices);
  }

  function ssoButtons(organization) {
    const buttons = [];
    if (organization.saml) {
      buttons.push(h('button', {
        type: 'button',
        text: 'Continue with SAML · ' + organization.name,
        onclick: () => startSaml(organization.organizationId)
      }));
    }
    if (organization.openIdConnect) {
      buttons.push(h('button', {
        type: 'button',
        text: 'Continue with OpenID Connect · ' + organization.name,
        onclick: () => startOidc(organization.organizationId)
      }));
    }
    return buttons;
  }

  async function startOidc(organizationId) {
    try {
      const redirectUri = window.location.origin + '/';
      const start = await api('/api/v1/auth/sso/start?organizationId=' + encodeURIComponent(organizationId) +
        '&redirectUri=' + encodeURIComponent(redirectUri), { anonymous: true });
      window.location.assign(start.authorizeUrl);
    } catch (error) {
      fail(error);
    }
  }

  async function startSaml(organizationId) {
    try {
      const returnUrl = window.location.origin + '/';
      const start = await api('/api/v1/auth/saml/start?organizationId=' + encodeURIComponent(organizationId) +
        '&returnUrl=' + encodeURIComponent(returnUrl), { anonymous: true });
      window.location.assign(start.redirectUrl);
    } catch (error) {
      fail(error);
    }
  }

  /**
   * A provider sent the browser back with a code (OpenID Connect) or a one-time ticket (SAML).
   * Both are exchanged for this API's own tokens and removed from the address bar.
   */
  async function completeSsoReturn() {
    const params = new URLSearchParams(window.location.search);
    const ticket = params.get('saml_ticket');
    const code = params.get('code');
    const ssoState = params.get('state');
    const providerError = params.get('error_description') || params.get('error');
    if (!ticket && !(code && ssoState) && !providerError) return false;

    if (window.history && window.history.replaceState) {
      window.history.replaceState({}, '', window.location.pathname);
    }
    if (providerError) {
      state.ssoMode = true;
      notify('error', 'The identity provider refused the sign-in: ' + providerError);
      return false;
    }

    try {
      const tokens = ticket
        ? await api('/api/v1/auth/saml/redeem', { method: 'POST', body: { ticket }, anonymous: true })
        : await api('/api/v1/auth/sso/callback', { method: 'POST', body: { code, state: ssoState }, anonymous: true });
      state.mfaPrompt = false;
      state.ssoMode = false;
      storeTokens(tokens);
      await bootstrap();
    } catch (error) {
      state.ssoMode = true;
      fail(error);
      render();
    }
    return true;
  }

  // ------------------------------- shell -------------------------------

  function shell() {
    const organization = currentOrganization();
    state.role = organization ? organization.role : 'Viewer';

    const select = h('select', { class: 'org-select', 'aria-label': 'Organization', onchange: async event => {
      state.organizationId = event.target.value;
      sessionStorage.setItem(STORAGE.organization, state.organizationId);
      state.enrollmentSecret = null;
      state.notice = null;
      try {
        // Roles can change while a session is open: read them again instead of trusting the list
        // that was loaded at sign-in.
        state.organizations = await api('/api/v1/organizations');
      } catch {
        // Keep the list that is already shown; the API decides what the role may do anyway.
      }
      render();
    } }, state.organizations.map(o => h('option', { value: o.id, selected: o.id === state.organizationId, text: o.name })));

    const nav = h('nav', null, NAV.filter(item => !item.role || can(item.role)).map(item =>
      h('button', {
        type: 'button',
        'data-view': item.id,
        class: item.id === state.view ? 'on' : '',
        text: item.label,
        onclick: () => navigate(item.id)
      })));

    return h('div', { class: 'shell' },
      h('aside', { class: 'side' },
        h('div', { class: 'brand', text: 'BECETTI SECURITY' }),
        select,
        h('div', { class: 'org-role', text: 'Role: ' + state.role }),
        nav,
        h('div', { class: 'side-foot' },
          h('div', { text: state.me ? state.me.email : '' }),
          h('button', { type: 'button', text: 'Sign out', onclick: signOut }))),
      h('main', { class: 'main' },
        h('div', { class: 'top' },
          h('h1', { id: 'view-title', text: titleOf(state.view) }),
          h('button', { type: 'button', text: 'Refresh', onclick: () => loadView() })),
        h('div', { id: 'notice' }),
        h('div', { id: 'view' }, h('div', { class: 'loading', text: 'Loading…' }))));
  }

  function titleOf(view) {
    const item = NAV.find(n => n.id === view);
    return item ? item.label : 'Console';
  }

  function navigate(view) {
    state.view = view;
    document.querySelectorAll('nav button').forEach(button => {
      button.classList.toggle('on', button.getAttribute('data-view') === view);
    });
    const title = document.getElementById('view-title');
    if (title) title.textContent = titleOf(view);
    loadView();
  }

  const VIEWS = {
    fleet: fleetView,
    alerts: alertsView,
    commands: commandsView,
    policies: policiesView,
    enrollment: enrollmentView,
    compliance: complianceView,
    sla: slaView,
    audit: auditView,
    billing: billingView,
    settings: settingsView
  };

  async function loadView(keepNotice) {
    const container = document.getElementById('view');
    if (!container) return;
    if (!keepNotice) state.notice = null;
    drawNotice();
    clear(container);
    container.appendChild(h('div', { class: 'loading', text: 'Loading…' }));
    try {
      const view = await (VIEWS[state.view] || fleetView)();
      clear(container);
      container.appendChild(view);
    } catch (error) {
      clear(container);
      container.appendChild(h('div', { class: 'card' },
        h('h2', { text: 'This view could not be loaded' }),
        h('p', { text: error && error.message ? error.message : String(error) }),
        h('button', { type: 'button', text: 'Try again', onclick: () => loadView() })));
    }
  }

  function render(keepNotice) {
    const root = document.getElementById('app');
    clear(root);
    root.className = '';
    root.appendChild(state.accessToken ? shell() : authScreen());
    drawNotice();
    if (state.accessToken) loadView(keepNotice === true);
  }

  async function bootstrap() {
    try {
      const [me, organizations] = await Promise.all([
        api('/api/v1/auth/me'),
        api('/api/v1/organizations')
      ]);
      state.me = me;
      state.organizations = organizations;
      state.notice = null;
      if (!organizations.some(o => o.id === state.organizationId)) {
        state.organizationId = organizations.length ? organizations[0].id : null;
        if (state.organizationId) sessionStorage.setItem(STORAGE.organization, state.organizationId);
      }
      render();
    } catch {
      signOut();
    }
  }

  // ------------------------------- fleet -------------------------------

  async function safe(promise, fallback) {
    try {
      return await promise;
    } catch {
      return fallback;
    }
  }

  async function billingSummary() {
    try {
      return await api('/api/v1/billing');
    } catch {
      return null;
    }
  }

  function subscriptionBanner(billing) {
    if (!billing || !billing.enforced || billing.active) return null;
    return h('div', { class: 'notice warn' },
      `The subscription is ${billing.status}: endpoints are suspended until payment succeeds. `,
      h('button', { type: 'button', text: 'Open billing', onclick: () => navigate('billing') }));
  }

  async function sendCommand(deviceId, type, confirm) {
    if (confirm && !window.confirm(`Send "${type}" to this endpoint?`)) return;
    try {
      await api(`/api/v1/devices/${deviceId}/commands`, {
        method: 'POST',
        body: { type, confirm: Boolean(confirm), idempotencyKey: newIdempotencyKey(), ttlSeconds: 900 }
      });
      notify('ok', `${type} was queued for the endpoint.`);
      loadView(true);
    } catch (error) {
      fail(error);
    }
  }

  function newIdempotencyKey() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') return window.crypto.randomUUID();
    return 'console-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
  }

  async function fleetView() {
    const [devices, billing] = await Promise.all([api('/api/v1/fleet'), billingSummary()]);
    const online = devices.filter(d => Date.now() - new Date(d.lastSeenAt).getTime() < 15 * 60000).length;
    const isolated = devices.filter(d => d.isolated).length;
    const alerts = devices.reduce((sum, d) => sum + (d.openAlerts || 0), 0);
    const updates = devices.filter(d => d.updateAvailable || (d.status && d.status.appUpdateAvailable)).length;

    const rows = devices.map(d => {
      const s = d.status || {};
      const p = d.posture || {};
      const score = pick(s.securityScore, p.securityScore);
      const isOnline = Date.now() - new Date(d.lastSeenAt).getTime() < 15 * 60000;
      return [
        h('div', null, h('strong', { text: d.deviceName || d.deviceId }),
          h('div', { class: 'badges' },
            isOnline ? badge('online', 'ok') : badge('offline', 'bad'),
            d.isolated ? badge('isolated', 'bad') : null,
            d.updateAvailable ? badge('update', 'warn') : null,
            s.appUpdateAvailable ? badge('app → ' + (s.latestAppVersion || '?'), 'warn') : null,
            s.outdatedPackages ? badge(s.outdatedPackages + ' outdated', 'warn') : null)),
        d.platform || '—',
        d.appVersion || '—',
        score === null || score === undefined ? '—' : badge(score + '/100', score >= 80 ? 'ok' : score >= 50 ? 'warn' : 'bad'),
        h('div', { class: 'badges' },
          badge('AV'), onOff(pick(s.antivirusEnabled, p.antivirusEnabled)),
          badge('RTP'), onOff(pick(s.realTimeProtection, p.realTimeProtection)),
          badge('FW'), onOff(pick(s.firewallEnabled, p.firewallEnabled)),
          badge('Disk enc.'), onOff(pick(s.bitLockerEnabled, pick(s.diskEncryptionEnabled, p.bitLockerEnabled)))),
        fmtAgo(s.lastScanAt || p.lastScanUtc),
        d.openAlerts ? badge(String(d.openAlerts), 'bad') : '0',
        d.appliedPolicyVersion === null || d.appliedPolicyVersion === undefined
          ? (d.effectivePolicyVersion ? badge('pending v' + d.effectivePolicyVersion, 'warn') : '—')
          : (d.appliedPolicyVersion === d.effectivePolicyVersion
              ? badge('v' + d.appliedPolicyVersion, 'ok')
              : badge(`v${d.appliedPolicyVersion} → v${d.effectivePolicyVersion}`, 'warn')),
        fmtAgo(d.lastSeenAt),
        can(3) ? h('div', { class: 'actions' },
          h('button', { type: 'button', class: 'danger', text: 'Isolate', onclick: () => sendCommand(d.deviceRecordId, 'Isolate', true) }),
          h('button', { type: 'button', text: 'Release', onclick: () => sendCommand(d.deviceRecordId, 'Release', true) }),
          h('button', { type: 'button', text: 'Scan', onclick: () => sendCommand(d.deviceRecordId, 'Scan', false) })) : '—'
      ];
    });

    return h('div', null,
      subscriptionBanner(billing),
      h('div', { class: 'card' },
        h('div', { class: 'kv' },
          h('div', null, h('span', { text: 'Endpoints' }), h('strong', { text: String(devices.length) })),
          h('div', null, h('span', { text: 'Online (15 min)' }), h('strong', { text: String(online) })),
          h('div', null, h('span', { text: 'Isolated' }), h('strong', { text: String(isolated) })),
          h('div', null, h('span', { text: 'Open alerts' }), h('strong', { text: String(alerts) })),
          h('div', null, h('span', { text: 'Updates available' }), h('strong', { text: String(updates) })))),
      h('div', { class: 'card' },
        h('h2', { text: 'Endpoints' }),
        table(['Device', 'Platform', 'Version', 'Security', 'Protection', 'Last scan', 'Alerts', 'Policy', 'Last seen', 'Actions'],
          rows, 'No endpoint has enrolled yet. Create an enrollment token to add one.')));
  }

  // ------------------------------- alerts -------------------------------

  async function alertsView() {
    const status = h('select', { onchange: () => { state.alertStatus = status.value; loadView(); } },
      ['', 'New', 'Acknowledged', 'Resolved', 'Suppressed'].map(value =>
        h('option', { value, selected: value === state.alertStatus, text: value || 'All statuses' })));
    const severity = h('select', { onchange: () => { state.alertSeverity = severity.value; loadView(); } },
      ['', 'Critical', 'High', 'Medium', 'Low'].map(value =>
        h('option', { value, selected: value === state.alertSeverity, text: value || 'All severities' })));
    const query = new URLSearchParams();
    if (status.value) query.set('status', status.value);
    if (severity.value) query.set('severity', severity.value);
    query.set('limit', '200');
    const alerts = await api('/api/v1/alerts?' + query.toString());

    const act = async (id, action, body) => {
      try {
        await api(`/api/v1/alerts/${id}/${action}`, { method: 'POST', body: body || {} });
        notify('ok', `Alert ${action === 'ack' ? 'acknowledged' : 'resolved'}.`);
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const rows = alerts.map(a => [
      fmtDate(a.createdAt),
      badge(a.severity, a.severity === 'Critical' || a.severity === 'High' ? 'bad' : a.severity === 'Medium' ? 'warn' : 'info'),
      h('div', null, h('strong', { text: a.title }), a.detail ? h('div', { text: a.detail }) : null,
        a.mitreTechnique ? h('div', { class: 'mono', text: a.mitreTechnique }) : null),
      a.deviceName || '—',
      badge(a.status, a.status === 'New' ? 'bad' : a.status === 'Acknowledged' ? 'warn' : 'ok'),
      can(2) ? h('div', { class: 'actions' },
        a.status === 'New' ? h('button', { type: 'button', text: 'Acknowledge', onclick: () => act(a.id, 'ack') }) : null,
        a.status !== 'Resolved' ? h('button', { type: 'button', text: 'Resolve', onclick: () => act(a.id, 'resolve', { note: null }) }) : null) : '—'
    ]);

    return h('div', null,
      h('div', { class: 'card' },
        h('form', { class: 'grid', onsubmit: event => event.preventDefault() },
          field('Status', status),
          field('Severity', severity))),
      h('div', { class: 'card' },
        h('h2', { text: 'Alert queue' }),
        table(['Created', 'Severity', 'Alert', 'Device', 'Status', 'Actions'], rows, 'No alert matches the filter.')));
  }

  // ------------------------------- commands -------------------------------

  async function commandsView() {
    const commands = await api('/api/v1/commands?limit=200');
    const cancel = async id => {
      try {
        await api(`/api/v1/commands/${id}/cancel`, { method: 'POST' });
        notify('ok', 'Command canceled.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const rows = commands.map(c => [
      fmtDate(c.createdAt),
      badge(c.type, 'info'),
      c.deviceName || '—',
      badge(c.status, c.status === 'Completed' ? 'ok' : c.status === 'Failed' ? 'bad' : c.status === 'Pending' ? 'warn' : ''),
      fmtDate(c.expiresAt),
      c.errorMessage || c.resultJson || '—',
      can(3) && c.status === 'Pending' ? h('button', { type: 'button', text: 'Cancel', onclick: () => cancel(c.id) }) : '—'
    ]);

    return h('div', { class: 'card' },
      h('h2', { text: 'Command queue' }),
      h('p', { text: 'Commands are signed by the server and verified by the endpoint before they run. Send them from the fleet view.' }),
      table(['Created', 'Type', 'Device', 'Status', 'Expires', 'Result', 'Actions'], rows, 'No command has been sent.'));
  }

  // ------------------------------- policies -------------------------------

  const POLICY_TEMPLATE = `apiVersion: becetti.security/v1
kind: EndpointPolicy
metadata:
  name: Workstations
  default: false
spec:
  realTimeYaraGuard: true
  autoQuarantine: true
  scheduledScan: true
  scheduledScanIntervalHours: 24
  dlpClipboardInspection: true
  dlpClipboardAction: Audit
  dlpDetectors:
    - CreditCard
    - Secret
`;

  function policyTable(policies, actions) {
    return table(['Name', 'Version', 'Assignments', 'Updated', 'Actions'],
      policies.map(p => [
        h('div', null, h('strong', { text: p.name }), p.isDefault ? badge('default', 'info') : null),
        'v' + p.version,
        String(p.assignmentCount),
        fmtDate(p.updatedAt),
        actions(p)
      ]), 'No policy yet.');
  }

  async function policiesView() {
    const policies = await api('/api/v1/policies');
    const editor = h('textarea', { spellcheck: 'false', value: POLICY_TEMPLATE });
    const dryRun = h('input', { type: 'checkbox' });
    const result = h('pre', { class: 'result', text: '' });
    const list = h('div');

    const submit = async event => {
      event.preventDefault();
      try {
        const response = await api('/api/v1/policies/import', {
          method: 'POST',
          body: { document: editor.value, dryRun: dryRun.checked }
        });
        const policy = response.policy;
        result.textContent = `${response.applied ? 'Applied' : 'Dry run - nothing stored'}: ` +
          `${policy.name} v${policy.version}${policy.isDefault ? ' (default)' : ''}`;
        notify('ok', response.applied ? `${policy.name} v${policy.version} is stored.` : 'The document is valid; nothing was stored.');
        if (response.applied) {
          const refreshed = await api('/api/v1/policies');
          clear(list);
          list.appendChild(policyTable(refreshed, rowActions));
        }
      } catch (error) {
        result.textContent = error && error.data && Array.isArray(error.data.errors)
          ? error.data.errors.join('\n')
          : (error && error.message) || String(error);
        fail(error);
      }
    };

    const remove = async policy => {
      if (!window.confirm(`Delete the policy "${policy.name}"? Endpoints fall back to the tenant default.`)) return;
      try {
        await api(`/api/v1/policies/${policy.id}`, { method: 'DELETE' });
        notify('ok', 'Policy deleted.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const edit = async policy => {
      try {
        const response = await api(`/api/v1/policies/${policy.id}/export?format=json`, { raw: true });
        editor.value = await response.text();
        if (typeof editor.scrollIntoView === 'function') editor.scrollIntoView({ block: 'center' });
        notify('ok', `${policy.name} is in the editor. Apply to store a new version.`);
      } catch (error) {
        fail(error);
      }
    };

    const rowActions = p => h('div', { class: 'actions' },
      h('button', { type: 'button', text: 'Edit', onclick: () => edit(p) }),
      h('button', { type: 'button', text: 'YAML', onclick: () => download(`/api/v1/policies/${p.id}/export`, 'policy.yaml').catch(fail) }),
      h('button', { type: 'button', text: 'JSON', onclick: () => download(`/api/v1/policies/${p.id}/export?format=json`, 'policy.json').catch(fail) }),
      can(3) ? h('button', { type: 'button', class: 'danger', text: 'Delete', onclick: () => remove(p) }) : null);

    list.appendChild(policyTable(policies, rowActions));

    return h('div', null,
      h('div', { class: 'card' },
        h('h2', { text: 'Policies' }),
        list),
      can(3) ? h('div', { class: 'card' },
        h('h2', { text: 'Apply a policy document' }),
        h('p', { text: 'JSON or YAML. A policy with the same name is updated and its version bumped; unknown keys are refused.' }),
        h('form', { onsubmit: submit },
          editor,
          h('div', { class: 'actions mt-2' },
            h('label', { class: 'check' }, dryRun, 'Dry run (validate only)'),
            h('button', { class: 'primary', type: 'submit', text: 'Apply document' }))),
        result) : null);
  }

  // ------------------------------- enrollment -------------------------------

  async function enrollmentView() {
    const tokens = await api('/api/v1/enrollment-tokens');
    const label = input({ placeholder: 'Branch office rollout' });
    const maxUses = input({ type: 'number', min: 1, max: 100000, value: 50 });
    const hours = input({ type: 'number', min: 1, max: 43200, value: 24 });
    const secret = h('pre', { class: 'result', text: state.enrollmentSecret || '' });

    const create = async event => {
      event.preventDefault();
      try {
        const created = await api('/api/v1/enrollment-tokens', {
          method: 'POST',
          body: { label: label.value.trim() || null, maxUses: Number(maxUses.value), expiresInHours: Number(hours.value) }
        });
        state.enrollmentSecret =
          `Token (shown once): ${created.token}\n\n` +
          `Becetti.Security.App.exe --enroll ${window.location.origin} ${created.token}\n\n` +
          `Expires ${fmtDate(created.expiresAt)}, ${created.maxUses} use(s).`;
        notify('ok', 'Enrollment token created. Copy it now; it is not shown again.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const revoke = async id => {
      if (!window.confirm('Revoke this token? Endpoints that have not enrolled yet will be refused.')) return;
      try {
        await api(`/api/v1/enrollment-tokens/${id}`, { method: 'DELETE' });
        notify('ok', 'Token revoked.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const rows = tokens.map(t => [
      t.label || '—',
      h('span', { class: 'mono', text: t.prefix }),
      `${t.uses} / ${t.maxUses}`,
      fmtDate(t.expiresAt),
      t.revokedAt ? badge('revoked', 'bad') : badge('active', 'ok'),
      can(3) && !t.revokedAt ? h('button', { type: 'button', class: 'danger', text: 'Revoke', onclick: () => revoke(t.id) }) : '—'
    ]);

    return h('div', null,
      can(3) ? h('div', { class: 'card' },
        h('h2', { text: 'Create an enrollment token' }),
        h('form', { class: 'grid', onsubmit: create },
          field('Label', label),
          field('Maximum uses', maxUses),
          field('Valid for (hours)', hours),
          h('div', { class: 'field' }, h('button', { class: 'primary', type: 'submit', text: 'Create token' }))),
        state.enrollmentSecret ? secret : null) : null,
      h('div', { class: 'card' },
        h('h2', { text: 'Enrollment tokens' }),
        table(['Label', 'Prefix', 'Uses', 'Expires', 'State', 'Actions'], rows, 'No enrollment token yet.')));
  }

  // ------------------------------- compliance -------------------------------

  async function complianceView() {
    const evidence = await api('/api/v1/compliance/evidence');
    const framework = h('select', null, ['CIS', 'ISO27001', 'SOC2', 'NIST', 'GDPR'].map(value =>
      h('option', { value, text: value })));
    const verification = h('pre', { class: 'result', text: '' });

    const generate = async event => {
      event.preventDefault();
      try {
        await api('/api/v1/compliance/evidence', { method: 'POST', body: { framework: framework.value, deviceRecordId: null } });
        notify('ok', 'Evidence bundle generated.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const verify = async id => {
      try {
        const result = await api(`/api/v1/compliance/evidence/${id}/verify`);
        verification.textContent = JSON.stringify(result, null, 2);
      } catch (error) {
        fail(error);
      }
    };

    const rows = evidence.map(e => [
      fmtDate(e.generatedAt),
      badge(e.framework, 'info'),
      `${e.score}/100`,
      `${e.passCount} pass / ${e.failCount} fail / ${e.notMeasuredCount} not measured`,
      h('span', { class: 'mono', text: (e.sha256 || '').slice(0, 16) + '…' }),
      h('div', { class: 'actions' },
        h('button', { type: 'button', text: 'Verify', onclick: () => verify(e.id) }),
        h('button', { type: 'button', text: 'JSON', onclick: () => download(`/api/v1/compliance/evidence/${e.id}/json`, 'evidence.json').catch(fail) }),
        h('button', { type: 'button', text: 'PDF', onclick: () => download(`/api/v1/compliance/evidence/${e.id}/pdf`, 'evidence.pdf').catch(fail) }))
    ]);

    return h('div', null,
      can(3) ? h('div', { class: 'card' },
        h('h2', { text: 'Generate evidence' }),
        h('p', { text: 'A bundle lists the controls that were checked and the values observed on the endpoints. It is not a certification.' }),
        h('form', { class: 'grid', onsubmit: generate },
          field('Framework', framework),
          h('div', { class: 'field' }, h('button', { class: 'primary', type: 'submit', text: 'Generate' })))) : null,
      h('div', { class: 'card' },
        h('h2', { text: 'Evidence bundles' }),
        table(['Generated', 'Framework', 'Score', 'Controls', 'SHA-256', 'Actions'], rows, 'No bundle yet.'),
        verification));
  }

  // ------------------------------- service level -------------------------------

  async function slaView() {
    const period = h('select', { onchange: () => { state.slaDays = Number(period.value); loadView(); } },
      [7, 30, 90].map(days => h('option', {
        value: String(days),
        selected: String(days) === String(state.slaDays || 30),
        text: `Last ${days} days`
      })));
    state.slaDays = Number(period.value) || 30;

    const report = await api(`/api/v1/sla?days=${state.slaDays}`);
    const percent = value => (value === null || value === undefined ? '—' : `${value} %`);
    const met = result => (result.met === null || result.met === undefined
      ? badge('not measured')
      : result.met ? badge('met', 'ok') : badge('missed', 'bad'));

    const objectives = table(['Objective', 'Target', 'Measured', 'Result', 'Based on', 'How it was measured'],
      report.results.map(result => [
        result.title,
        percent(result.target),
        percent(result.measured),
        met(result),
        String(result.sampleSize),
        result.detail
      ]), 'No objective is defined.');

    const breaches = table(['What', 'Subject', 'Severity', 'Since', 'Waiting', 'Allowed', 'State'],
      report.breaches.map(breach => [
        breach.kind.replace(/_/g, ' '),
        breach.subject,
        breach.severity || '—',
        fmtDate(breach.since),
        `${Math.round(breach.ageMinutes)} min`,
        `${Math.round(breach.allowedMinutes)} min`,
        breach.open ? badge('open', 'bad') : badge('closed', 'ok')
      ]), 'Nothing has missed its objective.');

    const exportFile = format =>
      download(`/api/v1/sla/export?format=${format}&days=${state.slaDays}`, `service-level.${format}`).catch(fail);
    const admin = can(3);
    const summary = report.compliant
      ? 'Every objective that could be measured was met.'
      : 'One or more objectives were missed.';

    return h('div', null,
      h('div', { class: 'card' },
        h('div', { class: 'grid' },
          field('Period', period),
          h('div', { class: 'field actions' },
            admin ? h('button', { type: 'button', text: 'CSV', onclick: () => exportFile('csv') }) : null,
            admin ? h('button', { type: 'button', text: 'PDF', onclick: () => exportFile('pdf') }) : null)),
        h('p', { text: `Plan: ${report.plan}. ${summary} ${report.breachCount} breach(es) in this period.` })),
      h('div', { class: 'card' }, h('h2', { text: 'Objectives' }), objectives),
      h('div', { class: 'card' }, h('h2', { text: 'Breaches' }), breaches));
  }

  // ------------------------------- audit -------------------------------

  async function auditView(cursor) {
    const action = input({ placeholder: 'policy.create' });
    const from = input({ type: 'datetime-local' });
    const to = input({ type: 'datetime-local' });
    const result = h('div');

    const query = extra => {
      const q = new URLSearchParams();
      if (action.value.trim()) q.set('action', action.value.trim());
      if (from.value) q.set('from', new Date(from.value).toISOString());
      if (to.value) q.set('to', new Date(to.value).toISOString());
      if (extra) q.set('cursor', extra);
      q.set('limit', '50');
      return q.toString();
    };

    const load = async extra => {
      try {
        const page = await api('/api/v1/audit?' + query(extra));
        if (!extra) clear(result);
        result.appendChild(table(['Time', 'Action', 'User', 'IP', 'Detail'],
          page.items.map(item => [
            fmtDate(item.timestamp),
            badge(item.action, 'info'),
            item.userEmail || '—',
            item.ipAddress || '—',
            item.detail || '—'
          ]), 'No event matches the filter.'));
        if (page.nextCursor) {
          result.appendChild(h('div', { class: 'actions mt-2' },
            h('button', { type: 'button', text: 'Load older events', onclick: () => load(page.nextCursor) })));
        }
      } catch (error) {
        fail(error);
      }
    };

    const exportFile = format => {
      const q = new URLSearchParams();
      q.set('format', format);
      if (action.value.trim()) q.set('action', action.value.trim());
      if (from.value) q.set('from', new Date(from.value).toISOString());
      if (to.value) q.set('to', new Date(to.value).toISOString());
      download('/api/v1/audit/export?' + q.toString(), `audit.${format}`).catch(fail);
    };

    await load(cursor);

    return h('div', null,
      h('div', { class: 'card' },
        h('form', { class: 'grid', onsubmit: event => { event.preventDefault(); load(); } },
          field('Action', action),
          field('From', from),
          field('To', to),
          h('div', { class: 'field actions' },
            h('button', { class: 'primary', type: 'submit', text: 'Filter' }),
            h('button', { type: 'button', text: 'CSV', onclick: () => exportFile('csv') }),
            h('button', { type: 'button', text: 'PDF', onclick: () => exportFile('pdf') })))),
      h('div', { class: 'card' }, h('h2', { text: 'Audit trail' }), result));
  }

  // ------------------------------- billing -------------------------------

  async function billingView() {
    const billing = await billingSummary();
    if (!billing) return h('div', { class: 'card' }, h('p', { text: 'Billing is not available for this account.' }));
    const seats = input({ type: 'number', min: 1, max: 100000, value: String(Math.max(billing.seats || 1, 1)) });
    const owner = can(4);

    const start = async (path, body) => {
      try {
        const result = await api(path, { method: 'POST', body });
        if (result && result.url) window.location.assign(result.url);
      } catch (error) {
        fail(error);
      }
    };

    return h('div', null,
      subscriptionBanner(billing),
      h('div', { class: 'card' },
        h('h2', { text: 'Subscription' }),
        h('div', { class: 'kv' },
          h('div', null, h('span', { text: 'Plan' }), h('strong', { text: billing.plan })),
          h('div', null, h('span', { text: 'Status' }), h('strong', { text: billing.status })),
          h('div', null, h('span', { text: 'Seats used' }), h('strong', { text: `${billing.seatsUsed} / ${billing.enforced ? billing.seats : '∞'}` })),
          h('div', null, h('span', { text: 'Current period ends' }), h('strong', { text: fmtDate(billing.currentPeriodEndsAt) })))),
      h('div', { class: 'card' },
        h('h2', { text: 'Seats' }),
        billing.configured
          ? (owner
              ? h('div', null,
                  h('form', { class: 'grid', onsubmit: event => { event.preventDefault(); start('/api/v1/billing/checkout', { seats: Number(seats.value) }); } },
                    field('Seats', seats),
                    h('div', { class: 'field actions' },
                      h('button', { class: 'primary', type: 'submit', text: 'Buy seats' }),
                      billing.hasCustomer ? h('button', { type: 'button', text: 'Manage in Stripe', onclick: () => start('/api/v1/billing/portal') }) : null)))
              : h('p', { text: 'Only the owner of the organization can change the subscription.' }))
          : h('p', { text: 'Stripe is not configured on this server, so seats cannot be purchased here.' })),
      !billing.enforced ? h('div', { class: 'card' },
        h('p', { text: 'This organization has no subscription record yet, so no seat limit and no suspension apply.' })) : null);
  }

  // ------------------------------- settings -------------------------------

  async function settingsView() {
    const organizationId = state.organizationId;
    const [settings, members, keys] = await Promise.all([
      api(`/api/v1/organizations/${organizationId}/settings`),
      api(`/api/v1/organizations/${organizationId}/members`),
      safe(api('/api/v1/api-keys'), [])
    ]);

    const supportEmail = input({ type: 'email', value: settings.supportEmail || '' });
    const supportUrl = input({ value: settings.supportUrl || '' });
    const retention = input({ type: 'number', min: 1, max: 3650, value: String(settings.retentionDays) });
    const sharing = h('input', { type: 'checkbox', checked: settings.threatSharingOptIn });

    const save = async event => {
      event.preventDefault();
      try {
        await api(`/api/v1/organizations/${organizationId}/settings`, {
          method: 'PUT',
          body: {
            supportEmail: supportEmail.value.trim() || null,
            supportUrl: supportUrl.value.trim() || null,
            retentionDays: Number(retention.value),
            threatSharingOptIn: sharing.checked
          }
        });
        notify('ok', 'Settings saved.');
      } catch (error) {
        fail(error);
      }
    };

    const memberEmail = input({ type: 'email', placeholder: 'analyst@example.com' });
    const memberRole = h('select', null, ['Viewer', 'Analyst', 'Admin'].map(role => h('option', { value: role, text: role })));
    const addMember = async event => {
      event.preventDefault();
      try {
        await api(`/api/v1/organizations/${organizationId}/members`, {
          method: 'POST',
          body: { email: memberEmail.value.trim(), role: memberRole.value }
        });
        notify('ok', 'Member added.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const keyName = input({ placeholder: 'SIEM integration' });
    const keyScopes = h('select', null, ['read', 'write', 'admin'].map(scope => h('option', { value: scope, text: scope })));
    const createdKey = h('pre', { class: 'result', text: '' });
    const createKey = async event => {
      event.preventDefault();
      try {
        const created = await api('/api/v1/api-keys', { method: 'POST', body: { name: keyName.value.trim(), scopes: keyScopes.value } });
        createdKey.textContent = `API key (shown once): ${created.key}`;
        notify('ok', 'API key created. Copy it now.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };
    const revokeKey = async id => {
      if (!window.confirm('Revoke this API key? Integrations using it stop working immediately.')) return;
      try {
        await api(`/api/v1/api-keys/${id}`, { method: 'DELETE' });
        notify('ok', 'API key revoked.');
        loadView(true);
      } catch (error) {
        fail(error);
      }
    };

    const newOrgName = input({ placeholder: 'Acme Managed Services', minlength: 2 });
    const newOrgParent = h('select', null,
      h('option', { value: '', text: 'None (top level)' }),
      state.organizations.map(o => h('option', { value: o.id, text: o.name })));
    const createOrganization = async event => {
      event.preventDefault();
      const name = newOrgName.value.trim();
      if (name.length < 2) {
        notify('error', 'An organization name needs at least 2 characters.');
        return;
      }
      try {
        const created = await api('/api/v1/organizations', {
          method: 'POST',
          body: { name, parentOrganizationId: newOrgParent.value || null }
        });
        state.organizations = await api('/api/v1/organizations');
        state.organizationId = created.id;
        sessionStorage.setItem(STORAGE.organization, state.organizationId);
        state.enrollmentSecret = null;
        state.notice = { kind: 'ok', text: `Organization "${created.name}" created. You are its owner.` };
        render(true);
      } catch (error) {
        fail(error);
      }
    };

    return h('div', null,
      h('div', { class: 'card' },
        h('h2', { text: 'Organization' }),
        h('form', { class: 'grid', onsubmit: save },
          field('Support e-mail', supportEmail),
          field('Support URL', supportUrl),
          field('Telemetry retention (days)', retention),
          h('div', { class: 'field' }, h('label', { class: 'check' }, sharing, 'Share anonymous indicator sightings')),
          can(3) ? h('div', { class: 'field' }, h('button', { class: 'primary', type: 'submit', text: 'Save' })) : null)),
      h('div', { class: 'card' },
        h('h2', { text: 'Members' }),
        table(['E-mail', 'Role', 'Since'], members.map(m => [m.email, badge(m.role, 'info'), fmtDate(m.createdAt)]), 'No member.'),
        can(3) ? h('form', { class: 'grid mt-3', onsubmit: addMember },
          field('E-mail of a registered account', memberEmail),
          field('Role', memberRole),
          h('div', { class: 'field' }, h('button', { type: 'submit', text: 'Add member' }))) : null),
      h('div', { class: 'card' },
        h('h2', { text: 'API keys' }),
        table(['Name', 'Prefix', 'Scopes', 'Created', 'Last used', 'Actions'],
          keys.map(k => [k.name, h('span', { class: 'mono', text: k.prefix }), k.scopes, fmtDate(k.createdAt), fmtAgo(k.lastUsedAt),
            k.revokedAt ? badge('revoked', 'bad') : (can(3) ? h('button', { type: 'button', class: 'danger', text: 'Revoke', onclick: () => revokeKey(k.id) }) : '—')]),
          'No API key.'),
        can(3) ? h('form', { class: 'grid mt-3', onsubmit: createKey },
          field('Name', keyName),
          field('Scopes', keyScopes),
          h('div', { class: 'field' }, h('button', { type: 'submit', text: 'Create key' }))) : null,
        createdKey),
      h('div', { class: 'card' },
        h('h2', { text: 'New organization' }),
        h('p', { class: 'muted', text: 'Creates another tenant under this account. A parent is only accepted when you administer it.' }),
        h('form', { class: 'grid', onsubmit: createOrganization },
          field('Name', newOrgName),
          field('Parent organization', newOrgParent),
          h('div', { class: 'field' }, h('button', { type: 'submit', text: 'Create organization' })))));
  }

  // ------------------------------- start -------------------------------

  if (state.accessToken) bootstrap();
  else completeSsoReturn().then(handled => { if (!handled) render(); }, () => render());
})();
