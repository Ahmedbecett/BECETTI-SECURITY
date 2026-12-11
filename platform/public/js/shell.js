/**
 * Application shell: navigation, workspace picker, page router.
 *
 * The navigation groups mirror the desktop agent's NavigationView so an
 * administrator who knows the app already knows the console. Routing is a
 * hash router — the console is served as static files with no server-side
 * route awareness beyond the SPA fallback, so hash routing is the only form
 * that survives a hard refresh at any depth.
 */
import { h, clear, mount, icon } from './dom.js';
import { ICONS } from './icons.js';
import { api, switchWorkspace, logout, rememberWorkspace, storedWorkspace } from './api.js';
import { notifyError, notifyOk, statusPill } from './ui.js';

/** Route table. `badge` is filled in from live data by refreshChrome(). */
export const ROUTES = [
  { group: 'Command & Protection', id: 'overview', label: 'Overview', icon: 'dashboard', load: () => import('./pages/overview.js') },
  { group: 'Command & Protection', id: 'devices', label: 'Devices', icon: 'devices', load: () => import('./pages/devices.js') },
  { group: 'Command & Protection', id: 'detections', label: 'Detections', icon: 'shieldAlert', badge: 'detections', load: () => import('./pages/detections.js') },
  { group: 'Command & Protection', id: 'incidents', label: 'Incidents', icon: 'alert', badge: 'incidents', load: () => import('./pages/incidents.js') },

  { group: 'Operations', id: 'policies', label: 'Policies', icon: 'policy', load: () => import('./pages/policies.js') },
  { group: 'Operations', id: 'playbooks', label: 'Playbooks', icon: 'playbooks', load: () => import('./pages/playbooks.js') },
  { group: 'Operations', id: 'hunt', label: 'Threat hunting', icon: 'hunt', load: () => import('./pages/hunt.js') },
  { group: 'Operations', id: 'risk', label: 'Exposure & red team', icon: 'bolt', load: () => import('./pages/risk.js') },
  { group: 'Operations', id: 'patching', label: 'Patching', icon: 'download', load: () => import('./pages/patching.js') },
  { group: 'Operations', id: 'reports', label: 'Reports', icon: 'reports', load: () => import('./pages/reports.js') },

  { group: 'Governance', id: 'compliance', label: 'Compliance', icon: 'compliance', load: () => import('./pages/compliance.js') },
  { group: 'Governance', id: 'intel', label: 'Threat intel', icon: 'intel', load: () => import('./pages/intel.js') },
  { group: 'Data protection', id: 'guard', label: 'AI & data guard', icon: 'lock', load: () => import('./pages/guard.js') },
  { group: 'Data protection', id: 'exposure', label: 'Unified exposure (XDR)', icon: 'activity', load: () => import('./pages/exposure.js') },
  { group: 'Data protection', id: 'access', label: 'Zero-trust access', icon: 'unlock', load: () => import('./pages/access.js') },

  { group: 'Commercial', id: 'usage', label: 'Billing & usage', icon: 'reports', load: () => import('./pages/billing.js') },
  { group: 'Commercial', id: 'branding', label: 'Branding', icon: 'tag', load: () => import('./pages/branding.js') },

  { group: 'Workspace', id: 'team', label: 'Team & access', icon: 'team', load: () => import('./pages/team.js') },
  { group: 'Workspace', id: 'settings', label: 'Settings', icon: 'settings', load: () => import('./pages/settings.js') },

  // ---- Enterprise SOC command centre (reference PARTS 1–15) ----
  { group: 'Command Centre', id: 'soc', label: 'Command Centre', icon: 'activity', load: () => import('./pages/soc.js') },
  { group: 'Command Centre', id: 'socnetwork', label: 'Network Security Center', icon: 'intel', load: () => import('./pages/socnetwork.js') },
  // KPI detail pages (reachable from the cards; hidden from the sidebar).
  { group: 'Command Centre', id: 'soc-kpi-detections', label: 'New Detections', icon: 'shieldAlert', hidden: true, load: () => import('./pages/socview.js') },
  { group: 'Command Centre', id: 'soc-kpi-prevented', label: 'Prevented Attacks', icon: 'shield', hidden: true, load: () => import('./pages/socview.js') },
  { group: 'Command Centre', id: 'soc-kpi-leads', label: 'Hunting Leads Generated', icon: 'hunt', hidden: true, load: () => import('./pages/socview.js') },
  { group: 'Command Centre', id: 'soc-kpi-leads-progress', label: 'Hunting Leads Investigated', icon: 'reports', hidden: true, load: () => import('./pages/socview.js') },
  { group: 'Command Centre', id: 'soc-kpi-remediated', label: 'Remediated Detections', icon: 'bolt', hidden: true, load: () => import('./pages/socview.js') },
  { group: 'Command Centre', id: 'soc-kpi-score', label: 'CrowdScore', icon: 'activity', hidden: true, load: () => import('./pages/socview.js') },

  { group: 'Visibility', id: 'vis-event', label: 'Security Event', icon: 'shieldAlert', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-endpoint', label: 'Endpoint', icon: 'devices', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-network', label: 'Network', icon: 'intel', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-identity', label: 'Identity', icon: 'unlock', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-cloud', label: 'Cloud', icon: 'lock', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-server', label: 'Server', icon: 'devices', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-threat', label: 'Threat', icon: 'bolt', load: () => import('./pages/socview.js') },
  { group: 'Visibility', id: 'vis-asset', label: 'Asset', icon: 'dashboard', load: () => import('./pages/socview.js') },

  { group: 'Network', id: 'net-traffic', label: 'Traffic Analytics', icon: 'activity', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-incoming', label: 'Incoming Connections', icon: 'intel', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-outgoing', label: 'Outgoing Connections', icon: 'intel', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-dns', label: 'DNS Monitoring', icon: 'intel', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-ipintel', label: 'IP Intelligence', icon: 'intel', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-suspicious', label: 'Suspicious Connections', icon: 'alert', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-anomalies', label: 'Anomalies', icon: 'bolt', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-threats', label: 'Threat Detection', icon: 'shieldAlert', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-bandwidth', label: 'Bandwidth', icon: 'activity', load: () => import('./pages/socview.js') },
  { group: 'Network', id: 'net-events', label: 'Event History', icon: 'reports', load: () => import('./pages/socview.js') },

  { group: 'Assets', id: 'assets-all', label: 'All Assets', icon: 'devices', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-active', label: 'Active Assets', icon: 'devices', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-protected', label: 'Protected Assets', icon: 'shield', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-servers', label: 'Servers', icon: 'devices', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-endpoints', label: 'Endpoints', icon: 'devices', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-cloud', label: 'Cloud Assets', icon: 'lock', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-vulnerable', label: 'Vulnerable Assets', icon: 'alert', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-highrisk', label: 'High-Risk Assets', icon: 'bolt', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-inventory', label: 'Asset Inventory', icon: 'dashboard', load: () => import('./pages/socview.js') },
  { group: 'Assets', id: 'assets-history', label: 'Security History', icon: 'reports', load: () => import('./pages/socview.js') },

  { group: 'Security Modules', id: 'malware-analysis', label: 'Malware Analysis', icon: 'shieldAlert', load: () => import('./pages/socview.js') },
  { group: 'Security Modules', id: 'defender', label: 'Microsoft Defender', icon: 'shield', load: () => import('./pages/socview.js') },
  { group: 'Security Modules', id: 'yara', label: 'YARA Engine', icon: 'hunt', load: () => import('./pages/socview.js') },

  // ---- Engine analytics dashboards (the 15 security domains) ----
  { group: 'Engine Analytics', id: 'eng-ai', label: 'AI Cybersecurity', icon: 'activity', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-malware', label: 'Malware Protection', icon: 'shieldAlert', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-realtime', label: 'Real-Time Protection', icon: 'bolt', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-firewall', label: 'Firewall Center', icon: 'shield', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-network', label: 'Network Security', icon: 'intel', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-ransomware', label: 'Anti-Ransomware', icon: 'lock', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-vuln', label: 'Vulnerabilities', icon: 'alert', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-privacy', label: 'Privacy & Identity', icon: 'unlock', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-web', label: 'Web Protection', icon: 'intel', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-intel', label: 'Threat Intelligence', icon: 'intel', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-forensics', label: 'Digital Forensics', icon: 'hunt', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-incident', label: 'Incident Response', icon: 'alert', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-email', label: 'Email Security', icon: 'reports', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-system', label: 'System Security', icon: 'settings', load: () => import('./pages/engineview.js') },
  { group: 'Engine Analytics', id: 'eng-enterprise', label: 'Enterprise Security', icon: 'dashboard', load: () => import('./pages/engineview.js') },
];

const PAGE_TITLES = {
  overview: ['Overview', 'Fleet posture, active threats and response status across every protected endpoint.'],
  devices: ['Devices', 'Every endpoint enrolled in this workspace, with isolation and response controls.'],
  detections: ['Detections', 'What the detection engine has matched across this workspace.'],
  incidents: ['Incidents', 'Correlated security events grouped for investigation and response.'],
  policies: ['Policies', 'Configuration pushed to endpoints — hardening, blocking and agent behaviour.'],
  playbooks: ['Playbooks', 'Automated response: trigger on a detection, act on the endpoint.'],
  hunt: ['Threat hunting', 'Ask questions of the fleet and search telemetry directly.'],
  risk: ['Exposure & red team', 'Proof of what an attacker could reach, and the hole that let them.'],
  guard: ['AI & data guard', 'Stop secrets leaving through AI tools, and deepfakes in live calls.'],
  exposure: ['Unified exposure (XDR)', 'One story from the email, the sign-in and the endpoint — not three alerts.'],
  reports: ['Reports', 'Evidence for auditors, insurers and customers.'],
  compliance: ['Compliance', 'Measure and track the controls this workspace actually satisfies.'],
  patching: ['Patch management', 'Which machines are still exposed to a known CVE, and the rollout that closes it.'],
  access: ['Zero-trust access', 'Access follows device posture, not network location. Denied by default.'],
  usage: ['Billing & usage', 'What this fleet costs, and the evidence behind every invoice line.'],
  branding: ['Branding', 'Make the console and the reports look like yours.'],
  intel: ['Threat intel', 'Indicators, feeds and reputation data feeding the detection engine.'],
  team: ['Team & access', 'Who can reach this workspace and what they may do.'],
  settings: ['Settings', 'Workspace configuration, plan, branding and audit trail.'],
};

export function createShell({ container, onSignOut }) {
  const state = {
    me: null,
    tenant: null,
    workspaces: [],
    route: null,
    badges: { detections: 0, incidents: 0 },
    navOpen: true,
    engines: { active: 0, total: 0 },
  };

  const appHost = h('main.content', { id: 'content' });
  const navHost = h('nav.nav', { 'aria-label': 'Main navigation' });
  const topbarTitles = h('div.topbar__titles');
  const pickerHost = h('div.workspace-picker');

  const commandRow = h('div.cmd-header', { 'aria-label': 'Command header' });

  const shell = h('div.shell', { dataset: { nav: 'open' } },
    navHost,
    h('div.main', null,
      h('header.topbar', null,
        commandRow,
        h('div.topbar__context', null,
          topbarTitles,
          h('div.topbar__spacer'),
          pickerHost)),
      appHost));

  /** Load /auth/me plus the workspace list, then paint the shell. */
  async function bootstrap() {
    const [me, workspaces] = await Promise.all([
      api.get('/auth/me'),
      api.get('/auth/workspaces'),
    ]);
    state.me = me;
    state.workspaces = Array.isArray(workspaces) ? workspaces : (workspaces.workspaces ?? []);

    // The persisted workspace is only a hint: the server is the authority on
    // which tenant this session is actually bound to.
    const currentId = me.currentTenant?.id ?? me.tenant?.id ?? storedWorkspace();
    state.tenant = state.workspaces.find((w) => w.id === currentId) ?? state.workspaces[0] ?? null;
    if (state.tenant) rememberWorkspace(state.tenant.id);

    renderNav();
    renderPicker();
    renderCommandHeader();
    await refreshChrome(true);
  }

  /** Update badge counts and the workspace plan chip from live data. */
  async function refreshChrome(silent = false) {
    try {
      const [overview, coverage] = await Promise.all([
        api.get('/dashboard/overview', { hours: 24 }),
        api.get('/dashboard/coverage', { days: 30 }).catch(() => null),
      ]);
      state.badges.incidents = overview.incidents?.open ?? 0;
      state.badges.detections = overview.detections?.total ?? 0;
      state.posture = overview.posture?.avgScore ?? null;
      if (coverage?.summary) {
        state.engines.active = coverage.summary.enginesActive ?? 0;
        state.engines.total = coverage.summary.enginesTotal ?? state.engines.active;
      }
      paintBadges();
      paintCommandHeader();
      if (state.route?.id === 'overview') {
        // Overview is already on screen; let it re-render itself.
        document.dispatchEvent(new CustomEvent('becetti:overview-refresh', { detail: overview }));
      }
    } catch {
      if (!silent) notifyError('Live counts unavailable', 'Could not load the dashboard summary.');
    }
  }

  function paintBadges() {
    for (const route of ROUTES) {
      if (!route.badge) continue;
      const badge = navHost.querySelector(`[data-badge="${route.id}"]`);
      if (!badge) continue;
      const count = state.badges[route.badge] ?? 0;
      badge.textContent = count > 99 ? '99+' : String(count);
      badge.style.display = count > 0 ? 'inline-block' : 'none';
    }
  }

  function renderNav() {
    clear(navHost);

    const brand = h('div.nav__brand', null,
      h('div.nav__mark', null, 'B'),
      h('div.nav__wordmark', null,
        h('strong', null, 'BECETTI'),
        h('span', null, 'SECURITY SOC')));

    const scroll = h('div.nav__scroll');
    let lastGroup = null;
    for (const route of ROUTES) {
      if (route.hidden) continue; // routable detail pages, not sidebar entries
      if (route.group !== lastGroup) {
        scroll.appendChild(h('div.nav__group', null,
          h('div.nav__group-title', null, route.group)));
        lastGroup = route.group;
      }
      const badge = route.badge
        ? h('span.nav__badge', { dataset: { badge: route.id }, style: { display: 'none' } }, '0')
        : null;

      scroll.appendChild(h('button.nav__item', {
        type: 'button',
        dataset: { route: route.id },
        onclick: () => go(route.id),
      },
        h('span.nav__icon', null, icon(ICONS[route.icon] ?? ICONS.dashboard)),
        h('span.nav__label', null, route.label),
        badge));
    }

    const footer = h('div.nav__footer', null,
      h('div.row', { style: { justifyContent: 'space-between', gap: '8px' } },
        h('div.truncate', { style: { minWidth: 0 } },
          h('div.truncate', { style: { color: 'var(--text-secondary)', fontSize: '12px' } },
            state.me?.user?.displayName ?? state.me?.user?.email ?? ''),
          h('div.truncate', { style: { fontSize: '11px' } },
            state.tenant?.name ?? '')),
        h('button.btn.btn--ghost.btn--icon', {
          type: 'button', title: 'Sign out', 'aria-label': 'Sign out',
          onclick: async () => {
            await logout();
            onSignOut?.();
          },
        }, icon(ICONS.logout, 16))),
      h('button.nav__toggle', {
        type: 'button',
        'aria-label': 'Collapse navigation',
        onclick: () => {
          state.navOpen = !state.navOpen;
          shell.dataset.nav = state.navOpen ? 'open' : 'collapsed';
          navHost.querySelector('.nav__toggle').setAttribute('aria-label',
            state.navOpen ? 'Collapse navigation' : 'Expand navigation');
        },
      }, icon(ICONS.chevronDown, 14)));

    navHost.append(brand, scroll, footer);
    paintBadges();
  }

  function renderPicker() {
    clear(pickerHost);
    const current = state.tenant;

    const button = h('button.workspace-picker__button', {
      type: 'button',
      'aria-haspopup': 'menu',
      'aria-expanded': 'false',
      onclick: (event) => {
        event.stopPropagation();
        toggleMenu();
      },
    },
      icon(ICONS.building, 16),
      h('span.workspace-picker__name', null, current?.name ?? 'No workspace'),
      icon(ICONS.chevronDown, 14));

    let menu = null;

    const closeMenu = () => {
      menu?.remove();
      menu = null;
      button.setAttribute('aria-expanded', 'false');
      document.removeEventListener('click', onDocClick);
    };
    const onDocClick = () => closeMenu();

    function toggleMenu() {
      if (menu) return closeMenu();
      button.setAttribute('aria-expanded', 'true');
      menu = h('div.workspace-picker__menu', { role: 'menu' });

      // Direct memberships first; partner-managed customers grouped beneath,
      // exactly as the API orders them.
      const direct = state.workspaces.filter((w) => !w.partnerName && !w.partner_name);
      const viaPartner = state.workspaces.filter((w) => w.partnerName || w.partner_name);

      const option = (ws) => h('button.workspace-option', {
        type: 'button', role: 'menuitemradio',
        'aria-checked': String(ws.id === state.tenant?.id),
        onclick: async () => {
          closeMenu();
          if (ws.id === state.tenant?.id) return;
          try {
            const tenant = await switchWorkspace(ws.id);
            state.tenant = { ...ws, ...tenant };
            await bootstrap();
            await go(state.route?.id ?? 'overview', { force: true });
            notifyOk('Workspace switched', `You are now working in ${tenant.name}.`);
          } catch (err) {
            notifyError('Could not switch workspace', err.message);
          }
        },
      },
        icon(ICONS.building, 16),
        h('div.workspace-option__meta', null,
          h('strong', null, ws.name),
          h('span', null, [ws.role ?? ws.partnerRole ?? 'member', ws.plan].filter(Boolean).join(' · '))),
        ws.id === state.tenant?.id ? icon(ICONS.check, 16) : null);

      if (direct.length) {
        menu.append(h('div.nav__group-title', { style: { padding: '8px 12px 4px' } }, 'Your workspaces'));
        direct.forEach((ws) => menu.append(option(ws)));
      }
      if (viaPartner.length) {
        menu.append(h('div.nav__group-title', { style: { padding: '12px 12px 4px' } }, 'Managed by your provider'));
        viaPartner.forEach((ws) => menu.append(option(ws)));
      }
      if (menu.childElementCount === 0) {
        menu.append(h('p.small.muted', { style: { padding: '12px' } }, 'No workspaces available.'));
      }

      pickerHost.appendChild(menu);
      setTimeout(() => document.addEventListener('click', onDocClick), 0);
    }

    pickerHost.append(button);
  }

  /** Navigate to a route by id. */
  async function go(routeId, { force = false } = {}) {
    const route = ROUTES.find((r) => r.id === routeId) ?? ROUTES[0];
    if (!force && state.route?.id === route.id && appHost.firstChild) return;
    state.route = route;

    location.hash = `#/${route.id}`;
    for (const item of navHost.querySelectorAll('.nav__item')) {
      if (item.dataset.route === route.id) item.setAttribute('aria-current', 'page');
      else item.removeAttribute('aria-current');
    }
    for (const pill of commandRow.querySelectorAll('.cmd-pill')) {
      if (pill.dataset.route === route.id) pill.classList.add('cmd-pill--active');
      else pill.classList.remove('cmd-pill--active');
    }

    const [title, subtitle] = PAGE_TITLES[route.id] ?? [route.label, ''];
    clear(topbarTitles).append(
      h('h1', null, title),
      subtitle ? h('p', null, subtitle) : null);
    document.title = `${title} · BECETTI SECURITY`;

    appHost.scrollTop = 0;
    appHost.setAttribute('aria-busy', 'true');

    try {
      const module = await route.load();
      clear(appHost);
      const page = h('div.page');
      appHost.appendChild(page);
      await module.render(page, {
        state,
        navigate: go,
        refreshChrome,
        reload: () => go(route.id, { force: true }),
      });
    } catch (err) {
      clear(appHost);
      appHost.appendChild(h('div.page', null,
        h('div.banner.banner--danger', { role: 'alert' },
          `Could not load this screen: ${err.message}`)));
    } finally {
      appHost.removeAttribute('aria-busy');
    }
  }

  function routeFromHash() {
    const id = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
    return ROUTES.some((r) => r.id === id) ? id : 'overview';
  }

  async function start() {
    mount(container, shell);
    try {
      await bootstrap();
    } catch (err) {
      onSignOut?.();
      throw err;
    }
    window.addEventListener('hashchange', () => go(routeFromHash()));
    await go(routeFromHash(), { force: true });
  }

  /**
   * Command header (spec section 2): quick-search with Ctrl+K, segmented
   * navigation pills with live counts, live engine-health badge, theme
   * toggle, unread-threat bell and the language switcher.
   */
  function renderCommandHeader() {
    clear(commandRow);

    // Left: global quick-search (Ctrl+K focuses it).
    const search = h('input.cmd-search__input', {
      type: 'search',
      placeholder: 'Search IOCs, SHA-256, IPs, Rules...',
      'aria-label': 'Global quick search',
      onkeydown: (event) => {
        if (event.key !== 'Enter') return;
        const q = search.value.trim();
        if (!q) return;
        if (/^[a-f0-9]{64}$/i.test(q)) go('intel');
        else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) go('intel');
        else {
          const match = ROUTES.find((r) => r.label.toLowerCase().includes(q.toLowerCase()));
          go(match ? match.id : 'detections');
        }
      },
    });
    const searchBox = h('div.cmd-search', null,
      h('span.cmd-search__icon', null, icon(ICONS.hunt ?? ICONS.dashboard, 14)),
      search,
      h('span.cmd-kbd', null, 'Ctrl+K'));

    // Center: segmented navigation pills (live counts).
    const pills = h('div.cmd-pills', { role: 'tablist' },
      pill('overview', 'Dashboard'),
      pill('detections', () => `Engines (${state.engines.active} Active)`),
      pill('intel', 'GeoIP & Network'),
      pill('devices', 'Endpoints & Assets'));

    // Right: engine health, theme toggle, threat bell, language switcher.
    const health = h('span.cmd-health', { dataset: { health: 'ok' } },
      h('span.cmd-health__dot'),
      h('span.cmd-health__text', null, 'All 0 Engines Online'));

    const themeBtn = h('button.btn.btn--ghost.btn--icon.cmd-icon', {
      type: 'button',
      title: 'Switch to light theme',
      'aria-label': 'Switch theme',
      onclick: () => {
        const next = document.documentElement.dataset.theme === 'light' ? 'obsidian' : 'light';
        document.documentElement.dataset.theme = next;
        try { localStorage.setItem('becetti.theme', next); } catch { /* private mode */ }
        paintCommandHeader();
      },
    }, document.documentElement.dataset.theme === 'light' ? icon(ICONS.shield, 16) : icon(ICONS.bolt, 16));

    const bellCount = (state.badges.detections ?? 0) + (state.badges.incidents ?? 0);
    const bell = h('button.btn.btn--ghost.btn--icon.cmd-icon', {
      type: 'button',
      title: 'Unread threat alerts',
      'aria-label': 'Unread threat alerts',
      onclick: () => go('incidents'),
    },
      icon(ICONS.alert, 16),
      bellCount > 0
        ? h('span.cmd-bell-badge', null, bellCount > 99 ? '99+' : String(bellCount))
        : null);

    const langBtn = h('button.btn.btn--ghost.btn--icon.cmd-icon', {
      type: 'button',
      title: 'Language',
      'aria-label': 'Language',
      onclick: (event) => {
        event.stopPropagation();
        openLangMenu();
      },
    }, h('span', null, (document.documentElement.lang || 'en').toUpperCase()));

    const right = h('div.cmd-right', null, health, themeBtn, bell, langBtn);
    commandRow.append(searchBox, pills, right);
    paintCommandHeader();
  }

  function pill(routeId, label) {
    return h('button.cmd-pill', {
      type: 'button',
      role: 'tab',
      dataset: { route: routeId },
      onclick: () => go(routeId),
    }, typeof label === 'function' ? label() : label);
  }

  function paintCommandHeader() {
    const health = commandRow.querySelector('.cmd-health');
    if (health) {
      const { active, total } = state.engines;
      const online = total > 0 && active >= total;
      health.dataset.health = online ? 'ok' : 'degraded';
      health.querySelector('.cmd-health__text').textContent = online
        ? `All ${active} Engines Online`
        : `Engine health: ${active}/${total} active`;
    }
    for (const p of commandRow.querySelectorAll('.cmd-pill')) {
      if (p.dataset.route === 'detections') {
        p.textContent = `Engines (${state.engines.active} Active)`;
      }
      if (p.dataset.route === (state.route?.id ?? 'overview')) p.classList.add('cmd-pill--active');
      else p.classList.remove('cmd-pill--active');
    }
    const bellBtn = commandRow.querySelector('.cmd-icon[aria-label="Unread threat alerts"]');
    if (bellBtn) {
      const count = (state.badges.detections ?? 0) + (state.badges.incidents ?? 0);
      let badge = bellBtn.querySelector('.cmd-bell-badge');
      if (count > 0) {
        if (!badge) {
          badge = h('span.cmd-bell-badge', null, '');
          bellBtn.appendChild(badge);
        }
        badge.textContent = count > 99 ? '99+' : String(count);
      } else badge?.remove();
    }
  }

  function openLangMenu() {
    const existing = document.querySelector('.cmd-lang-menu');
    if (existing) { existing.remove(); return; }
    const menu = h('div.cmd-lang-menu', { role: 'menu' });
    for (const [code, label] of [['en', 'English'], ['ar', 'العربية (RTL)'], ['fr', 'Français'], ['es', 'Español'], ['de', 'Deutsch'], ['tr', 'Türkçe']]) {
      menu.appendChild(h('button.cmd-lang-option', {
        type: 'button',
        role: 'menuitem',
        onclick: () => {
          document.documentElement.lang = code;
          document.documentElement.dir = code === 'ar' ? 'rtl' : 'ltr';
          try { localStorage.setItem('becetti.lang', code); } catch { /* private mode */ }
          menu.remove();
          paintCommandHeader();
        },
      }, label));
    }
    commandRow.appendChild(menu);
    setTimeout(() => document.addEventListener('click', () => menu.remove(), { once: true }), 0);
  }

  return { start, go, state, refreshChrome, shell };
}
