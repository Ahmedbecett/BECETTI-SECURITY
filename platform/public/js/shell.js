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
  };

  const appHost = h('main.content', { id: 'content' });
  const navHost = h('nav.nav', { 'aria-label': 'Main navigation' });
  const topbarTitles = h('div.topbar__titles');
  const pickerHost = h('div.workspace-picker');

  const shell = h('div.shell', { dataset: { nav: 'open' } },
    navHost,
    h('div.main', null,
      h('header.topbar', null,
        topbarTitles,
        h('div.topbar__spacer'),
        pickerHost),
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
    await refreshChrome(true);
  }

  /** Update badge counts and the workspace plan chip from live data. */
  async function refreshChrome(silent = false) {
    try {
      const overview = await api.get('/dashboard/overview', { hours: 24 });
      state.badges.incidents = overview.incidents?.open ?? 0;
      state.badges.detections = overview.detections?.total ?? 0;
      state.posture = overview.posture?.avgScore ?? null;
      paintBadges();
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

  return { start, go, state, refreshChrome, shell };
}
