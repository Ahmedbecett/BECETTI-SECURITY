/**
 * Network Security Center (reference PART 11).
 *
 * Top command bar (navigation pills, search, notifications, theme, profile),
 * Traffic Overview with the reference categories (Link Clicked, Employee
 * Compromised — backed by the security-awareness integration, whose honest
 * connection status is shown when it is not connected), Threat Types donut
 * with the preserved Critical / Major / Minor / EIC labels, a Focused View
 * ring, the global map with ESTIMATED geolocation, Top Countries and the
 * Active Devices table. All values are real platform aggregates.
 */
import { h, mount, clear, num } from '../dom.js';
import { api } from '../api.js';
import { skeletonRows, errorState, statusPill, emptyState } from '../ui.js';
import {
  donut, hbars, gauge, legend, sevColor, downloadCsv, formatDay,
} from './soccharts.js';

export async function render(container, ctx) {
  const body = h('div.stack');
  mount(container, body);
  body.appendChild(skeletonRows(2, 5));

  let panels, devices, origins, kpis;
  try {
    [panels, devices, origins, kpis] = await Promise.all([
      api.get('/soc/panels'),
      api.get('/soc/panels/devices', { limit: 25 }),
      api.get('/soc/network/origins'),
      api.get('/soc/kpis'),
    ]);
  } catch (err) {
    clear(body).appendChild(errorState(err, ctx.reload));
    return;
  }
  clear(body);
  paint(body, panels, devices, origins, kpis, ctx);
}

function paint(body, panels, devices, origins, kpis, ctx) {
  // ------------------------------------------------- Command bar (PART 11.1)
  const search = h('input.input', {
    type: 'search',
    placeholder: 'Search assets, IPs, detections…',
    'aria-label': 'Search the network centre',
    oninput: () => filterDevices(search.value),
  });

  body.appendChild(h('div.soc-topbar', null,
    h('div.soc-topbar__nav', null,
      ...[['Dashboard', 'soc'], ['Visibility', 'vis-event'], ['Network', 'net-traffic'], ['Assets', 'assets-all']]
        .map(([label, route]) => h('button.cmd-pill', {
          type: 'button',
          class: route === 'socnetwork' ? 'cmd-pill--active' : '',
          onclick: () => ctx.navigate(route),
        }, label))),
    h('div.soc-topbar__search', null, search),
    h('div.soc-topbar__actions', null,
      h('button.icon-btn', {
        type: 'button', title: 'Alerts',
        onclick: () => ctx.navigate('incidents'),
      }, h('span.cmd-icon', null, '!'), h('span.soc-dot', null, '')),
      h('button.icon-btn', {
        type: 'button', title: 'Theme', onclick: () => {
          const root = document.documentElement;
          root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
        },
      }, h('span.cmd-icon', null, '◐')),
      h('button.icon-btn', { type: 'button', title: 'Profile', onclick: () => ctx.navigate('settings') },
        h('span.soc-avatar', null, String(ctx.state?.me?.email ?? 'S').slice(0, 1).toUpperCase())))));

  const cols = h('div.soc-net-grid');

  // --------------------------------------------- Traffic Overview (PART 11.2)
  // The two reference categories come from the security-awareness
  // integration; when it is not connected the panel says exactly that.
  const awareness = panels.traffic?.awareness ?? {};
  const realTraffic = panels.traffic?.byTypeByDay ?? [];
  cols.appendChild(netPanel('Traffic Overview', (host) => {
    const byType = {};
    for (const r of realTraffic) {
      const k = r.event_type ?? 'other';
      byType[k] = (byType[k] ?? 0) + r.n;
    }
    const rows = Object.entries(byType).map(([label, value]) => ({ label, value })).slice(0, 6);
    if (rows.length) {
      host.appendChild(hbars(rows, { onBar: () => ctx.navigate('net-traffic') }));
    }
    const awRows = [
      { label: 'Link Clicked', value: awareness.linkClicked ?? 0 },
      { label: 'Employee Compromised', value: awareness.employeeCompromised ?? 0 },
    ];
    host.appendChild(h('h4', null, 'Security-awareness categories'));
    host.appendChild(hbars(awRows.map((r) => ({ ...r, color: 'var(--surface-3, #334155)' })), {
      onBar: () => ctx.navigate('net-traffic'),
    }));
    if (awareness.state !== 'connected') {
      host.appendChild(h('div.banner.banner--info', null,
        `${awareness.message ?? 'Security-awareness integration not connected.'} `,
        awareness.required ? h('span.mono.dim', null, `Requires: ${awareness.required}`) : null));
    }
    host.appendChild(h('p.dim.soc-note', null,
      'Real traffic aggregates come from XDR event categories (by day). The two reference categories are shown with their true value — zero until the security-awareness feed is connected.'));
  }));

  // ------------------------------------------------- Threat Types (PART 11.3)
  cols.appendChild(netPanel('Threat Types', (host) => {
    const dist = panels.severity?.distribution ?? [];
    const map = { critical: 0, major: 0, minor: 0, eic: 0 };
    for (const r of dist) {
      const s = String(r.severity ?? '').toLowerCase();
      if (s === 'critical') map.critical += r.n;
      else if (s === 'high') map.major += r.n;
      else if (s === 'medium' || s === 'low') map.minor += r.n;
    }
    map.eic = (panels.byName ?? []).filter((r) => /eicar/i.test(r.rule_name ?? '')).reduce((s, r) => s + r.n, 0);
    host.appendChild(donut([
      { label: 'Critical', value: map.critical, color: sevColor('critical') },
      { label: 'Major', value: map.major, color: sevColor('major') },
      { label: 'Minor', value: map.minor, color: sevColor('minor') },
      { label: 'EIC', value: map.eic, color: sevColor('eic') },
    ], {
      size: 150,
      centerTop: num(map.critical + map.major + map.minor + map.eic),
      centerBottom: 'threats',
      onSlice: () => ctx.navigate('net-threats'),
    }));
    host.appendChild(h('p.dim.soc-note', null,
      'Labels preserved from the reference specification. EIC — the meaning of this label is unverified; it currently counts real EICAR test-file detections. Major maps to High severity, Minor to Medium/Low.'));
  }));

  // -------------------------------------------------- Focused View (PART 11.4)
  const focused = h('div.soc-focused');
  cols.appendChild(netPanel('Focused View', (host) => {
    const openIncidents = kpis.cards?.leadsInvestigated?.pending ?? 0;
    const crit = panels.severity?.distribution?.find((d) => d.severity === 'critical')?.n ?? 0;
    const high = panels.severity?.distribution?.find((d) => d.severity === 'high')?.n ?? 0;
    host.appendChild(gauge(kpis.cards?.crowdScore?.total ?? 0, {
      label: `CrowdScore · ${kpis.cards?.crowdScore?.level ?? ''}`,
    }));
    host.appendChild(legend([
      { label: `Critical: ${crit}`, color: sevColor('critical') },
      { label: `High: ${high}`, color: sevColor('high') },
      { label: `Leads pending: ${openIncidents}`, color: 'var(--cmd-cyan)' },
    ]));
    host.appendChild(h('div.row-actions', null,
      h('button.btn.btn--sm.btn--ghost', { type: 'button', onclick: () => ctx.navigate('soc-kpi-score') }, 'Score history →')));
    void focused;
  }));

  // ------------------------------------------------------- Global Map (11.5)
  cols.appendChild(netPanel('Global Map (estimated geolocation)', (host) => {
    const mapBox = h('div.soc-map');
    host.appendChild(mapBox);
    host.appendChild(h('p.dim.soc-note', null,
      `Geolocation is ${origins.note ?? 'estimated'} — resolved privately per deployment; no data leaves the tenant.`));
    drawWorld(mapBox, origins.origins ?? []);
    // Top countries (real grouping of resolved origins).
    const counts = {};
    for (const o of (origins.origins ?? [])) {
      const c = o.country ?? 'unknown';
      counts[c] = (counts[c] ?? 0) + 1;
    }
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 8);
    host.appendChild(h('h4', null, 'Top Countries'));
    const total = entries.reduce((s, [, v]) => s + v, 0);
    if (entries.length) {
      for (const [country, n] of entries) {
        host.appendChild(h('button.soc-hbar.soc-arc--click', {
          type: 'button', onclick: () => ctx.navigate('net-ipintel'),
        },
          h('span.soc-hbar__label', null, country === 'unknown' ? 'Unknown (no resolver attached)' : country),
          h('span.soc-hbar__track', null, h('i.meter__fill', {
            style: { width: `${Math.round((n / total) * 100)}%`, background: 'var(--cmd-cyan)' },
          })),
          h('span.mono', null, `${num(n)} (${Math.round((n / total) * 100)}%)`)));
      }
    } else {
      host.appendChild(emptyState({
        title: 'No geolocated origins',
        message: origins.note ?? 'Attach a resolver to populate estimated country data.',
        iconName: 'intel',
      }));
    }
  }));

  // --------------------------------------------------- Active Devices (11.6)
  const deviceRows = devices.rows ?? [];
  const deviceTable = h('div.soc-table-host');
  cols.appendChild(netPanel('Active Devices', (host) => {
    host.appendChild(deviceTable);
    renderDeviceTable(deviceTable, deviceRows, ctx);
    host.appendChild(h('div.row-actions', null,
      h('button.btn.btn--sm.btn--ghost', {
        type: 'button',
        onclick: () => downloadCsv('becetti-active-devices.csv',
          [['asset_name', 'severity', 'status', 'last_active', 'time_detected_utc', 'action'],
            ...deviceRows.map((r) => [
              r.hostname ?? '', r.last_severity ?? '', r.status ?? '',
              r.last_seen_at ?? '', r.last_detection ?? '', 'open-investigation'])]),
      }, 'Export (CSV)'),
      h('button.btn.btn--sm.btn--ghost', { type: 'button', onclick: () => ctx.navigate('assets-all') }, 'All assets →')));
  }));

  body.appendChild(cols);

  function filterDevices(q) {
    const needle = String(q ?? '').trim().toLowerCase();
    const filtered = needle
      ? deviceRows.filter((r) => [r.hostname, r.platform, r.status, r.last_severity]
        .some((v) => String(v ?? '').toLowerCase().includes(needle)))
      : deviceRows;
    renderDeviceTable(deviceTable, filtered, ctx);
  }
}

function renderDeviceTable(host, rows, ctx) {
  clear(host);
  if (!rows.length) {
    host.appendChild(emptyState({
      title: 'No active devices',
      message: 'Enrolled devices will appear here with their real posture and last detection.',
      iconName: 'devices',
    }));
    return;
  }
  const table = h('table.table');
  table.appendChild(h('thead', null, h('tr', null,
    ...['Asset Name', 'Severity Name', 'Status', 'Last Active', 'Time Detected UTC', 'Assets', 'Action']
      .map((c) => h('th', null, c)))));
  const tbody = h('tbody');
  for (const r of rows.slice(0, 15)) {
    tbody.appendChild(h('tr', null,
      h('td', null, r.hostname ?? '—'),
      h('td', null, r.last_severity ? statusPill(r.last_severity) : h('span.dim', null, 'none')),
      h('td', null, statusPill(r.status ?? 'unknown')),
      h('td.mono', null, r.last_seen_at ? new Date(r.last_seen_at).toISOString().replace('T', ' ').slice(0, 19) : '—'),
      h('td.mono', null, r.last_detection ? new Date(r.last_detection).toISOString().replace('T', ' ').slice(0, 19) : '—'),
      h('td.mono', null, '1'),
      h('td', null, h('button.btn.btn--sm.btn--ghost', {
        type: 'button', onclick: () => ctx.navigate('assets-all'),
      }, '⋮'))));
  }
  table.appendChild(tbody);
  host.appendChild(table);
}

function netPanel(title, builder) {
  const host = h('div.soc-panel__body');
  builder(host);
  return h('section.soc-panel', null,
    h('header.soc-panel__head', null, h('h3', null, title)),
    host);
}

/**
 * Draw the world landmass + estimated origin dots. Uses the Natural Earth
 * geometry shipped as /assets/world.js (window.BSO_WORLD).
 */
function drawWorld(host, origins) {
  const w = 560;
  const hh = 260;
  const project = (lon, lat) => [((lon + 180) / 360) * w, ((90 - lat) / 180) * hh];
  const NS = 'http://www.w3.org/2000/svg';
  const drawLand = () => {
    clear(host);
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${w} ${hh}`);
    svg.setAttribute('class', 'soc-map__svg');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'world map with estimated origin geolocation');
    const land = (window.BSO_WORLD && window.BSO_WORLD.ready())
      ? window.BSO_WORLD.draw(host, project) : '';
    if (land) {
      const path = document.createElementNS(NS, 'path');
      path.setAttribute('d', land);
      path.setAttribute('fill', '#162032');
      path.setAttribute('stroke', '#26354f');
      path.setAttribute('stroke-width', '0.6');
      svg.appendChild(path);
    }
    for (const o of origins.filter((x) => x.estimated && x.country !== 'unknown' && x.lat != null)) {
      const [x, y] = project(o.lon, o.lat);
      const dot = document.createElementNS(NS, 'circle');
      dot.setAttribute('cx', x.toFixed(1));
      dot.setAttribute('cy', y.toFixed(1));
      dot.setAttribute('r', '4');
      dot.setAttribute('fill', o.c2Match ? '#EF4444' : '#06B6D4');
      dot.setAttribute('opacity', '0.85');
      const title = document.createElementNS(NS, 'title');
      title.textContent = `${o.ip} (${o.country}, estimated)${o.c2Match ? ' — matches a known IOC' : ''}`;
      dot.appendChild(title);
      svg.appendChild(dot);
    }
    host.appendChild(svg);
  };
  if (window.BSO_WORLD) {
    drawLand();
  } else {
    const s = document.createElement('script');
    s.src = '/assets/world.js';
    s.onload = drawLand;
    s.onerror = () => {
      host.appendChild(h('p.dim', null, 'Map geometry unavailable — the geolocation table below carries the same real data.'));
    };
    document.head.appendChild(s);
  }
}
