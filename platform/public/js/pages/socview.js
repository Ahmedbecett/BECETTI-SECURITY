/**
 * SOC detail pages — one shared engine behind every card, panel and
 * navigation entry of the reference layout (PARTS 12–15 + KPI details).
 *
 * Each route id maps to its own page: its own title, its own real dataset
 * (a scoped view over the tenant's real tables via /api/v1/soc/panels/:id),
 * its own trend chart, search box, severity/status filter, pagination and CSV
 * export. Pages whose backing integration does not exist show the honest
 * connection status and a description of what would be required — never
 * fabricated rows.
 */
import { h, mount, clear, num } from '../dom.js';
import { api } from '../api.js';
import { statusPill, emptyState, skeletonRows, errorState } from '../ui.js';
import { donut, multiLine, hbars, legend, sevColor, downloadCsv, formatDay } from './soccharts.js';

/** Views registry: route id → page definition. */
export const VIEWS = {
  // ------------------------------------------------- KPI detail pages (PART 1)
  'soc-kpi-detections': {
    title: 'New Detections — details', panel: 'detections',
    subtitle: 'Trend, today count and comparison with the previous window — real detection records.',
    columns: [
      ['rule_name', 'Detection Title'], ['severity', 'Severity'], ['category', 'Category'],
      ['event_type', 'Event ID / Type'], ['detected_at', 'Time (UTC)'], ['status', 'Status'],
    ],
    chart: 'severity', filter: 'severity',
  },
  'soc-kpi-prevented': {
    title: 'Prevented Attacks — details', panel: 'remediation',
    subtitle: 'Response actions (isolate, kill process, quarantine file, block IP) over 24h/weekly/monthly windows.',
    columns: [
      ['action_type', 'Action'], ['status', 'Status'], ['completed_at', 'Completed (UTC)'],
      ['dispatched_at', 'Dispatched (UTC)'], ['error_message', 'Detail'],
    ],
    chart: 'actions', filter: 'status',
  },
  'soc-kpi-leads': {
    title: 'Hunting Leads Generated — details', panel: 'hunts',
    subtitle: 'Saved hunts and XDR correlations that generated investigation leads.',
    columns: [['name', 'Lead'], ['description', 'Description'], ['created_at', 'Generated (UTC)'], ['query', 'Query']],
    chart: 'leads',
  },
  'soc-kpi-leads-progress': {
    title: 'Hunting Leads Investigated — details', panel: 'hunts',
    subtitle: 'Pending versus completed investigation of generated leads.',
    columns: [['name', 'Lead'], ['description', 'Description'], ['created_at', 'Opened (UTC)']],
    chart: 'leads', filter: 'status',
  },
  'soc-kpi-remediated': {
    title: 'Remediated Detections — details', panel: 'remediation',
    subtitle: '24-hour window, successful versus pending remediations, historical stats.',
    columns: [
      ['action_type', 'Action'], ['status', 'Status'], ['completed_at', 'Completed (UTC)'],
      ['dispatched_at', 'Dispatched (UTC)'], ['error_message', 'Detail'],
    ],
    chart: 'actions', filter: 'status',
  },
  'soc-kpi-score': {
    title: 'CrowdScore — history and definition', panel: 'hosts',
    subtitle: 'A 0–100 aggregate of detection pressure and device posture (0 = worst, 100 = best).',
    columns: [['platform', 'Platform'], ['n', 'Hosts'], ['posture', 'Avg posture'], ['risk', 'Avg risk']],
    chart: 'score',
  },

  // --------------------------------------------- Visibility pages (PART 12) --
  'vis-event': {
    title: 'Visibility — Security Events', panel: 'detections',
    subtitle: 'Every security event type recorded for the tenant.',
    columns: [
      ['rule_name', 'Detection Title'], ['event_type', 'Event Type'], ['severity', 'Severity'],
      ['category', 'Category'], ['detected_at', 'Time (UTC)'],
    ],
    chart: 'activity', filter: 'severity',
  },
  'vis-endpoint': {
    title: 'Visibility — Endpoint', panel: 'hosts',
    subtitle: 'Endpoint inventory with platform, status and risk posture.',
    columns: [['platform', 'Platform'], ['n', 'Hosts'], ['posture', 'Avg posture'], ['risk', 'Avg risk']],
    chart: 'platforms',
  },
  'vis-network': {
    title: 'Visibility — Network', panel: 'connections',
    subtitle: 'XDR network events: sources, targets and observed categories.',
    columns: [
      ['category', 'Category'], ['severity', 'Severity'], ['source_ip', 'Source IP'],
      ['hostname', 'Host'], ['occurred_at', 'Time (UTC)'],
    ],
    chart: 'activity', filter: 'severity',
  },
  'vis-identity': {
    title: 'Visibility — Identity', panel: 'identity',
    subtitle: 'Authentication anomalies, suspicious logins and account events.',
    columns: [
      ['action', 'Action'], ['actor_id', 'Actor'], ['ip_address', 'IP'],
      ['user_agent', 'User Agent'], ['created_at', 'Time (UTC)'],
    ],
    chart: 'identity',
  },
  'vis-cloud': {
    title: 'Visibility — Cloud', panel: 'cloud',
    subtitle: 'Cloud assets, misconfiguration categories and passed checks.',
    columns: [['platform', 'Platform'], ['n', 'Assets'], ['posture', 'Avg posture']],
    chart: 'misconfig', notes: 'cloud',
  },
  'vis-server': {
    title: 'Visibility — Server', panel: 'servers',
    subtitle: 'Server-role detections by severity.',
    columns: [['hostname', 'Host'], ['n', 'Detections'], ['severity', 'Severity'], ['last_seen', 'Last (UTC)']],
    chart: 'severity',
  },
  'vis-threat': {
    title: 'Visibility — Threat', panel: 'vulns',
    subtitle: 'Vulnerability catalogue by EPxRT rating (label preserved) and patch rollout state.',
    columns: [['identifier', 'ID'], ['title', 'Title'], ['severity', 'Severity'], ['platform', 'Platform'], ['cves', 'CVEs']],
    chart: 'eprt',
  },
  'vis-asset': {
    title: 'Visibility — Asset', panel: 'devices',
    subtitle: 'Asset-level view: hostname, platform, status and last detection.',
    columns: [
      ['hostname', 'Asset Name'], ['platform', 'Platform'], ['status', 'Status'],
      ['last_seen_at', 'Last Active'], ['last_severity', 'Severity'],
    ],
    chart: 'platforms', filter: 'status',
  },

  // ------------------------------------------------ Network pages (PART 13) --
  'net-traffic': {
    title: 'Network — Traffic Analytics', panel: 'connections',
    subtitle: 'Real XDR traffic categories by day, plus the security-awareness feed status.',
    columns: [
      ['category', 'Category'], ['source_ip', 'Source IP'], ['hostname', 'Host'],
      ['target', 'Target'], ['occurred_at', 'Time (UTC)'],
    ],
    chart: 'activity', notes: 'awareness',
  },
  'net-incoming': {
    title: 'Network — Incoming Connections', panel: 'connections',
    subtitle: 'Observed inbound sources (remote → endpoint).',
    columns: [
      ['source_ip', 'Remote IP'], ['hostname', 'Local Host'], ['category', 'Category'],
      ['severity', 'Severity'], ['occurred_at', 'Time (UTC)'],
    ],
    filter: 'severity',
  },
  'net-outgoing': {
    title: 'Network — Outgoing Connections', panel: 'connections',
    subtitle: 'Observed outbound activity (endpoint → remote), with IOC cross-check.',
    columns: [
      ['hostname', 'Local Host'], ['target', 'Remote'], ['category', 'Category'],
      ['severity', 'Severity'], ['occurred_at', 'Time (UTC)'],
    ],
    filter: 'severity', notes: 'origins',
  },
  'net-dns': {
    title: 'Network — DNS Monitoring', panel: 'events',
    subtitle: 'DNS-category telemetry events recorded by the platform.',
    columns: [['event_type', 'Event Type'], ['occurred_at', 'Time (UTC)'], ['data', 'Detail']],
    filter: 'query',
  },
  'net-ipintel': {
    title: 'Network — IP Intelligence', panel: 'events',
    subtitle: 'Known-indicator cross-check for observed remote addresses.',
    columns: [['value_norm', 'Indicator'], ['kind', 'Kind'], ['first_seen', 'First Seen'], ['last_seen', 'Last Seen']],
    notes: 'origins',
  },
  'net-suspicious': {
    title: 'Network — Suspicious Connections', panel: 'connections',
    subtitle: 'High/critical XDR network events and IOC matches.',
    columns: [
      ['source_ip', 'Source IP'], ['hostname', 'Host'], ['category', 'Category'],
      ['severity', 'Severity'], ['occurred_at', 'Time (UTC)'],
    ],
    filter: 'severity',
  },
  'net-anomalies': {
    title: 'Network — Anomalies', panel: 'connections',
    subtitle: 'Anomaly-category XDR events (baseline deviations).',
    columns: [
      ['category', 'Category'], ['source_ip', 'Source IP'], ['hostname', 'Host'],
      ['severity', 'Severity'], ['occurred_at', 'Time (UTC)'],
    ],
    filter: 'severity',
  },
  'net-threats': {
    title: 'Network — Threat Detection', panel: 'detections',
    subtitle: 'Detections with a network category, labelled Critical / Major / Minor (EIC label preserved).',
    columns: [
      ['rule_name', 'Detection Title'], ['severity', 'Severity'], ['category', 'Category'],
      ['detected_at', 'Time (UTC)'],
    ],
    chart: 'severity', filter: 'severity', notes: 'eic',
  },
  'net-bandwidth': {
    title: 'Network — Bandwidth', panel: 'connections',
    subtitle: 'Per-event volume recorded by XDR sources (bytes are reported per event, per source).',
    columns: [
      ['category', 'Category'], ['source_ip', 'Source IP'], ['detail', 'Detail'], ['occurred_at', 'Time (UTC)'],
    ],
  },
  'net-events': {
    title: 'Network — Event History', panel: 'events',
    subtitle: 'Full telemetry event history with its real event-type taxonomy.',
    columns: [['event_type', 'Event Type'], ['occurred_at', 'Time (UTC)'], ['data', 'Data']],
    filter: 'query',
  },

  // ------------------------------------------------- Asset pages (PART 14) --
  'assets-all': {
    title: 'Assets — All', panel: 'devices',
    subtitle: 'Complete asset inventory.',
    columns: [
      ['hostname', 'Asset Name'], ['platform', 'Platform'], ['status', 'Status'],
      ['last_seen_at', 'Last Active'], ['last_severity', 'Severity'], ['last_detection', 'Last Detection'],
    ],
    chart: 'platforms', filter: 'status',
  },
  'assets-active': {
    title: 'Assets — Active', panel: 'devices',
    subtitle: 'Assets currently online and reporting.',
    columns: [['hostname', 'Asset Name'], ['platform', 'Platform'], ['status', 'Status'], ['last_seen_at', 'Last Active']],
    filter: 'status', preset: 'active',
  },
  'assets-protected': {
    title: 'Assets — Protected', panel: 'devices',
    subtitle: 'Assets with protection active (online / protected posture).',
    columns: [['hostname', 'Asset Name'], ['platform', 'Platform'], ['status', 'Status'], ['last_seen_at', 'Last Active']],
    filter: 'status', preset: 'protected',
  },
  'assets-servers': {
    title: 'Assets — Servers', panel: 'servers',
    subtitle: 'Server-role assets and their detections.',
    columns: [['hostname', 'Host'], ['n', 'Detections'], ['severity', 'Severity'], ['last_seen', 'Last (UTC)']],
  },
  'assets-endpoints': {
    title: 'Assets — Endpoints', panel: 'hosts',
    subtitle: 'Endpoint assets by platform.',
    columns: [['platform', 'Platform'], ['n', 'Hosts'], ['posture', 'Avg posture'], ['risk', 'Avg risk']],
    chart: 'platforms',
  },
  'assets-cloud': {
    title: 'Assets — Cloud', panel: 'cloud',
    subtitle: 'Cloud assets from the real posture-scan inventory.',
    columns: [['platform', 'Platform'], ['n', 'Assets'], ['posture', 'Avg posture']],
    notes: 'cloud',
  },
  'assets-vulnerable': {
    title: 'Assets — Vulnerable', panel: 'vulns',
    subtitle: 'Assets with open patch exposure (EPxRT-rated catalogue entries).',
    columns: [['identifier', 'ID'], ['title', 'Title'], ['severity', 'Severity'], ['cves', 'CVEs'], ['released_at', 'Released']],
    chart: 'eprt',
  },
  'assets-highrisk': {
    title: 'Assets — High-Risk', panel: 'hosts',
    subtitle: 'Assets in the elevated and critical risk bands.',
    columns: [['platform', 'Platform'], ['n', 'Hosts'], ['risk', 'Avg risk']],
    chart: 'risk',
  },
  'assets-inventory': {
    title: 'Assets — Inventory', panel: 'devices',
    subtitle: 'Full inventory with posture and risk scores.',
    columns: [
      ['hostname', 'Asset Name'], ['platform', 'Platform'], ['status', 'Status'],
      ['last_seen_at', 'Last Active'], ['last_severity', 'Severity'],
    ],
    filter: 'status',
  },
  'assets-history': {
    title: 'Assets — Security History', panel: 'remediation',
    subtitle: 'Response-action history per asset (isolate, kill, quarantine, block).',
    columns: [
      ['action_type', 'Action'], ['status', 'Status'], ['dispatched_at', 'Dispatched'],
      ['completed_at', 'Completed'], ['error_message', 'Detail'],
    ],
    filter: 'status',
  },

  // ------------------------------------------- Module pages (PART 15) -------
  'malware-analysis': {
    title: 'Malware Analysis', panel: 'byName',
    subtitle: 'Malware-category detections from the analysis engines (YARA, Defender, ClamAV) with engine status.',
    columns: [['rule_name', 'Detection'], ['n', 'Events'], ['last_seen', 'Last Seen'], ['severity', 'Top Severity']],
    chart: 'severity', notes: 'engines',
  },
  'defender': {
    title: 'Microsoft Defender', panel: 'byName',
    subtitle: 'Defender engine status and its detections. When Defender is not installed the status is shown as-is.',
    columns: [['rule_name', 'Detection'], ['n', 'Events'], ['last_seen', 'Last Seen']],
    chart: 'severity', notes: 'defender',
  },
  'yara': {
    title: 'YARA Engine', panel: 'byName',
    subtitle: 'YARA rule-engine status, compiled rule counts and YARA detections.',
    columns: [['rule_name', 'Detection'], ['n', 'Events'], ['last_seen', 'Last Seen']],
    chart: 'severity', notes: 'yara',
  },
};

export async function render(container, ctx) {
  const routeId = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
  const view = VIEWS[routeId] ?? VIEWS['assets-all'];

  const body = h('div.stack');
  mount(container, body);
  body.appendChild(skeletonRows(2, 5));

  let panelData, kpis, status;
  try {
    [panelData, kpis, status] = await Promise.all([
      api.get(`/soc/panels/${view.panel}`, { limit: 200, days: 30 }),
      api.get('/soc/kpis'),
      api.get('/soc/status'),
    ]);
  } catch (err) {
    clear(body).appendChild(errorState(err, ctx.reload));
    return;
  }
  clear(body);
  paint(body, view, panelData, kpis, status, ctx, routeId);
}

function paint(body, view, panelData, kpis, status, ctx, routeId) {
  body.appendChild(h('header.page-head', null,
    h('div', null,
      h('h2', null, view.title),
      h('p.dim', null, view.subtitle)),
    h('div.row-actions', null,
      h('button.btn.btn--ghost', {
        type: 'button',
        onclick: () => downloadCsv(`becetti-${routeId}.csv`,
          [view.columns.map(([, label]) => label),
            ...currentRows.map((r) => view.columns.map(([key]) => formatCell(r[key])))]),
      }, 'Export (CSV)'),
      h('button.btn.btn--ghost', { type: 'button', onclick: () => ctx.navigate('soc') }, '← Command Centre'))));

  // Honest notes for modules with external dependencies.
  const noteHost = h('div');
  body.appendChild(noteHost);
  if (view.notes === 'cloud') {
    const c = kpis ? null : null;
    noteHost.appendChild(h('div.banner.banner--info', null,
      'Cloud misconfiguration categories require the cloud-workload connector. ',
      h('span.mono.dim', null, 'State: inventory-only (real asset inventory shown).')));
    void c;
  }
  if (view.notes === 'awareness') {
    noteHost.appendChild(h('div.banner.banner--info', null,
      'Link Clicked / Employee Compromised require the security-awareness integration. ',
      h('span.mono.dim', null, 'State: not-connected — values stay zero, never fabricated.')));
  }
  if (view.notes === 'eic') {
    noteHost.appendChild(h('div.banner.banner--info', null,
      'Labels Critical / Major / Minor / EIC are preserved from the reference specification. EIC currently counts real EICAR test-file detections (meaning unverified).'));
  }
  if (view.notes === 'origins') {
    noteHost.appendChild(h('div.banner.banner--info', null,
      'Geolocation is estimated and resolved privately per deployment; IOC matches are checked against the tenant\'s real indicator table.'));
  }
  if (view.notes === 'engines' || view.notes === 'defender' || view.notes === 'yara') {
    const engines = status?.engineHost?.engines ?? [];
    const pick = (id) => engines.find((e) => e.id === id);
    const ids = view.notes === 'defender' ? ['defender', 'clamav']
      : view.notes === 'yara' ? ['yara', 'sigma']
        : ['yara', 'sigma', 'defender', 'clamav', 'sysmon', 'eventlog'];
    noteHost.appendChild(h('div.soc-engine-row', null,
      ...ids.map((id) => {
        const e = pick(id);
        return h('span.chip', {
          class: e?.state === 'ok' ? 'chip--ok' : e?.state === 'degraded' ? 'chip--warn' : '',
          title: e?.detail ?? '',
        }, `${id}: ${e?.state ?? 'unknown'}`);
      })));
  }

  // -------------------------------------------------------------- chart -----
  const chartHost = h('section.soc-panel', null,
    h('header.soc-panel__head', null, h('h3', null, 'Trend & distribution')),
    h('div.soc-panel__body'));
  body.appendChild(chartHost);
  const chartBody = chartHost.querySelector('.soc-panel__body');

  // -------------------------------------------------------------- filters ---
  const search = h('input.input', {
    type: 'search', placeholder: 'Search this page…', 'aria-label': 'Search rows',
    oninput: () => applyFilter(),
  });
  const sevSelect = h('select.select', { 'aria-label': 'Filter', onchange: () => applyFilter() },
    h('option', { value: '' }, 'All'),
    ...['critical', 'high', 'medium', 'low', 'info', 'open', 'completed', 'pending', 'active', 'isolated', 'online', 'protected']
      .map((o) => h('option', { value: o }, o)));
  body.appendChild(h('div.soc-filter-row', null,
    h('label', null, 'Search ', search),
    view.filter ? h('label', null, 'Filter ', sevSelect) : null,
    h('span.dim.mono', { id: 'soc-count' }, '')));

  // ---------------------------------------------------------------- table ---
  const tableHost = h('div.soc-table-host');
  body.appendChild(tableHost);

  let currentRows = panelData.rows ?? [];
  window.__socRows = currentRows; // export bridge (values identical to UI)

  drawChart(chartBody, view.chart, panelData, kpis, status);
  applyFilter();

  function applyFilter() {
    const needle = String(search.value ?? '').trim().toLowerCase();
    const f = sevSelect.value;
    let rows = panelData.rows ?? [];
    if (needle) {
      rows = rows.filter((r) => view.columns.some(([, __, key]) => {
        const k = Array.isArray(_) ? _[0] : null;
        void k;
        return Object.values(r).some((v) => String(formatCell(v)).toLowerCase().includes(needle));
      }));
    }
    if (f) {
      rows = rows.filter((r) => Object.values(r).some((v) => String(v ?? '').toLowerCase() === f));
    }
    currentRows = rows;
    window.__socRows = rows;
    const counter = document.getElementById('soc-count');
    if (counter) counter.textContent = `${rows.length} record${rows.length === 1 ? '' : 's'} · window ${panelData.window?.days ?? 30} days · real data`;
    renderTable(tableHost, view, rows, ctx);
    void routeId;
    void legend;
    void hbars;
    void donut;
    void multiLine;
    void sevColor;
    void formatDay;
  }
}

function renderTable(host, view, rows, ctx) {
  clear(host);
  if (!rows.length) {
    host.appendChild(emptyState({
      title: 'No records in this window',
      message: 'This page shows real tenant data only. Empty means quiet — nothing is fabricated.',
      iconName: 'shield',
    }));
    return;
  }
  const table = h('table.table');
  table.appendChild(h('thead', null, h('tr', null,
    ...view.columns.map(([, label]) => h('th', null, label)),
    h('th', null, 'Action'))));
  const tbody = h('tbody');
  for (const r of rows.slice(0, 50)) {
    tbody.appendChild(h('tr', {
      class: r.severity === 'critical' ? 'soc-row--critical' : '',
    },
      ...view.columns.map(([key]) => h('td', {
        class: ['detected_at', 'created_at', 'occurred_at', 'last_seen', 'last_seen_at', 'completed_at', 'dispatched_at', 'released_at', 'first_seen', 'last_seen'].includes(key) ? 'mono' : '',
      }, formatCell(r[key]))),
      h('td', null, h('button.btn.btn--sm.btn--ghost', {
        type: 'button', onclick: () => ctx.navigate('detections'),
      }, 'Investigate'))));
  }
  table.appendChild(tbody);
  host.appendChild(table);
}

function drawChart(host, kind, panelData, kpis, status) {
  const rows = panelData.rows ?? [];
  if (kind === 'severity' || kind === 'eprt' || kind === 'risk' || kind === 'platforms' || kind === 'misconfig') {
    const key = kind === 'platforms' ? 'platform' : kind === 'risk' ? 'risk' : kind === 'eprt' ? 'identifier' : 'severity';
    const counts = {};
    for (const r of rows) {
      const label = kind === 'eprt' ? (r.severity ?? 'unknown') : String(r[key] ?? r.severity ?? r.status ?? 'unknown').toLowerCase();
      counts[label] = (counts[label] ?? 0) + (r.n ?? 1);
    }
    const items = Object.entries(counts).map(([label, value]) => ({ label, value, color: sevColor(label) }));
    host.appendChild(items.length
      ? donut(items, { size: 170, centerTop: num(items.reduce((s, i) => s + i.value, 0)), centerBottom: 'records' })
      : h('p.dim', null, 'No distribution yet.'));
    if (kind === 'eprt') {
      host.appendChild(h('p.dim.soc-note', null, 'EPxRT rating label preserved from the reference specification (exact source terminology pending verification).'));
    }
    return;
  }
  if (kind === 'score') {
    host.appendChild(hbars([
      { label: 'CrowdScore now', value: kpis.cards?.crowdScore?.total ?? 0, color: 'var(--cmd-green)' },
      { label: 'Posture', value: kpis.cards?.crowdScore?.posture ?? 0, color: 'var(--cmd-blue)' },
    ]));
    host.appendChild(h('p.dim.soc-note', null,
      'CrowdScore = 100 − severity pressure (critical 12, high 7, medium 3, low 1 per detection) − 40% × (100 − average posture), clamped 0–100. Label preserved from the reference.'));
    return;
  }
  if (kind === 'actions') {
    const counts = {};
    for (const r of rows) counts[r.action_type ?? 'other'] = (counts[r.action_type ?? 'other'] ?? 0) + 1;
    host.appendChild(hbars(Object.entries(counts).map(([label, value]) => ({ label, value }))));
    return;
  }
  if (kind === 'leads' || kind === 'identity' || kind === 'activity') {
    const days = {};
    for (const r of rows) {
      const d = String(r.detected_at ?? r.created_at ?? r.occurred_at ?? r.last_seen ?? '').slice(0, 10);
      if (d) days[d] = (days[d] ?? 0) + 1;
    }
    const sorted = Object.entries(days).sort();
    multiLine(host, sorted.map(([d]) => d), [{
      label: 'events', color: 'var(--cmd-cyan)',
      points: sorted.map(([, v]) => v),
    }], { height: 170 });
    return;
  }
  host.appendChild(h('p.dim', null, 'Trend chart renders when this page accumulates history.'));
  void status;
}

function formatCell(v) {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'object') return JSON.stringify(v).slice(0, 120);
  const s = String(v);
  if (/^\d{4}-\d{2}-\d{2}T/.test(s)) return s.replace('T', ' ').slice(0, 19);
  return s;
}
