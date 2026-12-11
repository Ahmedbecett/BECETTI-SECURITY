/**
 * Engine analytics dashboards — one screen per security domain (the 15 areas
 * of the global-evolution plan). Every metric comes from /soc/analytics (real
 * aggregates of the tenant's tables) and the analysis-engine host's real
 * health; domains without a backing integration render their honest
 * connection note instead of a fake score. Dashboards are additive: nothing
 * in the existing console is modified.
 */
import { h, mount, clear, num } from '../dom.js';
import { api } from '../api.js';
import { skeletonRows, errorState, emptyState } from '../ui.js';
import { donut, hbars, legend, sevColor, downloadCsv } from './soccharts.js';

/** Route id (eng-*) → feature id in the analytics payload. */
const ROUTE_FEATURE = {
  'eng-ai': 'ai', 'eng-malware': 'malware', 'eng-realtime': 'realtime',
  'eng-firewall': 'firewall', 'eng-network': 'network', 'eng-ransomware': 'ransomware',
  'eng-vuln': 'vuln', 'eng-privacy': 'privacy', 'eng-web': 'web', 'eng-intel': 'intel',
  'eng-forensics': 'forensics', 'eng-incident': 'incident', 'eng-email': 'email',
  'eng-system': 'system', 'eng-enterprise': 'enterprise',
};

/** Feature → the rowset that feeds its evidence table. */
const FEATURE_PANEL = {
  ai: 'detections', malware: 'byName', realtime: 'events', firewall: 'connections',
  network: 'connections', ransomware: 'remediation', vuln: 'patches', privacy: 'audit',
  web: 'detections', intel: 'hunts', forensics: 'events', incident: 'remediation',
  email: 'detections', system: 'hosts', enterprise: 'audit',
};

export async function render(container, ctx) {
  const routeId = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
  const featureId = ROUTE_FEATURE[routeId] ?? 'ai';

  const body = h('div.stack');
  mount(container, body);
  body.appendChild(skeletonRows(2, 5));

  let analytics, status, rows;
  try {
    [analytics, status] = await Promise.all([
      api.get('/soc/analytics'),
      api.get('/soc/status'),
    ]);
    rows = await api.get(`/soc/panels/${FEATURE_PANEL[featureId] ?? 'detections'}`, {
      limit: 50, days: analytics.window?.days ?? 30,
    });
  } catch (err) {
    clear(body).appendChild(errorState(err, ctx.reload));
    return;
  }
  clear(body);
  paint(body, analytics, status, rows, featureId, ctx);
}

function paint(body, analytics, status, rows, featureId, ctx) {
  const feature = (analytics.features ?? []).find((f) => f.id === featureId)
    ?? analytics.features?.[0];
  if (!feature) {
    body.appendChild(emptyState({ title: 'Analytics unavailable', message: 'No feature payload returned.' }));
    return;
  }
  const engines = status?.engineHost?.engines ?? [];

  // ------------------------------------------------------------------ head --
  body.appendChild(h('header.page-head.eng-head', null,
    h('div', null,
      h('h2', null, feature.label),
      h('p.dim', null, `${feature.labelAr} · real metrics over the last ${analytics.window?.days ?? 30} days`)),
    h('div.row-actions', null,
      h('button.btn.btn--ghost', {
        type: 'button',
        onclick: () => downloadCsv(`becetti-${feature.id}-analytics.csv`,
          [['metric', 'value'], ...feature.metrics.map((m) => [m.label, m.value ?? 'engine-host'])]),
      }, 'Export metrics (CSV)'),
      h('button.btn.btn--ghost', { type: 'button', onclick: () => ctx.navigate('soc') }, '← Command Centre'))));

  if (feature.notes) {
    body.appendChild(h('div.banner.banner--info', null, feature.notes));
  }

  // ------------------------------------------------------------ metric row --
  body.appendChild(h('div.eng-kpis', null,
    ...feature.metrics.slice(0, 6).map((m) => h('article.kpi.eng-kpi', null,
      h('span.kpi__label', null, m.label),
      h('div.kpi__value', null, m.value === null ? h('span.dim', null, 'engine host') : num(m.value))))));

  // ------------------------------------------------------------- engines ----
  body.appendChild(h('section.soc-panel', null,
    h('header.soc-panel__head', null,
      h('h3', null, 'Backing engines (live health)'),
      h('span.dim.mono', null, `host state: ${status?.engineHost?.state ?? 'unknown'}`)),
    h('div.soc-panel__body', null,
      feature.engines.length
        ? h('div.soc-engine-row', null,
          ...feature.engines.map((id) => {
            const e = engines.find((x) => x.id === id);
            return h('span.chip', {
              class: e?.state === 'ok' ? 'chip--ok' : e?.state === 'degraded' ? 'chip--warn' : '',
              title: e?.detail ?? (e ? '' : 'Not part of the engine host — served by the platform/desktop'),
            }, `${id}: ${e?.state ?? 'platform'}`);
          }))
        : h('p.dim', null, 'This domain is served by the platform control plane (no host engine required).'))));

  const split = h('div.soc-grid');

  // -------------------------------------------------------------- charts ----
  split.appendChild(h('section.soc-panel', null,
    h('header.soc-panel__head', null, h('h3', null, 'Severity distribution')),
    h('div.soc-panel__body', null,
      donut(Object.entries(analytics.severity ?? {}).map(([label, value]) => ({
        label, value, color: sevColor(label),
      })).filter((x) => x.value > 0), {
        size: 160,
        centerTop: num(Object.values(analytics.severity ?? {}).reduce((a, b) => a + b, 0)),
        centerBottom: 'detections',
      }))));

  split.appendChild(h('section.soc-panel', null,
    h('header.soc-panel__head', null, h('h3', null, 'Top detection categories')),
    h('div.soc-panel__body', null,
      (analytics.categories ?? []).length
        ? hbars(analytics.categories.slice(0, 8).map((r) => ({
          label: r.category ?? 'uncategorised', value: r.n, color: 'var(--cmd-purple)',
        })))
        : h('p.dim', null, 'No categorised detections in this window yet.'))));

  split.appendChild(h('section.soc-panel', null,
    h('header.soc-panel__head', null, h('h3', null, 'Window totals')),
    h('div.soc-panel__body', null,
      legend([
        { label: `Window: ${analytics.window?.days ?? 30} days`, color: 'var(--cmd-blue)' },
        { label: `Categories: ${(analytics.categories ?? []).length}`, color: 'var(--cmd-purple)' },
        { label: `Engine chips: ${feature.engines.length}`, color: 'var(--cmd-cyan)' },
      ]))));

  body.appendChild(split);

  // --------------------------------------------------------------- table ----
  const tableRows = rows.rows ?? [];
  body.appendChild(h('section.soc-panel', null,
    h('header.soc-panel__head', null,
      h('h3', null, 'Recent evidence records'),
      h('span.dim.mono', null, `${tableRows.length} record(s) · real data`)),
    h('div.soc-panel__body', null,
      tableRows.length ? genericTable(tableRows) : emptyState({
        title: 'No records in this window',
        message: 'This dashboard shows real tenant data only — empty means quiet, nothing is fabricated.',
        iconName: 'shield',
      }))));

  // ------------------------- MalwareBazaar hash lookup (threat intel domain) --
  if (feature.id === 'intel') {
    body.appendChild(malwareBazaarPanel());
  }
}

/**
 * VirusTotal-style hash reputation backed by the real MalwareBazaar
 * (abuse.ch) Community API. Shows the honest connection state before any
 * query; unknown hashes say "unknown", never "clean".
 */
function malwareBazaarPanel() {
  const verdictHost = h('div.stack.stack--xs');
  const input = h('input.input', {
    type: 'text',
    placeholder: 'MD5 / SHA-1 / SHA-256 hash…',
    'aria-label': 'Hash to look up in MalwareBazaar',
    spellcheck: 'false',
  });
  const statusChip = h('span.chip', null, 'checking status…');

  async function refreshStatus() {
    try {
      const st = await api.get('/intel/malwarebazaar/status');
      statusChip.textContent = `MalwareBazaar: ${st.state}`;
      statusChip.className = `chip ${st.state === 'configured' ? 'chip--ok' : 'chip--warn'}`;
      statusChip.title = st.required ?? st.fairUse;
    } catch {
      statusChip.textContent = 'MalwareBazaar: unreachable';
      statusChip.className = 'chip chip--warn';
    }
  }

  async function lookup() {
    const hash = input.value.trim();
    clear(verdictHost);
    if (!hash) return;
    verdictHost.appendChild(h('p.dim', null, 'Querying MalwareBazaar (real API)…'));
    try {
      const v = await api.get(`/intel/malwarebazaar/${encodeURIComponent(hash)}`);
      clear(verdictHost);
      const label = {
        known: 'KNOWN MALWARE SAMPLE', unknown: 'UNKNOWN — not in the database (this does NOT mean clean)',
        'invalid-hash': 'INVALID HASH FORMAT', 'not-configured': 'NOT CONFIGURED',
        'auth-error': 'AUTH REJECTED', error: 'LOOKUP FAILED',
      }[v.state] ?? v.state;
      const kind = v.state === 'known' ? 'banner--danger' : v.state === 'unknown' ? 'banner--info' : 'banner--info';
      verdictHost.appendChild(h(`div.banner ${kind}`, { role: 'status' }, label,
        v.detail ? ` — ${v.detail}` : ''));
      if (v.sample) {
        const s = v.sample;
        verdictHost.appendChild(h('div.soc-panel__split', null,
          h('div.stack.stack--xs', null,
            row('Family / signature', s.signature ?? '—'),
            row('File', `${s.fileName ?? '—'} (${s.fileType ?? '?'}, ${s.fileSize ?? '?'} bytes)`),
            row('First seen', s.firstSeen ?? '—'),
            row('Last seen', s.lastSeen ?? '—'),
            row('Delivery', s.deliveryMethod ?? '—'),
            row('ClamAV', (s.clamav ?? []).join(', ') || '—')),
          h('div.stack.stack--xs', null,
            row('SHA-256', s.sha256 ?? '—'),
            row('Tags', (s.tags ?? []).join(', ') || '—'),
            row('imphash', s.imphash ?? '—'),
            row('Vendor intel', (s.vendorIntel ?? []).join(', ') || '—'),
            row('Source', `${v.source}${v.cached ? ' (cached)' : ''}`))));
        if (!v.indicatorLinked) {
          verdictHost.appendChild(h('button.btn.btn--sm.btn--ghost', {
            type: 'button',
            onclick: async () => {
              try {
                await api.post('/intel/malwarebazaar/link', { hash });
                clear(verdictHost).appendChild(h('div.banner.banner--info', null,
                  'Hash linked into the tenant indicator table — local detections can now match it.'));
              } catch (err) {
                clear(verdictHost).appendChild(h('div.banner.banner--danger', null,
                  `Could not link indicator: ${err.message}`));
              }
            },
          }, 'Link as threat-indicator (requires intel:write)'));
        } else {
          verdictHost.appendChild(h('p.dim', null, '✓ Linked into the tenant indicator table.'));
        }
      }
    } catch (err) {
      clear(verdictHost).appendChild(h('div.banner.banner--danger', null,
        `Lookup failed: ${err.message}`));
    }
  }

  refreshStatus();
  return h('section.soc-panel', null,
    h('header.soc-panel__head', null,
      h('h3', null, 'Hash reputation — MalwareBazaar (abuse.ch)'),
      statusChip),
    h('div.soc-panel__body', null,
      h('p.dim.soc-note', null,
        'VirusTotal-style lookup against the real MalwareBazaar Community API (fair-use, cached 24h). ',
        'Metadata only — sample downloads are disabled by design. The key is read from the ABUSECH_API_KEY environment variable.'),
      h('div.soc-filter-row', null,
        input,
        h('button.btn.btn--sm.btn--primary', { type: 'button', onclick: lookup }, 'Look up')),
      verdictHost));
}

function row(label, value) {
  return h('div.meter-row', null,
    h('span.dim', null, label),
    h('span.mono', { style: { gridColumn: '2 / 4' } }, String(value)));
}

function genericTable(rows) {
  const keys = Object.keys(rows[0]).filter((k) => k !== 'id').slice(0, 6);
  const table = h('table.table');
  table.appendChild(h('thead', null, h('tr', null, ...keys.map((k) => h('th', null, k)))));
  const tbody = h('tbody');
  for (const r of rows.slice(0, 12)) {
    tbody.appendChild(h('tr', null, ...keys.map((k) => {
      let v = r[k];
      if (v === null || v === undefined) v = '—';
      else if (typeof v === 'object') v = JSON.stringify(v).slice(0, 90);
      else v = String(v);
      if (/^\d{4}-\d{2}-\d{2}T/.test(v)) v = v.replace('T', ' ').slice(0, 19);
      return h('td.mono', null, v);
    })));
  }
  table.appendChild(tbody);
  return h('div.soc-table-host', null, table);
}
