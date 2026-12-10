/**
 * Threat intel — the indicators the detection engine matches against.
 *
 * Values are displayed in a monospace column and are never rendered as links:
 * an indicator is hostile content by definition, and a clickable one is a
 * phishing vector inside the security console.
 */
import { h, mount, clear, relTime, num, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError,
} from '../ui.js';

const KINDS = ['ip', 'domain', 'url', 'sha256', 'md5', 'email'];
const PAGE_SIZE = 50;

export async function render(container, ctx) {
  const state = { search: '', kind: '', offset: 0, rows: [], total: 0 };
  const summaryHost = h('div.grid.grid--kpi');
  const tableHost = h('div');

  const search = h('input.input', {
    type: 'search',
    placeholder: 'Search an indicator…',
    'aria-label': 'Search indicators',
    oninput: debounce((event) => {
      state.search = event.target.value.trim();
      state.offset = 0;
      load();
    }, 300),
  });

  const kindFilter = h('select.select', {
    'aria-label': 'Filter by indicator type',
    style: { width: 'auto' },
    onchange: (event) => { state.kind = event.target.value; state.offset = 0; load(); },
  },
    h('option', { value: '' }, 'All types'),
    KINDS.map((k) => h('option', { value: k }, k.toUpperCase())));

  mount(container, h('div.stack', null,
    summaryHost,
    h('div.row', null,
      h('div.search', null, icon(ICONS.search, 15), search),
      kindFilter,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: load }, icon(ICONS.refresh, 15), 'Refresh'),
      h('button.btn.btn--primary', {
        type: 'button', onclick: () => openAddIndicator(load),
      }, icon(ICONS.plus, 15), 'Add indicator')),
    tableHost));

  /** KPI band. Non-fatal: if it fails the table below still works. */
  async function loadSummary() {
    let summary;
    try {
      summary = await api.get('/intel/summary');
    } catch {
      return;
    }

    const total = summary.totalIndicators ?? 0;
    // matches24h is an object: { n, unique_values }.
    const matched = summary.matches24h?.n ?? 0;
    const uniqueValues = summary.matches24h?.unique_values ?? 0;

    clear(summaryHost).append(
      h('div.kpi', null,
        h('div.kpi__label', null, 'Indicators in force'),
        h('div.kpi__value', null, num(total, '0')),
        h('div.kpi__sub', null,
          'Active, unexpired indicators available to the detection engine')),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Matches in 24 hours'),
        h('div', { class: `kpi__value ${matched > 0 ? 'kpi__value--warn' : 'kpi__value--ok'}` },
          num(matched, '0')),
        h('div.kpi__sub', null,
          matched > 0
            ? `${num(uniqueValues)} distinct indicator(s) matched telemetry this fleet reported`
            : 'No indicator has matched telemetry in the last 24 hours')));
  }

  async function load() {
    clear(tableHost).appendChild(h('div.card', null, skeletonRows(4, 5)));
    let data;
    try {
      data = await api.get('/intel/indicators', {
        limit: PAGE_SIZE,
        offset: state.offset,
        search: state.search || undefined,
        kind: state.kind || undefined,
      });
    } catch (err) {
      clear(tableHost).appendChild(h('div.card', null, errorState(err, load)));
      return;
    }

    state.rows = data.items ?? data.indicators ?? [];
    state.total = data.total ?? state.rows.length;

    const card = h('div.card');

    if (state.rows.length === 0) {
      card.appendChild(emptyState({
        title: state.search || state.kind ? 'No matching indicators' : 'No indicators yet',
        message: state.search
          ? 'Try a different search term or clear the type filter.'
          : 'Import a threat feed or add an indicator manually to give the detection engine something to match.',
        iconName: 'intel',
      }));
      tableHost.replaceChildren(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Indicator'),
          h('th', null, 'Type'),
          h('th', null, 'Severity'),
          h('th', null, 'Source'),
          h('th', null, 'Added'),
          h('th'))),
        h('tbody', null, state.rows.map((row) => buildIndicatorRow(row, load))))));

    tableHost.replaceChildren(card);
  }

  await loadSummary();
  await load();
}

/** One indicator row. Extracted so the table nesting stays shallow. */
function buildIndicatorRow(row, reload) {
  return h('tr', null,
    h('td', null, h('div.mono.truncate', { style: { maxWidth: '360px' } }, row.value ?? row.valueNorm)),
    h('td.small.secondary', null, String(row.kind ?? '').toUpperCase()),
    h('td', null, statusPill(row.severity)),
    h('td.small.muted', null, row.source ?? (row.tenantId ? 'This workspace' : 'Global')),
    h('td.small.muted', null, relTime(row.createdAt)),
    h('td', null, h('button.btn.btn--danger.btn--sm', {
      type: 'button',
      onclick: async () => {
        try {
          await api.delete(`/intel/indicators/${row.id}`);
          notifyOk('Indicator removed', 'It is no longer available to the detection engine.');
          await reload();
        } catch (err) {
          notifyError('Could not remove the indicator', err.message);
        }
      },
    }, 'Remove')));
}

async function openAddIndicator(reload) {
  const kind = h('select.select', null, KINDS.map((k) => h('option', { value: k }, k.toUpperCase())));
  const value = h('input.input', { type: 'text', placeholder: 'e.g. 203.0.113.42 or evil.example' });
  const severity = h('select.select', null,
    h('option', { value: 'high' }, 'High'),
    h('option', { value: 'medium', selected: true }, 'Medium'),
    h('option', { value: 'critical' }, 'Critical'),
    h('option', { value: 'low' }, 'Low'));

  await modal({
    title: 'Add an indicator',
    render: () => h('div.stack', null,
      h('p.secondary', null,
        'An indicator is matched against telemetry from this workspace only. Use it for an IP, domain or file hash you have seen in an incident.'),
      h('div.field', null, h('label', null, 'Type'), kind),
      h('div.field', null, h('label', null, 'Value'), value),
      h('div.field', null, h('label', null, 'Severity when matched'), severity)),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          if (!value.value.trim()) {
            notifyError('Value required', 'Enter the indicator value.');
            return;
          }
          event.currentTarget.disabled = true;
          try {
            // The API accepts a batch plus a source label.
            await api.post('/intel/indicators', {
              indicators: [{
                kind: kind.value,
                value: value.value.trim(),
                severity: severity.value,
              }],
              source: 'manual',
            });
            notifyOk('Indicator added', 'The detection engine will match it from now on.');
            close();
            await reload();
          } catch (err) {
            notifyError('Could not add the indicator', err.message);
            event.currentTarget.disabled = false;
          }
        },
      }, 'Add indicator'),
    ],
  });
}

function debounce(fn, ms) {
  let timer = null;
  return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), ms); };
}
