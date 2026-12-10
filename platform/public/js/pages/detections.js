/**
 * Detections — what the detection engine matched, with the evidence needed to
 * judge whether it is real. This is a triage screen, not a log viewer: the
 * default sort and the default filter both put the items that need a decision
 * first.
 */
import { h, mount, clear, relTime, num, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api, ApiError } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError,
} from '../ui.js';

const PAGE_SIZE = 50;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export async function render(container, ctx) {
  const view = { severity: '', offset: 0, rows: [], total: 0, loading: true, error: null };

  const severitySelect = h('select.select', {
    'aria-label': 'Filter by severity',
    style: { width: 'auto' },
    onchange: (event) => { view.severity = event.target.value; view.offset = 0; load(); },
  },
    h('option', { value: '' }, 'All severities'),
    SEVERITIES.map((s) => h('option', { value: s }, s[0].toUpperCase() + s.slice(1))));

  const tableHost = h('div');

  mount(container, h('div.stack', null,
    h('div.row', null,
      severitySelect,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: () => load() }, icon(ICONS.refresh, 15), 'Refresh')),
    tableHost));

  async function load() {
    view.loading = true;
    paint();
    try {
      const data = await api.get('/detections', {
        limit: PAGE_SIZE, offset: view.offset,
        severity: view.severity || undefined,
      });
      view.rows = data.items ?? data.detections ?? [];
      view.total = data.total ?? view.rows.length;
    } catch (err) {
      view.error = err;
      view.rows = [];
    } finally {
      view.loading = false;
      paint();
    }
  }

  function paint() {
    clear(tableHost);
    if (view.loading) {
      tableHost.appendChild(h('div.card', null, skeletonRows(5, 6)));
      return;
    }
    if (view.error) {
      tableHost.appendChild(h('div.card', null, errorState(view.error, load)));
      return;
    }

    const card = h('div.card');
    if (view.rows.length === 0) {
      card.appendChild(emptyState({
        title: 'No detections',
        message: view.severity
          ? `Nothing at ${view.severity} severity has been detected.`
          : 'The detection engine has not matched any rule in this workspace yet.',
        iconName: 'shield',
      }));
      tableHost.appendChild(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Rule'),
          h('th', null, 'Endpoint'),
          h('th', null, 'Severity'),
          h('th', null, 'Technique'),
          h('th', null, 'Detected'),
          h('th'))),
        h('tbody', null, view.rows.map((row) => h('tr',
          { dataset: { clickable: '' }, onclick: () => openDetail(row, load) },
          h('td', null,
            h('div.truncate', { style: { maxWidth: '320px', fontWeight: '500' } }, row.ruleName),
            row.summary ? h('div.table__host-sub.truncate', { style: { maxWidth: '320px' } }, row.summary) : null),
          h('td.secondary', null, row.hostname ?? '—'),
          h('td', null, statusPill(row.severity)),
          h('td.mono.muted', null, (row.techniques ?? []).join(', ') || '—'),
          h('td.muted.small', null, relTime(row.detectedAt)),
          h('td', null, h('span.muted', null, icon(ICONS.chevronRight, 14)))))))));

    card.appendChild(pager(view, load));
    tableHost.appendChild(card);
  }

  await load();
}

export function pager(view, reload) {
  return h('div.card__body.card__body--tight', null,
    h('div.row', { style: { justifyContent: 'space-between' } },
      h('span.small.muted', null,
        view.total > PAGE_SIZE
          ? `Showing ${view.offset + 1}–${view.offset + view.rows.length} of ${num(view.total)}`
          : `${num(view.rows.length)} result${view.rows.length === 1 ? '' : 's'}`),
      h('div.row', null,
        h('button.btn.btn--sm', {
          type: 'button', disabled: view.offset === 0,
          onclick: () => { view.offset = Math.max(0, view.offset - PAGE_SIZE); reload(); },
        }, 'Previous'),
        h('button.btn.btn--sm', {
          type: 'button', disabled: view.offset + view.rows.length >= view.total,
          onclick: () => { view.offset += PAGE_SIZE; reload(); },
        }, 'Next'))));
}

/** Detail view: the raw evidence, and the two decisions an analyst makes. */
async function openDetail(row, reload) {
  const decisions = h('div.row');

  await modal({
    title: row.ruleName ?? 'Detection',
    width: '680px',
    render: () => h('div.stack', null,
      h('div.row', null,
        statusPill(row.severity),
        h('span.small.muted', null, `Endpoint: ${row.hostname ?? 'unknown'}`),
        h('span.small.muted', null, relTime(row.detectedAt))),

      row.summary ? h('p.secondary', null, row.summary) : null,

      (row.techniques ?? []).length
        ? h('div.row', null, (row.techniques ?? []).map((t) => h('span.pill.pill--plain.pill--info.mono', null, t)))
        : null,

      h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Evidence')),
        h('div.card__body', null,
          Object.keys(row.evidence ?? {}).length === 0
            ? h('p.small.muted', null, 'No structured evidence was attached to this detection.')
            : h('dl', { style: { display: 'grid', gridTemplateColumns: '160px 1fr', gap: '8px 16px', margin: 0 } },
              Object.entries(row.evidence ?? {}).flatMap(([key, value]) => [
                h('dt.small.muted', null, key),
                h('dd.small.mono', { style: { margin: 0, wordBreak: 'break-all' } },
                  typeof value === 'object' ? JSON.stringify(value) : String(value)),
              ])))),

      decisions),
    footer: (close) => [h('button.btn', { type: 'button', onclick: () => close() }, 'Close')],
  });

  decisions.append(
    h('button.btn.btn--sm', {
      type: 'button',
      onclick: async (event) => {
        event.currentTarget.disabled = true;
        try {
          await api.patch(`/detections/${row.id}`, { suppressed: true });
          notifyOk('Detection suppressed', 'It will no longer be raised for this workspace.');
          await reload();
        } catch (err) {
          notifyError('Could not suppress', err.message);
        }
      },
    }, 'Suppress (false positive)'),
    h('button.btn.btn--sm.btn--primary', {
      type: 'button',
      onclick: async (event) => {
        event.currentTarget.disabled = true;
        try {
          // The dedicated promote route creates the incident, links the
          // detection to it and marks the detection in-progress in one
          // transaction. Posting a bare incident would lose that link.
          const result = await api.post(`/detections/${row.id}/promote`, {});
          notifyOk('Incident created',
            result.created === false
              ? 'This detection was already linked to an incident.'
              : `Incident #${result.number ?? result.incidentId?.slice(0, 8)} is ready for investigation.`);
          await reload();
        } catch (err) {
          notifyError('Could not create an incident', err instanceof ApiError ? err.message : String(err));
        }
      },
    }, 'Escalate to incident'));
}
