/**
 * Incidents — correlated events that need a human.
 *
 * The list is ordered by what is most overdue against its SLA rather than by
 * creation time, because an incident that has been open for three days at
 * critical severity is the one that matters, not the newest one.
 */
import { h, mount, clear, relTime, fmtDateTime, num, icon, esc } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError,
} from '../ui.js';
import { pager } from './detections.js';

const PAGE_SIZE = 50;

export async function render(container, ctx) {
  const view = { status: 'open', offset: 0, rows: [], total: 0, loading: true, error: null };

  const statusSelect = h('select.select', {
    'aria-label': 'Filter incidents by status',
    style: { width: 'auto' },
    onchange: (event) => { view.status = event.target.value; view.offset = 0; load(); },
  },
    h('option', { value: 'open' }, 'Open'),
    h('option', { value: 'investigating' }, 'Investigating'),
    h('option', { value: 'contained' }, 'Contained'),
    h('option', { value: 'resolved' }, 'Resolved'),
    h('option', { value: 'closed' }, 'Closed'),
    h('option', { value: '' }, 'All statuses'));

  const tableHost = h('div');

  mount(container, h('div.stack', null,
    h('div.row', null,
      statusSelect,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: () => load() }, icon(ICONS.refresh, 15), 'Refresh')),
    tableHost));

  async function load() {
    view.loading = true;
    paint();
    try {
      const data = await api.get('/incidents', {
        limit: PAGE_SIZE, offset: view.offset,
        status: view.status || undefined,
      });
      view.rows = data.items ?? data.incidents ?? [];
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
      tableHost.appendChild(h('div.card', null, skeletonRows(5, 5)));
      return;
    }
    if (view.error) {
      tableHost.appendChild(h('div.card', null, errorState(view.error, load)));
      return;
    }

    const card = h('div.card');
    if (view.rows.length === 0) {
      card.appendChild(emptyState({
        title: view.status === 'open' ? 'No open incidents' : 'No incidents',
        message: view.status === 'open'
          ? 'Nothing needs attention right now. Escalate a detection to create an incident.'
          : 'No incidents match this filter.',
        iconName: 'check',
        action: h('button.btn', { type: 'button', onclick: () => ctx.navigate('detections') }, 'Review detections'),
      }));
      tableHost.appendChild(card);
      return;
    }

    // Overdue first: an incident past its resolution SLA is the most urgent
    // thing on the screen, regardless of when it was opened.
    const sorted = [...view.rows].sort((a, b) => {
      const aOver = a.slaResolveDue && new Date(a.slaResolveDue) < new Date() ? 1 : 0;
      const bOver = b.slaResolveDue && new Date(b.slaResolveDue) < new Date() ? 1 : 0;
      if (aOver !== bOver) return bOver - aOver;
      return new Date(b.createdAt ?? 0) - new Date(a.createdAt ?? 0);
    });

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, '#'),
          h('th', null, 'Incident'),
          h('th', null, 'Severity'),
          h('th', null, 'Status'),
          h('th', null, 'Opened'),
          h('th', null, 'SLA'))),
        h('tbody', null, sorted.map((row) => {
          const overdue = row.slaResolveDue && new Date(row.slaResolveDue) < new Date()
            && !['closed', 'resolved'].includes(row.status);
          return h('tr', { dataset: { clickable: '' }, onclick: () => openIncident(row, ctx, load) },
            h('td.mono.muted', null, row.number ?? '—'),
            h('td', null,
              h('div.truncate', { style: { maxWidth: '340px', fontWeight: '500' } }, row.title),
              (row.affectedDevices?.length ?? 0) > 0
                ? h('div.table__host-sub', null,
                  `${row.affectedDevices.length} endpoint${row.affectedDevices.length === 1 ? '' : 's'} affected`)
                : null),
            h('td', null, statusPill(row.severity)),
            h('td', null, statusPill(row.status)),
            h('td.muted.small', null, relTime(row.createdAt)),
            h('td.small', null, overdue
              ? h('span.danger-text', null, `Overdue ${relTime(row.slaResolveDue)}`)
              : h('span.muted', null, row.slaResolveDue ? `Due ${relTime(row.slaResolveDue)}` : '—')));
        })))));
    card.appendChild(pager({ ...view, rows: sorted }, load));
    tableHost.appendChild(card);
  }

  await load();
}

/** Incident detail: timeline, comments, and the close-out workflow. */
async function openIncident(row, ctx, reload) {
  const bodyHost = h('div', null, h('div.row', null, h('span.spinner'), h('span.muted', null, 'Loading…')));

  await modal({
    title: `#${row.number ?? ''} ${row.title ?? 'Incident'}`,
    width: '760px',
    render: () => bodyHost,
    footer: (close) => [h('button.btn', { type: 'button', onclick: () => close() }, 'Close')],
  });

  let detail;
  try {
    detail = await api.get(`/incidents/${row.id}`);
  } catch (err) {
    clear(bodyHost).appendChild(errorState(err));
    return;
  }

  paint();
  function paint() {
    const incident = detail.incident ?? detail;
    const events = detail.timeline ?? detail.events ?? [];

    clear(bodyHost).append(buildIncidentBody(incident, events, detail.comments ?? [], ctx, async () => {
      detail = await api.get(`/incidents/${row.id}`);
      paint();
      await reload();
    }));
  }
}

function buildIncidentBody(incident, events, comments, ctx, refresh) {
  const comment = h('textarea.input', { rows: '3', placeholder: 'Add an investigation note…' });
  const resolution = h('textarea.input', {
    rows: '3',
    placeholder: 'What was done, and why is this closed? This becomes part of the permanent audit record.',
    maxlength: '10000',
  });
  const wasFalsePositive = h('input', { type: 'checkbox' });

  return h('div.stack', null,
    h('div.row', null,
      statusPill(incident.severity),
      statusPill(incident.status),
      incident.createdAt ? h('span.small.muted', null, `Opened ${relTime(incident.createdAt)}`) : null),

    incident.summary ? h('p.secondary', null, incident.summary) : null,

    (incident.affectedDevices ?? []).length
      ? h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Affected endpoints')),
        h('div.card__body', null,
          h('div.row', null, incident.affectedDevices.map((id) => (
            h('span.pill.pill--plain.pill--muted.mono', null, String(id).slice(0, 8))
          ))),
          h('p.small.muted.mt-2', null,
            'Open the Devices page to isolate any of these hosts.')))
      : null,

    h('div.card.card--flat', null,
      h('div.card__header', null, h('h3', null, 'Timeline')),
      h('div.card__body', null,
        events.length === 0
          ? h('p.small.muted', null, 'No timeline entries yet.')
          : h('ol', { style: { listStyle: 'none', margin: 0, padding: 0, borderLeft: '2px solid var(--shell-divider)' } },
            events.map((event) => h('li', { style: { paddingLeft: '16px', paddingBottom: '14px', position: 'relative' } },
              h('div', { style: { position: 'absolute', left: '-5px', top: '4px', width: '8px', height: '8px', borderRadius: '50%', background: 'var(--electric-blue)' } }),
              h('div.small', { style: { fontWeight: '500' } },
                String(event.kind ?? event.type ?? 'event').replace(/_/g, ' ')),
              event.detail
                ? h('div.small.muted', null,
                  typeof event.detail === 'string'
                    ? event.detail.replace(/[{}"]/g, '')
                    : Object.entries(event.detail).map(([k, v]) => `${k}: ${v}`).join(' · '))
                : null,
              h('div.small.muted', null, fmtDateTime(event.createdAt ?? event.at))))))),

    comments.length
      ? h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Investigation notes')),
        h('div.card__body', null,
          h('div.stack', { style: { gap: '12px' } }, comments.map((c) => (
            h('div', null,
              h('div.small.muted', null, `${c.email ?? 'analyst'} · ${fmtDateTime(c.createdAt)}`),
              h('p.small.secondary', { style: { whiteSpace: 'pre-wrap', marginTop: '2px' } }, c.body)))))))
      : null,

    h('div.card.card--flat', null,
      h('div.card__header', null, h('h3', null, 'Add a note')),
      h('div.card__body', null,
        h('div.stack', null,
          comment,
          h('div.row', null,
            h('button.btn.btn--sm.btn--primary', {
              type: 'button',
              onclick: async () => {
                if (!comment.value.trim()) return;
                try {
                  await api.post(`/incidents/${incident.id}/comments`, { body: comment.value.trim() });
                  notifyOk('Note added', 'It is now part of the incident record.');
                  comment.value = '';
                  await refresh();
                } catch (err) {
                  notifyError('Could not add the note', err.message);
                }
              },
            }, 'Post note'))))),

    !['closed', 'resolved'].includes(incident.status)
      ? h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Close this incident')),
        h('div.card__body', null,
          h('div.stack', null,
            h('div.field', null,
              h('label', null, 'Resolution'),
              resolution,
              h('span.field__hint', null, 'At least 10 characters. This is read by auditors and by the next responder.')),
            h('label.row', { style: { gap: '8px', fontSize: '13px', cursor: 'pointer' } },
              wasFalsePositive,
              h('span', null, 'Close as a false positive (the detection was not a real threat)')),
            h('button.btn.btn--primary', {
              type: 'button',
              onclick: async (event) => {
                const text = resolution.value.trim();
                if (text.length < 10) {
                  notifyError('Resolution too short', 'Write at least 10 characters describing what was done.');
                  return;
                }
                event.currentTarget.disabled = true;
                try {
                  await api.post(`/incidents/${incident.id}/close`, {
                    resolution: text,
                    falsePositive: wasFalsePositive.checked,
                  });
                  notifyOk('Incident closed', 'The outcome is recorded in the audit trail.');
                  await refresh();
                } catch (err) {
                  notifyError('Could not close the incident', err.message);
                  event.currentTarget.disabled = false;
                }
              },
            }, 'Close incident'))))
      : h('div.banner.banner--info', null,
        `This incident is ${incident.status}. Its outcome is recorded in the audit trail.`));
}
