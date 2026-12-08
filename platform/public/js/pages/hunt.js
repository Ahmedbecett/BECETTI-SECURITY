/**
 * Threat hunting.
 *
 * Queries are declarative, never SQL. The builder below produces the exact
 * shape routes/hunt.js expects, so every question an analyst can express here
 * is one the server can safely compile.
 */
import { h, mount, clear, relTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows } from '../ui.js';

const FIELD_GROUPS = [
  { group: 'Process', fields: ['process.name', 'process.image', 'process.command_line', 'process.sha256', 'process.parent.name'] },
  { group: 'File', fields: ['file.path', 'file.extension', 'file.sha256'] },
  { group: 'Network', fields: ['network.destination.ip', 'network.destination.host', 'network.destination.port'] },
  { group: 'Host & user', fields: ['host.hostname', 'user.name'] },
];

const OPERATORS = [
  { op: 'eq', label: 'is exactly' },
  { op: 'ne', label: 'is not' },
  { op: 'contains', label: 'contains' },
  { op: 'startsWith', label: 'starts with' },
  { op: 'endsWith', label: 'ends with' },
  { op: 'gt', label: 'is greater than' },
  { op: 'lt', label: 'is less than' },
];

const EVENT_TYPES = [
  'process.start', 'file.write', 'file.delete', 'network.connect',
  'logon.success', 'logon.failure', 'service.install', 'registry.write',
];

const PRESETS = [
  {
    name: 'Anything run from a Downloads folder in 24h',
    spec: {
      eventTypes: ['process.start'],
      since: new Date(Date.now() - 86_400_000).toISOString(),
      where: [{ field: 'process.command_line', op: 'contains', value: '\\Downloads\\' }],
      limit: 500,
    },
  },
  {
    name: 'PowerShell with an encoded command',
    spec: {
      eventTypes: ['process.start'],
      since: new Date(Date.now() - 7 * 86_400_000).toISOString(),
      where: [{ field: 'process.command_line', op: 'contains', value: '-enc' }],
      limit: 500,
    },
  },
  {
    name: 'Failed logons per host (last 24h)',
    spec: {
      eventTypes: ['logon.failure'],
      since: new Date(Date.now() - 86_400_000).toISOString(),
      groupBy: 'host.hostname',
      limit: 100,
    },
  },
];

export async function render(container, ctx) {
  const conditions = [makeCondition()];
  const conditionsHost = h('div.stack', { style: { gap: '8px' } },
    conditions.map((c) => c.row));

  const hoursBack = h('select.select', null,
    h('option', { value: '24' }, 'Last 24 hours'),
    h('option', { value: '168', selected: true }, 'Last 7 days'),
    h('option', { value: '720' }, 'Last 30 days'));

  const eventTypeSelect = h('select.select', { multiple: true, size: '6', 'aria-label': 'Event types' },
    EVENT_TYPES.map((t) => h('option', { value: t }, t)));

  const groupBy = h('select.select', null,
    h('option', { value: '' }, 'List matching events'),
    h('option', { value: 'host.hostname' }, 'Count per host'),
    h('option', { value: 'process.name' }, 'Count per process'),
    h('option', { value: 'user.name' }, 'Count per user'));

  const resultsHost = h('div');
  const summary = h('p.small.muted');

  function addCondition() {
    const c = makeCondition();
    conditions.push(c);
    conditionsHost.appendChild(c.row);
    refreshRemoveButtons();
  }

  function makeCondition() {
    const field = h('select.select', { style: { width: 'auto' } },
      FIELD_GROUPS.map((g) => h('optgroup', { label: g.group },
        g.fields.map((f) => h('option', { value: f }, f)))));
    const op = h('select.select', { style: { width: 'auto' } },
      OPERATORS.map((o) => h('option', { value: o.op }, o.label)));
    const value = h('input.input', { placeholder: 'value', style: { maxWidth: '220px' } });
    const remove = h('button.btn.btn--ghost.btn--icon', {
      type: 'button', 'aria-label': 'Remove condition',
      onclick: () => {
        if (conditions.length <= 1) return;
        const index = conditions.findIndex((x) => x.row === row);
        if (index >= 0) conditions.splice(index, 1);
        row.remove();
        refreshRemoveButtons();
      },
    }, icon(ICONS.close, 14));

    const row = h('div.row', null, field, op, value, remove);
    return { field, op, value, row };
  }

  function refreshRemoveButtons() {
    const removeButtons = conditionsHost.querySelectorAll('button');
    removeButtons.forEach((b) => { b.disabled = conditions.length <= 1; });
  }

  async function run() {
    clear(resultsHost).appendChild(h('div.card', null, skeletonRows(4, 4)));
    clear(summary);

    const selectedTypes = [...eventTypeSelect.selectedOptions].map((o) => o.value);
    const spec = {
      since: new Date(Date.now() - Number(hoursBack.value) * 3_600_000).toISOString(),
      limit: 500,
    };
    if (selectedTypes.length) spec.eventTypes = selectedTypes;

    const where = conditions
      .filter((c) => c.value.value.trim() !== '')
      .map((c) => ({ field: c.field.value, op: c.op.value, value: c.value.value.trim() }));
    if (where.length) spec.where = where;
    if (groupBy.value) spec.groupBy = groupBy.value;

    const started = performance.now();
    let result;
    try {
      result = await api.post('/hunt', spec);
    } catch (err) {
      clear(resultsHost).appendChild(h('div.card', null, errorState(err, run)));
      return;
    }

    const elapsed = Math.round(performance.now() - started);
    summary.textContent = `Scanned in ${result.elapsedMs ?? elapsed} ms across this workspace.`;

    const card = h('div.card');

    if (result.mode === 'aggregate') {
      const rows = result.results ?? [];
      card.appendChild(h('div.card__header', null,
        h('h3', null, `Grouped by ${result.groupBy}`),
        h('span.small.muted', null, `${rows.length} bucket(s)`)));
      if (rows.length === 0) {
        card.appendChild(emptyState({ title: 'No matches', message: 'Nothing matched this query in the selected window.', iconName: 'hunt' }));
      } else {
        card.appendChild(h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'Value'), h('th', { class: 'num' }, 'Events'),
              h('th', { class: 'num' }, 'Devices'), h('th', null, 'First seen'), h('th', null, 'Last seen'))),
            h('tbody', null, rows.map((r) => h('tr', null,
              h('td.mono', null, r.bucket ?? '—'),
              h('td.num', null, r.count),
              h('td.num', null, r.deviceCount ?? '—'),
              h('td.muted.small', null, relTime(r.firstSeen)),
              h('td.muted.small', null, relTime(r.lastSeen))))))));
      }
    } else {
      const rows = result.results ?? [];
      card.appendChild(h('div.card__header', null,
        h('h3', null, 'Matching events'),
        h('span.small.muted', null, `${result.count ?? rows.length} event(s)`)));
      if (rows.length === 0) {
        card.appendChild(emptyState({ title: 'No matches', message: 'Nothing matched this query in the selected window.', iconName: 'hunt' }));
      } else {
        card.appendChild(h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'When'), h('th', null, 'Endpoint'), h('th', null, 'Event'),
              h('th', null, 'Severity'), h('th', null, 'Detail'))),
            h('tbody', null, rows.map((r) => h('tr', null,
              h('td.muted.small', null, relTime(r.occurredAt)),
              h('td', null, r.hostname ?? '—'),
              h('td.mono.small', null, r.eventType),
              h('td.small', null, r.severity ?? '—'),
              h('td.mono.small.truncate', { style: { maxWidth: '340px' } },
                summariseEvent(r.data))))))));
      }
    }

    clear(resultsHost).appendChild(card);
  }

  function summariseEvent(data) {
    if (!data || typeof data !== 'object') return '—';
    const parts = [];
    if (data.process?.name) parts.push(data.process.name);
    if (data.process?.command_line) parts.push(data.process.command_line);
    if (data.file?.path) parts.push(data.file.path);
    if (data.network?.destination?.host) parts.push(`→ ${data.network.destination.host}`);
    if (data.user?.name) parts.push(`by ${data.user.name}`);
    return parts.join(' · ') || JSON.stringify(data).slice(0, 120);
  }

  function applyPreset(preset) {
    clear(resultsHost);
    eventTypeSelect.querySelectorAll('option').forEach((o) => {
      o.selected = (preset.spec.eventTypes ?? []).includes(o.value);
    });
    hoursBack.value = String(Math.round((Date.now() - Date.parse(preset.spec.since)) / 3_600_000)) || '168';
    conditions.forEach((c) => c.row.remove());
    conditions.length = 0;
    for (const cond of preset.spec.where ?? []) {
      const c = makeCondition();
      c.field.value = cond.field;
      c.op.value = cond.op;
      c.value.value = cond.value;
      conditions.push(c);
      conditionsHost.appendChild(c.row);
    }
    if (conditions.length === 0) addCondition();
    groupBy.value = preset.spec.groupBy ?? '';
    refreshRemoveButtons();
    run();
  }

  mount(container, h('div.stack', null,
    h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Build a hunt'),
        h('span.small.muted', null, 'No SQL — every field below is validated server-side')),
      h('div.card__body', null,
        h('div.stack', null,
          h('div.row', null,
            h('div.field', { style: { minWidth: '180px' } },
              h('label', null, 'Time window'), hoursBack),
            h('div.field', { style: { minWidth: '200px' } },
              h('label', null, 'Group results'), groupBy)),
          h('div.field', null,
            h('label', null, 'Event types (none selected = all)'),
            eventTypeSelect),
          h('div.field', null,
            h('label', null, 'Conditions'),
            conditionsHost,
            h('button.btn.btn--ghost.btn--sm', {
              type: 'button', onclick: addCondition,
            }, icon(ICONS.plus, 14), 'Add condition')),
          h('div.row', null,
            h('button.btn.btn--primary', { type: 'button', onclick: run }, icon(ICONS.search, 15), 'Run hunt'))))),

    h('div.card.card--flat', null,
      h('div.card__header', null, h('h3', null, 'Saved questions')),
      h('div.card__body', null,
        h('div.row', null, PRESETS.map((preset) => h('button.btn.btn--sm', {
          type: 'button', onclick: () => applyPreset(preset),
        }, preset.name))))),

    h('div.stack', null, summary, resultsHost)));

  refreshRemoveButtons();
}
