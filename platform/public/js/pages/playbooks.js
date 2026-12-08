/**
 * Playbooks — automated response.
 *
 * A playbook is a trigger plus an ordered list of actions. The platform
 * evaluates triggers against incoming detections and runs the actions through
 * the same response queue an analyst uses, so a playbook can never do
 * something a human could not.
 */
import { h, mount, clear, relTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError,
} from '../ui.js';

/**
 * The server's step vocabulary (routes/playbooks.js STEP_TYPES). Kept in sync
 * because the API rejects anything outside it — a playbook built from this list
 * can always be saved.
 */
const ACTIONS = [
  { key: 'isolate_device', label: 'Isolate the endpoint', danger: true,
    help: 'Cuts the machine off the network. Requires approval, like a human action.' },
  { key: 'create_incident', label: 'Open an incident',
    help: 'Creates an incident carrying this detection, assigned to the on-call responder.' },
  { key: 'notify', label: 'Notify the team', help: 'Sends the alert through the configured webhook.' },
  { key: 'add_tag', label: 'Tag the device', help: 'Marks the endpoint so later hunts and policies can target it.' },
  { key: 'comment', label: 'Add a note to the incident', help: 'Records what the automation did, in the incident timeline.' },
  { key: 'set_status', label: 'Set the incident status', help: 'Moves the incident to investigating or contained.' },
  { key: 'assign_incident', label: 'Assign the incident', help: 'Routes it to a specific responder.' },
  { key: 'wait', label: 'Wait before the next step', help: 'Gives a slow agent time to act before the next action.' },
  { key: 'condition', label: 'Only continue if a condition holds', help: 'Stops the run when the situation no longer matches.' },
];

/** The server's trigger kinds. Severity is a property of the trigger, not a
 *  separate concept, so both live here. */
const TRIGGERS = [
  { key: 'detection', label: 'A detection fires', help: 'The default: evaluate every new detection against the severity floor below.' },
  { key: 'incident', label: 'An incident is created', help: 'React to incidents, including ones a detection promoted.' },
  { key: 'manual', label: 'Only when clicked', help: 'Never runs automatically — useful as a one-click containment action for analysts.' },
];

export async function render(container, ctx) {
  const listHost = h('div');

  mount(container, h('div.stack', null,
    h('div.banner.banner--info', null,
      icon(ICONS.playbooks, 16),
      h('div', null,
        h('strong', null, 'Respond in seconds, not hours.'),
        h('p.small', { style: { marginTop: '2px' } },
          'Playbooks act on their own when a trigger fires. Destructive actions still require the same approval a human does — automation never grants more authority than the person who wrote the rule.'))),
    h('div.row', null,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: () => load() }, icon(ICONS.refresh, 15), 'Refresh'),
      h('button.btn.btn--primary', {
        type: 'button', onclick: () => openEditor(null, load),
      }, icon(ICONS.plus, 15), 'New playbook')),
    listHost));

  async function load() {
    clear(listHost).appendChild(h('div.card', null, skeletonRows(4, 4)));
    let data;
    try {
      data = await api.get('/playbooks');
    } catch (err) {
      clear(listHost).appendChild(h('div.card', null, errorState(err, load)));
      return;
    }

    const rows = Array.isArray(data) ? data : (data.playbooks ?? data.items ?? []);
    const card = h('div.card');
    if (rows.length === 0) {
      card.appendChild(emptyState({
        title: 'No playbooks yet',
        message: 'Create one that isolates a machine the moment critical ransomware behaviour is detected.',
        iconName: 'playbooks',
        action: h('button.btn.btn--primary', {
          type: 'button', onclick: () => openEditor(null, load, { preset: 'ransomware' }),
        }, 'Create the ransomware playbook'),
      }));
      listHost.replaceChildren(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Playbook'), h('th', null, 'Trigger'), h('th', null, 'Actions'),
          h('th', null, 'State'), h('th', null, 'Last run'), h('th'))),
        h('tbody', null, rows.map((row) => h('tr', null,
          h('td', null, h('div', { style: { fontWeight: '500' } }, row.name)),
          h('td.secondary.small', null, triggerLabel(row.trigger)),
          h('td.secondary.small', null, `${(row.steps ?? []).length} step(s)`),
          h('td', null, statusPill(row.enabled === false ? 'suspended' : 'active')),
          h('td.muted.small', null, row.lastRunAt ? relTime(row.lastRunAt) : 'never'),
          h('td', null, h('div.row', { style: { gap: '6px' } },
            h('button.btn.btn--sm', {
              type: 'button',
              onclick: async (event) => {
                const button = event.currentTarget;
                button.disabled = true;
                try {
                  const result = await api.post(`/playbooks/${row.id}/dry-run`, {});
                  const count = result?.results?.length ?? result?.steps?.length ?? (row.steps ?? []).length;
                  notifyOk('Dry run complete',
                    `${row.name} would run ${count} step(s). Nothing was executed on any endpoint.`);
                } catch (err) {
                  notifyError('Dry run failed', err.message);
                } finally {
                  button.disabled = false;
                }
              },
            }, 'Dry run'),
            h('button.btn.btn--sm', { type: 'button', onclick: () => openEditor(row, load) }, 'Edit'),
            h('button.btn.btn--danger.btn--sm', {
              type: 'button',
              onclick: async () => {
                try {
                  await api.delete(`/playbooks/${row.id}`);
                  notifyOk('Playbook deleted', row.name);
                  await load();
                } catch (err) {
                  notifyError('Could not delete', err.message);
                }
              },
            }, 'Delete')))))))));

    listHost.replaceChildren(card);
  }

  await load();
}

function triggerLabel(trigger) {
  const key = typeof trigger === 'string' ? trigger : trigger?.kind;
  const label = TRIGGERS.find((t) => t.key === key)?.label ?? (key ? String(key).replace(/_/g, ' ') : 'Not configured');
  const floor = typeof trigger === 'object' ? trigger?.severityAtLeast : null;
  return floor && floor !== 'info' ? `${label} (≥ ${floor})` : label;
}

async function openEditor(existing, reload, { preset } = {}) {
  const name = h('input.input', {
    type: 'text',
    value: existing?.name ?? (preset === 'ransomware' ? 'Ransomware containment' : ''),
    placeholder: 'e.g. Isolate on ransomware',
  });

  const currentTrigger = existing?.trigger?.kind ?? (preset === 'ransomware' ? 'detection' : 'detection');
  const trigger = h('select.select', null, TRIGGERS.map((t) => (
    h('option', { value: t.key, selected: currentTrigger === t.key }, t.label))));

  const minima = h('select.select', null,
    h('option', { value: 'low' }, 'Low and above'),
    h('option', { value: 'medium' }, 'Medium and above'),
    h('option', { value: 'high', selected: true }, 'High and above'),
    h('option', { value: 'critical' }, 'Critical only'));

  const selected = new Set(
    (existing?.steps ?? []).map((step) => (typeof step === 'string' ? step : step.type)).filter(Boolean));

  if (preset === 'ransomware' && selected.size === 0) {
    selected.add('isolate_device');
    selected.add('create_incident');
    selected.add('notify');
  }

  const actionInputs = ACTIONS.map((action) => {
    const input = h('input', { type: 'checkbox', checked: selected.has(action.key) });
    return { ...action, input };
  });

  await modal({
    title: existing ? `Edit ${existing.name}` : 'New playbook',
    width: '680px',
    render: () => renderEditor({ name, trigger, minima, actionInputs }),

    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          const chosen = actionInputs.filter((a) => a.input.checked).map((a) => a.key);
          if (!name.value.trim()) { notifyError('Name required', 'Give the playbook a name.'); return; }
          if (chosen.length === 0) { notifyError('No actions', 'Choose at least one action to run.'); return; }
          event.currentTarget.disabled = true;

          const body = {
            name: name.value.trim(),
            enabled: existing?.enabled ?? true,
            dryRun: existing?.dryRun ?? false,
            rateLimitPerHour: existing?.rateLimitPerHour ?? 60,
            trigger: trigger.value === 'detection'
              ? { kind: 'detection', severityAtLeast: minima.value }
              : { kind: trigger.value },
            // The API stores an array of step objects, each with a `type`.
            steps: chosen.map((type) => ({ type })),
          };

          try {
            if (existing) await api.patch(`/playbooks/${existing.id}`, body);
            else await api.post('/playbooks', body);
            notifyOk(existing ? 'Playbook saved' : 'Playbook created', 'It is active now.');
            close();
            await reload();
          } catch (err) {
            notifyError('Could not save the playbook', err.message);
            event.currentTarget.disabled = false;
          }
        },
      }, existing ? 'Save changes' : 'Create playbook'),
    ],
  });
}

/**
 * The editor body. Extracted into its own function: the nested h() tree was
 * deep enough that a single missing paren took the whole console down with a
 * parse error, which is exactly the class of bug a saved-bundle CI check
 * should catch (see tests/console.test.js).
 */
function renderEditor({ name, trigger, minima, actionInputs }) {
  const severityRow = h('div.field', null, h('label', null, 'Minimum severity'), minima);

  const stepRow = (action) => h('label.row', {
    style: { alignItems: 'flex-start', gap: '10px', cursor: 'pointer' },
  },
    action.input,
    h('div', null,
      h('span.small', { class: action.danger ? 'danger-text' : null }, action.label),
      action.danger
        ? h('span.pill.pill--plain.pill--warn', { style: { marginLeft: '8px' } }, 'needs approval')
        : null,
      h('div.small.muted', null, action.help)));

  return h('div.stack', null,
    h('div.field', null, h('label', null, 'Name'), name),
    h('div.field', null,
      h('label', null, 'When this happens'),
      trigger,
      h('span.field__hint', null, TRIGGERS.map((t) => t.help).join(' '))),
    severityRow,
    h('div.card.card--flat', null,
      h('div.card__header', null, h('h3', null, 'Then do this')),
      h('div.card__body', null,
        h('div.stack', { style: { gap: '10px' } }, actionInputs.map(stepRow)))),
    h('div.banner.banner--info', null,
      'Start with a dry run. It shows exactly what would happen without touching a single endpoint.'));
}
