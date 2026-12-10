/**
 * Policies — configuration pushed to endpoints.
 *
 * This is the "apply to the whole fleet with one click" screen the product is
 * sold on. A policy is a named payload with a target (all devices, a group, or
 * a set of tags); the agent resolves every applicable policy on check-in.
 */
import { h, mount, clear, relTime, fmtDateTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError,
} from '../ui.js';

/** Common hardening switches, in the words a manager uses, not a sysadmin. */
const HARDENING_TOGGLES = [
  { key: 'blockUsbStorage', label: 'Block USB storage devices', help: 'Stops removable drives mounting — the usual way ransomware arrives.' },
  { key: 'blockAutorun', label: 'Block autorun from removable media', help: 'Prevents a plugged-in drive launching anything automatically.' },
  { key: 'enforceFirewall', label: 'Require the Windows firewall to be on', help: 'Devices that turn the firewall off drop out of compliance.' },
  { key: 'blockMacros', label: 'Block Office macros from the internet', help: 'The classic phishing payload path.' },
  { key: 'requireDiskEncryption', label: 'Require BitLocker on the system drive', help: 'A stolen laptop is a data breach without it.' },
  { key: 'blockScriptExecution', label: 'Block PowerShell from running unsigned scripts', help: 'Stops the most common post-exploitation step.' },
  { key: 'disableRdp', label: 'Disable incoming Remote Desktop', help: 'RDP exposed to a network is the most attacked service on Windows.' },
  { key: 'blockSuspiciousDomains', label: 'Block known-malicious websites', help: 'Uses the platform blocklist, updated centrally.' },
];

const DEFAULT_DENY_LIST = [
  '*.double-extensions-download.example',
  'filesharing-suspicious.example',
];

export async function render(container, ctx) {
  const tableHost = h('div');

  mount(container, h('div.stack', null,
    h('div.banner.banner--info', null,
      icon(ICONS.policy, 16),
      h('div', null,
        h('strong', null, 'One policy, every endpoint.'),
        h('p.small', { style: { marginTop: '2px' } },
          'An enabled policy is delivered to every targeted device on its next check-in — usually within a minute. Devices that are already compliant are unaffected.'))),
    h('div.row', null,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: () => load() }, icon(ICONS.refresh, 15), 'Refresh'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: () => openEditor(null, load),
      }, icon(ICONS.plus, 15), 'New policy')),
    tableHost));

  async function load() {
    clear(tableHost).appendChild(h('div.card', null, skeletonRows(4, 4)));
    let data;
    try {
      data = await api.get('/admin/agent-policies');
    } catch (err) {
      clear(tableHost).appendChild(h('div.card', null, errorState(err, load)));
      return;
    }

    const rows = data.items ?? data.policies ?? [];
    const card = h('div.card');
    if (rows.length === 0) {
      card.appendChild(emptyState({
        title: 'No policies defined',
        message: 'Policies are how you harden every endpoint at once. Start with the recommended baseline.',
        iconName: 'policy',
        action: h('div.row', null,
          h('button.btn.btn--primary', {
            type: 'button', onclick: () => openEditor(null, load, { preset: 'baseline' }),
          }, 'Create the hardening baseline')),
      }));
      tableHost.replaceChildren(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Policy'), h('th', null, 'Applies to'), h('th', null, 'State'),
          h('th', null, 'Version'), h('th', null, 'Updated'), h('th'))),
        h('tbody', null, rows.map((row) => h('tr', null,
          h('td', null,
            h('div', { style: { fontWeight: '500' } }, row.name),
            h('div.table__host-sub', null, summarise(row.payload))),
          h('td.secondary.small', null, describeTarget(row.target)),
          h('td', null, row.enabled ? statusPill('active') : statusPill('suspended')),
          h('td.mono.muted', null, `v${row.version ?? 1}`),
          h('td.muted.small', null, relTime(row.updatedAt ?? row.createdAt)),
          h('td', null, h('div.row', { style: { gap: '6px' } },
            h('button.btn.btn--sm', { type: 'button', onclick: () => openEditor(row, load) }, 'Edit'),
            h('button.btn.btn--sm', {
              type: 'button',
              onclick: () => toggle(row, load),
            }, row.enabled ? 'Disable' : 'Enable'),
            h('button.btn.btn--danger.btn--sm', {
              type: 'button',
              onclick: () => remove(row, load),
            }, 'Delete')))))))));

    tableHost.replaceChildren(card);
  }

  await load();
}

function summarise(payload) {
  if (!payload || typeof payload !== 'object') return 'No settings';
  const parts = [];
  const toggles = payload.hardening ?? {};
  const on = Object.entries(toggles).filter(([, v]) => v === true).length;
  if (on > 0) parts.push(`${on} hardening control${on === 1 ? '' : 's'} enforced`);
  const blocked = payload.blockedDomains?.length ?? payload.blockedDomains?.domains?.length ?? 0;
  if (blocked) parts.push(`${blocked} blocked site${blocked === 1 ? '' : 's'}`);
  if (payload.agentBehaviour?.reportingEnabled === false) parts.push('reporting disabled');
  return parts.join(' · ') || 'No settings';
}

function describeTarget(target) {
  if (!target || target.kind === 'all') return 'All devices';
  if (target.kind === 'group') return `Group: ${target.value}`;
  if (target.kind === 'tag') return `Tag: ${target.value}`;
  if (target.kind === 'devices') return `${(target.value ?? []).length} specific device(s)`;
  return 'All devices';
}

async function toggle(row, reload) {
  try {
    await api.patch(`/admin/agent-policies/${row.id}`, { enabled: !row.enabled });
    notifyOk('Policy updated', row.enabled ? 'It will no longer be delivered.' : 'It will be delivered on the next check-in.');
    await reload();
  } catch (err) {
    notifyError('Could not update the policy', err.message);
  }
}

async function remove(row, reload) {
  await modal({
    title: `Delete “${row.name}”?`,
    render: () => h('p.secondary', null,
      'Devices that already received this policy keep its last known settings until a policy that supersedes it is delivered. Deleting is permanent.'),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close(false) }, 'Cancel'),
      h('button.btn.btn--danger', {
        type: 'button',
        onclick: async () => {
          close(true);
          try {
            await api.delete(`/admin/agent-policies/${row.id}`);
            notifyOk('Policy deleted', row.name);
            await reload();
          } catch (err) {
            notifyError('Could not delete the policy', err.message);
          }
        },
      }, 'Delete policy'),
    ],
  });
}

/** Create / edit a policy. */
async function openEditor(existing, reload, { preset } = {}) {
  const payload = existing?.payload ?? {};
  const hardening = {
    ...(preset === 'baseline'
      ? {
        blockUsbStorage: true, blockAutorun: true, enforceFirewall: true,
        blockMacros: true, enforceBitLocker: false, blockScriptExecution: true,
        disableRdp: true, blockSuspiciousDomains: true,
      }
      : {}),
    ...(payload.hardening ?? {}),
  };

  const name = h('input.input', {
    type: 'text', value: existing?.name ?? (preset === 'baseline' ? 'Hardening baseline' : ''),
    placeholder: 'e.g. Finance team hardening',
  });

  const targetKind = h('select.select', null,
    h('option', { value: 'all', selected: (existing?.target?.kind ?? 'all') === 'all' }, 'All devices'),
    h('option', { value: 'group', selected: existing?.target?.kind === 'group' }, 'A device group'),
    h('option', { value: 'tag', selected: existing?.target?.kind === 'tag' }, 'A tag'));

  const targetValue = h('input.input', {
    type: 'text',
    value: existing?.target?.value ?? '',
    placeholder: 'Group name or tag value',
  });
  const targetField = h('div.field', { style: { display: existing?.target?.kind === 'group' || existing?.target?.kind === 'tag' ? 'flex' : 'none' } },
    h('label', null, 'Group or tag'), targetValue);
  targetKind.addEventListener('change', () => {
    targetField.style.display = targetKind.value === 'all' ? 'none' : 'flex';
  });

  const blocked = h('textarea.input', {
    rows: '3',
    placeholder: 'One pattern per line, e.g. *.bad-site.example',
    value: (payload.blockedDomains?.domains ?? payload.blockedDomains ?? DEFAULT_DENY_LIST).join?.('\n') ?? '',
  });

  const reporting = h('input', { type: 'checkbox', checked: payload.agentBehaviour?.reportingEnabled !== false });

  const toggleInputs = HARDENING_TOGGLES.map((toggle) => {
    const input = h('input', { type: 'checkbox', checked: hardening[toggle.key] === true });
    return { ...toggle, input };
  });

  await modal({
    title: existing ? `Edit ${existing.name}` : 'New policy',
    width: '720px',
    render: () => h('div.stack', null,
      h('div.field', null, h('label', null, 'Policy name'), name),
      h('div.field', null, h('label', null, 'Applies to'), targetKind, targetField),

      h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Hardening controls')),
        h('div.card__body', null,
          h('div.stack', { style: { gap: '10px' } }, toggleInputs.map((t) => (
            h('label.row', { style: { alignItems: 'flex-start', gap: '10px', cursor: 'pointer' } },
              t.input,
              h('div', null,
                h('div.small', { style: { fontWeight: '500' } }, t.label),
                h('div.small.muted', null, t.help)))
          ))))),

      h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Website blocking')),
        h('div.card__body', null,
          h('div.field', null,
            h('label', null, 'Blocked domains and patterns'),
            blocked,
            h('span.field__hint', null, 'Applied through the agent’s hosts/DNS guard. Wildcards are supported.')))),

      h('label.row', { style: { gap: '10px', cursor: 'pointer' } },
        reporting,
        h('div', null,
          h('div.small', { style: { fontWeight: '500' } }, 'Endpoint reports telemetry to the platform'),
          h('div.small.muted', null, 'Turning this off keeps the endpoint protected but invisible to the SOC.')))),

    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          if (!name.value.trim()) {
            notifyError('Name required', 'Give the policy a name the next administrator will understand.');
            return;
          }
          event.currentTarget.disabled = true;

          const hardeningPayload = {};
          for (const t of toggleInputs) hardeningPayload[t.key] = t.input.checked;

          const domains = blocked.value.split('\n').map((s) => s.trim()).filter(Boolean);

          const body = {
            name: name.value.trim(),
            enabled: existing?.enabled ?? true,
            target: targetKind.value === 'all'
              ? { kind: 'all' }
              : { kind: targetKind.value, value: targetValue.value.trim() },
            payload: {
              hardening: hardeningPayload,
              blockedDomains: { domains },
              agentBehaviour: { reportingEnabled: reporting.checked },
            },
          };

          try {
            if (existing) {
              await api.patch(`/admin/agent-policies/${existing.id}`, body);
              notifyOk('Policy saved', 'Targeted devices receive the change on their next check-in.');
            } else {
              await api.post('/admin/agent-policies', body);
              notifyOk('Policy created', 'It is live — targeted devices pick it up on check-in.');
            }
            close();
            await reload();
          } catch (err) {
            notifyError('Could not save the policy', err.message);
            event.currentTarget.disabled = false;
          }
        },
      }, existing ? 'Save changes' : 'Create policy'),
    ],
  });
}
