/**
 * Devices — the fleet list, and the place an administrator isolates a machine.
 *
 * Isolation is the highest-consequence button in the product: it cuts a
 * machine off the network, which stops ransomware spreading and also stops the
 * user working. It therefore (a) requires an explicit reason, (b) is confirmed
 * in a dialog that states the consequence, and (c) is reversible from the same
 * row. The API additionally enforces four-eyes approval server-side.
 */
import { h, mount, clear, relTime, fmtDateTime, num, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api, ApiError } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError, meter,
} from '../ui.js';

const PAGE_SIZE = 50;

export async function render(container, ctx) {
  const view = {
    search: '',
    status: '',
    sort: 'risk',
    offset: 0,
    total: 0,
    rows: [],
    loading: true,
    error: null,
  };

  const searchInput = h('input.input', {
    type: 'search',
    placeholder: 'Search hostname, OS or IP…',
    'aria-label': 'Search devices',
    oninput: debounce((event) => {
      view.search = event.target.value.trim();
      view.offset = 0;
      load();
    }, 250),
  });

  const statusSelect = h('select.select', {
    'aria-label': 'Filter by status',
    style: { width: 'auto' },
    onchange: (event) => { view.status = event.target.value; view.offset = 0; load(); },
  },
    h('option', { value: '' }, 'All statuses'),
    h('option', { value: 'online' }, 'Online'),
    h('option', { value: 'at_risk' }, 'At risk'),
    h('option', { value: 'isolated' }, 'Isolated'),
    h('option', { value: 'offline' }, 'Offline'));

  const sortSelect = h('select.select', {
    'aria-label': 'Sort devices',
    style: { width: 'auto' },
    onchange: (event) => { view.sort = event.target.value; load(); },
  },
    h('option', { value: 'risk' }, 'Highest risk first'),
    h('option', { value: 'recent' }, 'Most recently seen'),
    h('option', { value: 'hostname' }, 'Hostname A–Z'),
    h('option', { value: 'created' }, 'Newest enrolled'));

  const tableHost = h('div');

  const shell = h('div.stack', null,
    h('div.row', null,
      h('div.search', null, icon(ICONS.search, 15), searchInput),
      statusSelect,
      sortSelect,
      h('div.flex-1'),
      h('button.btn', {
        type: 'button',
        onclick: () => load(),
        title: 'Refresh the device list',
      }, icon(ICONS.refresh, 15), 'Refresh'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: () => openEnrolDialog(ctx, load),
      }, icon(ICONS.plus, 15), 'Enrol device')),
    tableHost);

  mount(container, shell);

  document.addEventListener('becetti:view-refresh', () => load(), { once: true });

  async function load() {
    view.loading = true;
    view.error = null;
    paintTable();
    try {
      const query = {
        limit: PAGE_SIZE,
        offset: view.offset,
        sort: view.sort,
      };
      if (view.search) query.search = view.search;
      if (view.status) query.status = view.status;

      const data = await api.get('/devices', query);
      view.rows = data.items ?? data.devices ?? [];
      view.total = data.total ?? view.rows.length;
    } catch (err) {
      view.error = err;
      view.rows = [];
    } finally {
      view.loading = false;
      paintTable();
    }
  }

  function paintTable() {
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
        title: view.search || view.status ? 'No matching devices' : 'No endpoints enrolled yet',
        message: view.search || view.status
          ? 'Try clearing the search or status filter.'
          : 'Enrol a Windows endpoint by generating a one-time enrolment code and pasting it into the agent under Settings → SOC Platform.',
        iconName: 'devices',
        action: h('button.btn.btn--primary', {
          type: 'button', onclick: () => openEnrolDialog(ctx, load),
        }, icon(ICONS.plus, 15), 'Enrol the first device'),
      }));
      tableHost.appendChild(card);
      return;
    }

    const rows = view.rows.map((device) => buildRow(device, ctx, load));

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Endpoint'),
          h('th', null, 'Status'),
          h('th', { class: 'num' }, 'Risk'),
          h('th', { class: 'num' }, 'Posture'),
          h('th', null, 'Last seen'),
          h('th', null, 'Controls'))),
        h('tbody', null, rows))));

    card.appendChild(h('div.card__body.card__body--tight', null,
      h('div.row', { style: { justifyContent: 'space-between' } },
        h('span.small.muted', null,
          view.total > view.rows.length
            ? `Showing ${view.offset + 1}–${view.offset + view.rows.length} of ${num(view.total)}`
            : `${num(view.rows.length)} device${view.rows.length === 1 ? '' : 's'}`),
        h('div.row', null,
          h('button.btn.btn--sm', {
            type: 'button', disabled: view.offset === 0,
            onclick: () => { view.offset = Math.max(0, view.offset - PAGE_SIZE); load(); },
          }, 'Previous'),
          h('button.btn.btn--sm', {
            type: 'button', disabled: view.offset + view.rows.length >= view.total,
            onclick: () => { view.offset += PAGE_SIZE; load(); },
          }, 'Next')))));

    tableHost.appendChild(card);
  }

  await load();
}

function buildRow(device, ctx, reload) {
  const isolated = device.status === 'isolated';
  const risk = Number(device.riskScore ?? 0);
  const posture = device.postureScore;

  return h('tr', { dataset: { clickable: '' } },
    h('td', { onclick: () => openDeviceDetail(device, ctx, reload) },
      h('div.table__host', null,
        h('span', { style: { color: 'var(--text-muted)' } }, icon(ICONS.devices, 16)),
        h('div', null,
          h('div.table__host-name', null, device.hostname ?? 'Unnamed device'),
          h('div.table__host-sub', null,
            [device.osVersion ?? device.platform, device.ipAddress, device.groupName]
              .filter(Boolean).join(' · ') || 'No system details reported')))),

    h('td', { onclick: () => openDeviceDetail(device, ctx, reload) }, statusPill(device.status)),

    h('td.num', { onclick: () => openDeviceDetail(device, ctx, reload) },
      h('span', {
        class: risk >= 70 ? 'danger-text' : risk >= 40 ? 'warn-text' : 'secondary',
        style: { fontWeight: '600' },
      }, Number.isFinite(risk) && device.riskScore != null ? String(Math.round(risk)) : '—')),

    h('td', { style: { minWidth: '110px' }, onclick: () => openDeviceDetail(device, ctx, reload) },
      posture == null
        ? h('span.muted.small', null, '—')
        : h('div', { style: { minWidth: '90px' } },
          meter(posture),
          h('div.small.muted.mt-1', null, `${posture}/100`))),

    h('td.muted.small', { onclick: () => openDeviceDetail(device, ctx, reload) },
      relTime(device.lastSeenAt)),

    h('td', null,
      h('div.row', { style: { gap: '6px' } },
        isolated
          ? h('button.btn.btn--sm', {
            type: 'button',
            onclick: (event) => { event.stopPropagation(); releaseDevice(device, reload); },
          }, icon(ICONS.unlock, 14), 'Release')
          : h('button.btn.btn--sm.btn--danger', {
            type: 'button',
            onclick: (event) => { event.stopPropagation(); isolateDevice(device, reload); },
            title: 'Cut this endpoint off the network immediately',
          }, icon(ICONS.lock, 14), 'Isolate'),
        h('button.btn.btn--ghost.btn--sm', {
          type: 'button',
          onclick: (event) => { event.stopPropagation(); openDeviceDetail(device, ctx, reload); },
        }, icon(ICONS.chevronRight, 14)))));
}

/** The emergency control. Requires a reason and states the consequence. */
async function isolateDevice(device, reload) {
  const reason = h('textarea.input', {
    rows: '3',
    placeholder: 'e.g. Ransomware detections on this host; cutting it off to stop lateral movement.',
    maxlength: '500',
  });
  const confirmOnly = h('input', { type: 'checkbox' });

  // The confirm button starts disabled and is enabled by the checkbox/textarea
  // listeners attached during construction — not after mounting, so there is no
  // window in which an unacknowledged click could fire.
  const confirmButton = h('button.btn.btn--danger', {
    type: 'button',
    disabled: true,
    onclick: async () => {
      const reasonText = reason.value.trim();
      closeDialog();
      await runIsolation(device, reasonText, reload);
    },
  }, icon(ICONS.lock, 15), 'Isolate endpoint');

  let closeDialog = () => {};

  const sync = () => {
    confirmButton.disabled = !(confirmOnly.checked && reason.value.trim().length >= 5);
  };
  reason.addEventListener('input', sync);
  confirmOnly.addEventListener('change', sync);

  await modal({
    title: `Isolate ${device.hostname ?? 'this endpoint'}?`,
    render: () => h('div.stack', null,
      h('div.banner.banner--warn', null,
        h('div', null,
          h('strong', null, 'This cuts the machine off the network right now.'),
          h('p.small', { style: { marginTop: '4px' } },
            'The user loses network, shared drives and internet access. The security agent keeps reporting over its own channel, so you can still see the device and release it when the threat is contained.'))),
      h('div.field', null,
        h('label', null, 'Reason (recorded in the audit trail)'),
        reason,
        h('span.field__hint', null, 'Be specific: this is what the next responder reads.')),
      h('label.row', { style: { gap: '8px', fontSize: '13px', cursor: 'pointer' } },
        confirmOnly,
        h('span', null, 'I understand this endpoint will lose network access immediately.'))),
    footer: (close) => {
      closeDialog = close;
      return [
        h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
        confirmButton,
      ];
    },
  });
}

async function runIsolation(device, reason, reload) {
  try {
    await api.post(`/devices/${device.id}/isolate`, { reason });
    notifyOk('Endpoint isolated', `${device.hostname ?? 'Device'} has been cut off from the network.`);
    await reload();
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      notifyError('Already isolated', err.message);
    } else {
      notifyError('Isolation failed', err.message);
    }
  }
}

async function releaseDevice(device, reload) {
  const confirmed = await modal({
    title: `Release ${device.hostname ?? 'this endpoint'}?`,
    render: () => h('p.secondary', null,
      'Network access is restored immediately. Only do this once you are confident the threat is contained — release is not reversible without isolating again.'),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close(false) }, 'Cancel'),
      h('button.btn.btn--primary', { type: 'button', onclick: () => close(true) }, 'Release isolation'),
    ],
  });
  if (!confirmed) return;

  try {
    await api.post(`/devices/${device.id}/release`, {});
    notifyOk('Isolation released', `${device.hostname ?? 'Device'} is back on the network.`);
    await reload();
  } catch (err) {
    notifyError('Release failed', err.message);
  }
}

/** Full device record with posture, actions and action history. */
async function openDeviceDetail(device, ctx, reload) {
  const detailHost = h('div', null, h('div.row', null, h('span.spinner'), h('span.muted', null, 'Loading device…')));
  const actionsHost = h('div');

  await modal({
    title: device.hostname ?? 'Device',
    width: '720px',
    render: () => h('div.stack', null, detailHost, actionsHost),
    footer: (close) => [h('button.btn', { type: 'button', onclick: () => close() }, 'Close')],
  });

  let detail;
  try {
    detail = await api.get(`/devices/${device.id}`);
  } catch (err) {
    clear(detailHost).appendChild(errorState(err));
    return;
  }

  clear(detailHost).appendChild(buildDetailBody(detail));

  clear(actionsHost).appendChild(buildActionsCard(device, reloadActions));

  async function reloadActions() {
    const history = await api.get(`/devices/${device.id}/actions`).catch(() => null);
    const host = document.getElementById('action-history');
    if (!host || !history) return;
    const rows = history.items ?? history.actions ?? [];
    clear(host).appendChild(rows.length === 0
      ? h('p.small.muted', { style: { padding: '0 16px 16px' } }, 'No actions have been run on this device yet.')
      : h('div.table-wrap', null,
        h('table.table', null,
          h('thead', null, h('tr', null,
            h('th', null, 'Action'), h('th', null, 'Status'), h('th', null, 'Requested'), h('th', null, 'By'))),
          h('tbody', null, rows.slice(0, 10).map((a) => h('tr', null,
            h('td', null, describeAction(a.action ?? a.actionType)),
            h('td', null, statusPill(a.status)),
            h('td.muted.small', null, relTime(a.createdAt ?? a.requestedAt)),
            h('td.secondary.small', null, a.requestedByName ?? a.actorEmail ?? '—')))))));
  }
  await reloadActions();
}

function buildDetailBody(detail) {
  const device = detail.device ?? detail;
  const facts = [
    ['Status', null, device.status],
    ['Platform', device.osVersion ?? device.platform],
    ['Architecture', device.architecture],
    ['IP address', device.ipAddress],
    ['Group', device.groupName],
    ['Agent version', device.agentVersion],
    ['Enrolled', fmtDateTime(device.createdAt)],
    ['Last seen', fmtDateTime(device.lastSeenAt)],
  ];

  return h('div.stack', null,
    device.status === 'isolated'
      ? h('div.banner.banner--danger', null,
        icon(ICONS.lock, 16),
        h('div', null,
          h('strong', null, 'This endpoint is isolated.'),
          h('p.small', { style: { marginTop: '2px' } },
            'It cannot reach the network. Use Release on the device row to restore access.')))
      : null,
    h('div.card.card--flat', null,
      h('div.card__header', null, h('h3', null, 'System')),
      h('div.card__body', null,
        h('dl', { style: { display: 'grid', gridTemplateColumns: '140px 1fr', gap: '8px 16px', margin: 0 } },
          facts.flatMap(([label, value, statusKey]) => [
            h('dt.small.muted', null, label),
            h('dd.small', { style: { margin: 0 } },
              statusKey ? statusPill(statusKey) : (value ?? '—')),
          ])))),
    device.riskFactors?.length
      ? h('div.card.card--flat', null,
        h('div.card__header', null, h('h3', null, 'Risk factors')),
        h('div.card__body', null,
          h('ul', { style: { margin: 0, paddingLeft: '18px' } },
            device.riskFactors.map((factor) => h('li.small.secondary', null,
              typeof factor === 'string' ? factor : (factor.label ?? factor.reason ?? JSON.stringify(factor)))))))
      : null);
}

function describeAction(action) {
  const labels = {
    full_scan: 'Full scan',
    yara_scan: 'YARA scan',
    collect_triage: 'Collect triage',
    collect_forensics: 'Collect forensics',
    update_signatures: 'Update signatures',
    flush_dns: 'Flush DNS',
    restart_agent: 'Restart agent',
    disable_usb: 'Disable USB',
    kill_process: 'Kill process',
    quarantine_file: 'Quarantine file',
  };
  return labels[action] ?? String(action ?? '').replace(/_/g, ' ');
}

/** Enrolment: mint a single-use code the agent redeems. */
async function openEnrolDialog(ctx, reload) {
  const hostname = h('input.input', { type: 'text', placeholder: 'Optional label, e.g. Finance-Laptop-04' });
  const codeHost = h('div');

  await modal({
    title: 'Enrol a Windows endpoint',
    render: () => h('div.stack', null,
      h('p.secondary', null,
        'Generate a one-time enrolment code, then paste it into the endpoint under ',
        h('strong', null, 'Settings → SOC Platform'),
        '. The code works once and expires in 24 hours.'),
      h('div.field', null,
        h('label', null, 'Label (optional)'),
        hostname),
      codeHost),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Close'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          const button = event.currentTarget;
          button.disabled = true;
          try {
            const result = await api.post('/enrollment-tokens', {
              label: hostname.value.trim() || null,
              expiresInHours: 24,
            });
            const code = result.code ?? result.token ?? '';
            const endpoint = result.endpointUrl ?? `${window.location.origin.replace(/\/$/, '')}`;
            clear(codeHost).appendChild(h('div.card.card--flat', null,
              h('div.card__body', null,
                h('div.field', null,
                  h('label', null, 'Enrolment code'),
                  h('div.row', null,
                    h('input.input.mono', { value: code, readonly: true, onfocus: (e) => e.target.select() }),
                    h('button.btn', {
                      type: 'button',
                      onclick: async () => {
                        try {
                          await navigator.clipboard.writeText(code);
                          notifyOk('Copied', 'Enrolment code copied to the clipboard.');
                        } catch {
                          notifyError('Copy failed', 'Select the code and copy it manually.');
                        }
                      },
                    }, 'Copy'))),
                h('div.field.mt-3', null,
                  h('label', null, 'Platform address'),
                  h('input.input.mono', { value: endpoint, readonly: true, onfocus: (e) => e.target.select() })),
                h('p.small.muted.mt-3', null,
                  `Expires ${fmtDateTime(result.expiresAt)}. The endpoint appears in this list within a minute of enrolling.`))));
            await reload();
          } catch (err) {
            notifyError('Could not create the enrolment code', err.message);
          } finally {
            button.disabled = false;
          }
        },
      }, icon(ICONS.plus, 15), 'Generate code'),
    ],
  });
}

function debounce(fn, ms) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

/**
 * The response-action panel. Extracted from the modal body so the JSX-ish
 * nesting stays shallow enough to read; a misplaced paren here used to make
 * the whole console fail to parse.
 */
function buildActionsCard(device, reloadActions) {
  const ACTIONS = [
    'full_scan', 'yara_scan', 'collect_triage', 'collect_forensics',
    'update_signatures', 'flush_dns', 'restart_agent', 'disable_usb',
  ];

  const buttons = ACTIONS.map((action) => h('button.btn.btn--sm', {
    type: 'button',
    onclick: async (event) => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await api.post(`/devices/${device.id}/actions`, { action });
        notifyOk('Action queued', `${describeAction(action)} will run the next time the agent checks in.`);
        await reloadActions();
      } catch (err) {
        notifyError('Could not queue action', err.message);
      } finally {
        button.disabled = false;
      }
    },
  }, describeAction(action)));

  return h('div.card.card--flat', null,
    h('div.card__header', null, h('h3', null, 'Available actions')),
    h('div.card__body', null, h('div.row', null, buttons)),
    h('div', { id: 'action-history' }));
}
