/**
 * Patch management.
 *
 * The screen answers one question an administrator can act on: which machines
 * are still exposed, and what will fix them. Progress is shown per rollout
 * because a single fleet-wide percentage hides the machine that keeps failing.
 */
import { h, mount, clear, relTime, icon, num, fmtDate } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows, meter, modal } from '../ui.js';

const SEVERITY_PILL = { critical: 'danger', important: 'warn', moderate: 'info', low: 'muted' };
const PRIORITY_LABEL = { emergency: 'Emergency — 24h', urgent: 'Urgent — 72h', scheduled: 'Scheduled — 14d', routine: 'Routine — 30d' };
const STATE_PILL = {
  verified: 'ok', installed: 'info', reboot_required: 'warn', downloading: 'info',
  pending: 'muted', failed: 'danger', skipped: 'muted',
};

export async function render(container, ctx) {
  const exposureHost = h('div');
  const rolloutsHost = h('div');
  const catalogHost = h('div');

  // --------------------------------------------------------------- exposure --
  async function loadExposure() {
    clear(exposureHost).appendChild(h('div.card', null, skeletonRows(3)));
    let data;
    try {
      data = await api.get('/patches/exposure');
    } catch (err) {
      clear(exposureHost).appendChild(h('div.card', null, errorState(err, loadExposure)));
      return;
    }
    const exposure = data.exposure ?? [];

    const header = h('div.card__header', null,
      h('h3', null, 'Still exposed'),
      h('span.small.muted', null, exposure.length === 0 ? 'No open CVEs' : `${exposure.length} CVE(s) open`));

    // An empty exposure list means one of two very different things: the
    // catalogue is empty and nothing is being tracked at all, or every tracked
    // patch has been verified. The screen must not present the first as the
    // second, so the wording covers both and names which one to check.
    const body = exposure.length === 0
      ? emptyState({
        title: 'No open exposure recorded',
        message: 'No CVE in the configured catalogue is outstanding against a device. '
          + 'If the catalogue below is empty, nothing is being tracked yet — this is not a clean bill of health.',
        iconName: 'check',
      })
      : h('div.table-wrap', null,
        h('table.table', null,
          h('thead', null, h('tr', null,
            h('th', null, 'CVE'), h('th', null, 'Severity'),
            h('th', { class: 'num' }, 'Exposed devices'), h('th', null, 'Fixed by'))),
          h('tbody', null, exposure.map((row) => h('tr', null,
            h('td.mono', null, row.cve),
            h('td', null, h(`span.pill.pill--${SEVERITY_PILL[row.severity] ?? 'muted'}`, null, row.severity)),
            h('td.num', null, num(row.exposedDevices, 0)),
            h('td.mono.small', null, (row.patches ?? []).join(', ')))))));

    clear(exposureHost).appendChild(h('div.card', null, header, body));
  }

  // --------------------------------------------------------------- rollouts --
  async function loadRollouts() {
    clear(rolloutsHost).appendChild(h('div.card', null, skeletonRows(3)));
    let data;
    try {
      data = await api.get('/patches/rollouts');
    } catch (err) {
      clear(rolloutsHost).appendChild(h('div.card', null, errorState(err, loadRollouts)));
      return;
    }
    const rollouts = data.rollouts ?? [];

    clear(rolloutsHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Rollouts'),
        h('span.small.muted', null, `${rollouts.length} campaign(s)`)),
      rollouts.length === 0
        ? emptyState({
          title: 'No rollouts yet',
          message: 'Create one from the catalogue below. Deployments respect the maintenance window you set.',
          iconName: 'download',
        })
        : h('div.stack', null, rollouts.map(rolloutRow))));
  }

  function rolloutRow(rollout) {
    const progress = rollout.progress ?? {};
    const percent = progress.percentComplete ?? 0;

    return h('div', { style: { padding: '14px 0', borderBottom: '1px solid var(--border-subtle)' } },
      h('div.row.row--between', null,
        h('div', null,
          h('div', null, h('strong', null, rollout.name)),
          h('div.small.muted', null,
            `${rollout.identifier} · ${rollout.title ?? ''}`
            + (rollout.maintenanceStart
              ? ` · window ${rollout.maintenanceStart}–${rollout.maintenanceEnd}`
              : ''))),
        h('div.row', null,
          h(`span.pill.pill--${SEVERITY_PILL[rollout.severity] ?? 'muted'}`, null, rollout.severity),
          rollout.status === 'draft'
            ? h('button.btn.btn--sm.btn--primary', { type: 'button', onclick: () => launch(rollout) }, 'Launch')
            : h('span.pill.pill--plain', null, rollout.status))),
      h('div.mt-1', null, meter(percent, { max: 100 })),
      h('div.small.muted', { style: { marginTop: '6px' } },
        `${progress.verified ?? 0} verified · ${progress.installed ?? 0} installed · `
        + `${progress.failed ?? 0} failed · ${progress.remaining ?? 0} waiting of ${progress.total ?? 0}`),
      (progress.failed ?? 0) > 0
        ? h('p.small.warn-text', { style: { marginBottom: 0 } },
          `${progress.failed} device(s) failed to install. Open the rollout to see the reported reason.`)
        : null);
  }

  async function launch(rollout) {
    try {
      const result = await api.post(`/patches/rollouts/${rollout.id}/launch`);
      notifyOk('Rollout launched', result.inWindow
        ? `${result.devices} device(s) dispatched.`
        : `${result.devices} device(s) queued — they install in the next maintenance window.`);
      await loadRollouts();
    } catch (err) {
      notifyError('Could not launch', err?.message ?? 'The platform rejected the request.');
    }
  }

  // ---------------------------------------------------------------- catalog --
  async function loadCatalog() {
    clear(catalogHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/patches/catalog');
    } catch (err) {
      clear(catalogHost).appendChild(h('div.card', null, errorState(err, loadCatalog)));
      return;
    }
    const patches = data.patches ?? [];

    clear(catalogHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Patch catalogue'),
        h('div.row', null,
          h('button.btn.btn--sm', { type: 'button', onclick: openAddPatch }, icon(ICONS.plus, 14), 'Add bulletin'))),
      patches.length === 0
        ? emptyState({
          title: 'Catalogue is empty',
          message: 'Add a vendor bulletin (or let the agent report available updates) to start a rollout.',
          iconName: 'policy',
        })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'Bulletin'), h('th', null, 'Platform'), h('th', null, 'Severity'),
              h('th', null, 'Priority'), h('th', null, 'CVEs'), h('th', null, 'Released'), h('th', null, ''))),
            h('tbody', null, patches.map((patch) => h('tr', null,
              h('td', null,
                h('div', null, h('strong', null, patch.identifier)),
                h('div.small.muted.truncate', { style: { maxWidth: '320px' } }, patch.title)),
              h('td.small', null, patch.platform),
              h('td', null, h(`span.pill.pill--${SEVERITY_PILL[patch.severity] ?? 'muted'}`, null, patch.severity)),
              h('td.small', { title: `${patch.priority?.withinHours ? 'within ' + patch.priority.withinHours + 'h' : 'within ' + (patch.priority?.withinDays ?? '?') + 'd'}` },
                PRIORITY_LABEL[patch.priority?.level] ?? patch.priority?.level ?? '—'),
              h('td.mono.small', null, (patch.cves ?? []).length > 0 ? patch.cves.join(', ') : '—'),
              h('td.small.muted', null, patch.releasedAt ? fmtDate(patch.releasedAt) : '—'),
              h('td', null,
                h('button.btn.btn--sm', { type: 'button', onclick: () => openRollout(patch) }, 'Roll out')))))))));
  }

  function openRollout(patch) {
    const name = h('input.input', { value: `${patch.identifier} rollout` });
    const start = h('input.input', { type: 'time', value: '22:00' });
    const end = h('input.input', { type: 'time', value: '04:00' });
    const groups = h('input.input', { placeholder: 'Group names, comma separated (empty = all devices)' });

    modal({
      title: `Roll out ${patch.identifier}`,
      subtitle: 'Deployments only run inside the maintenance window. A reboot never happens mid-morning.',
      render: (body) => {
        body.appendChild(h('div.stack', null,
          h('div.field', null, h('label', null, 'Rollout name'), name),
          h('div.row', null,
            h('div.field', null, h('label', null, 'Window starts'), start),
            h('div.field', null, h('label', null, 'Window ends'), end)),
          h('div.field', null,
            h('label', null, 'Target groups'), groups,
            h('div.field__hint', null, 'Leave empty to target every enrolled device.'))));
      },
      footer: (footer) => {
        footer.appendChild(h('button.btn.btn--primary', {
          type: 'button',
          onclick: async () => {
            try {
              await api.post('/patches/rollouts', {
                patchId: patch.id,
                name: name.value.trim() || `${patch.identifier} rollout`,
                maintenanceStart: start.value || undefined,
                maintenanceEnd: end.value || undefined,
                targetGroups: groups.value.split(',').map((g) => g.trim()).filter(Boolean),
              });
              notifyOk('Rollout created', 'Review it in the Rollouts list, then launch it.');
              await loadRollouts();
            } catch (err) {
              notifyError('Could not create rollout', err?.message ?? 'The platform rejected the request.');
            }
          },
        }, 'Create draft'));
      },
    });
  }

  function openAddPatch() {
    const identifier = h('input.input', { placeholder: 'KB5034441 or package name' });
    const platform = h('select.select', null,
      h('option', { value: 'windows' }, 'Windows'),
      h('option', { value: 'linux' }, 'Linux'),
      h('option', { value: 'macos' }, 'macOS'));
    const title = h('input.input', { placeholder: 'What this update fixes' });
    const severity = h('select.select', null,
      h('option', { value: 'critical' }, 'Critical'),
      h('option', { value: 'important', selected: true }, 'Important'),
      h('option', { value: 'moderate' }, 'Moderate'),
      h('option', { value: 'low' }, 'Low'));
    const cves = h('input.input', { placeholder: 'CVE-2024-21412, CVE-2024-21338' });
    const reboot = h('input', { type: 'checkbox', checked: true });

    modal({
      title: 'Add a patch bulletin',
      render: (body) => {
        body.appendChild(h('div.stack', null,
          h('div.row', null,
            h('div.field', null, h('label', null, 'Identifier'), identifier),
            h('div.field', null, h('label', null, 'Platform'), platform)),
          h('div.field', null, h('label', null, 'Title'), title),
          h('div.row', null,
            h('div.field', null, h('label', null, 'Severity'), severity),
            h('div.field', null, h('label', null, 'CVEs closed'), cves)),
          h('div.row', { style: { gap: '8px', alignItems: 'center' } },
            reboot, h('span.small', null, 'Requires a reboot to finish'))));
      },
      footer: (footer) => {
        footer.appendChild(h('button.btn.btn--primary', {
          type: 'button',
          onclick: async () => {
            try {
              await api.post('/patches/catalog', {
                identifier: identifier.value.trim(),
                platform: platform.value,
                title: title.value.trim(),
                severity: severity.value,
                cves: cves.value.split(',').map((c) => c.trim()).filter(Boolean),
                requiresReboot: reboot.checked,
              });
              notifyOk('Bulletin added', identifier.value.trim());
              await loadCatalog();
            } catch (err) {
              notifyError('Could not add bulletin', err?.message ?? 'Check the identifier and CVE format.');
            }
          },
        }, 'Add'));
      },
    });
  }

  // ----------------------------------------------------------------- paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'Patch management'),
        h('p.small.muted', null, 'Which machines are still exposed to a known CVE, and the rollout that closes it.')),
      h('button.btn', { type: 'button', onclick: () => Promise.all([loadExposure(), loadRollouts(), loadCatalog()]) },
        icon(ICONS.refresh, 15), 'Refresh')),

    h('div.banner.banner--info', { role: 'note' },
      'An exposure is only closed when a device reports the patch as verified. A scheduled rollout does not count.'),

    exposureHost,
    rolloutsHost,
    catalogHost));

  await Promise.all([loadExposure(), loadRollouts(), loadCatalog()]);
}
