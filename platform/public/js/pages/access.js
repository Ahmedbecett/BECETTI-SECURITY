/**
 * Zero-trust access.
 *
 * Two things must be visible here at all times, because they are what an
 * administrator is judged on after an incident:
 *
 *   - Which applications are protected, and what each one requires.
 *   - Every access decision, including the ones that were allowed. A log of
 *     only denials cannot answer "who reached payroll last Tuesday".
 */
import { h, mount, clear, relTime, icon, num, fmtDateTime } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows, modal } from '../ui.js';

const CRITICALITY_PILL = { crown_jewel: 'danger', sensitive: 'warn', standard: 'muted' };
const DECISION_PILL = { allow: 'ok', allow_and_record: 'info', deny: 'danger' };
const DECISION_LABEL = { allow: 'Allowed', allow_and_record: 'Allowed, recorded', deny: 'Denied' };

/** Short, human labels for the posture facts the API returns. */
const POSTURE_LABEL = {
  enrolled: 'Enrolled',
  agentFresh: 'Agent current',
  diskEncrypted: 'Disk encrypted',
  realTimeProtected: 'Real-time on',
  noActiveCritical: 'No critical detections',
  osSupported: 'OS supported',
  firewallOn: 'Firewall on',
};

export async function render(container, ctx) {
  const appsHost = h('div');
  const decisionsHost = h('div');
  const policiesHost = h('div');

  // ------------------------------------------------------------- applications --
  async function loadApplications() {
    clear(appsHost).appendChild(h('div.card', null, skeletonRows(2)));
    let data;
    try {
      data = await api.get('/ztna/applications');
    } catch (err) {
      clear(appsHost).appendChild(h('div.card', null, errorState(err, loadApplications)));
      return;
    }
    const applications = data.applications ?? [];

    clear(appsHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Protected applications'),
        h('div.row', null,
          h('button.btn.btn--sm', { type: 'button', onclick: openAddApplication }, icon(ICONS.plus, 14), 'Protect an app'))),
      applications.length === 0
        ? emptyState({
          title: 'No protected applications',
          message: 'Register an internal application to decide access from device posture instead of network location.',
          iconName: 'lock',
        })
        : h('div.grid.grid--3', { style: { padding: '14px' } },
          applications.map((app) => h('div.card.card--flat', { style: { padding: '14px' } },
            h('div.row.row--between', null,
              h('div.row', { style: { gap: '8px' } },
                icon(ICONS.lock, 16),
                h('strong', null, app.name)),
              h(`span.pill.pill--${CRITICALITY_PILL[app.criticality] ?? 'muted'}`, null,
                String(app.criticality ?? '').replace(/_/g, ' '))),
            h('div.small.muted.mono', { style: { marginTop: '6px' } },
              `${app.hostname}:${app.port} · ${app.protocol}`))))));
  }

  function openAddApplication() {
    const name = h('input.input', { placeholder: 'Payroll' });
    const hostname = h('input.input', { placeholder: 'payroll.internal' });
    const port = h('input.input', { type: 'number', value: '443' });
    const protocol = h('select.select', null,
      h('option', { value: 'https' }, 'HTTPS'),
      h('option', { value: 'rdp' }, 'RDP'),
      h('option', { value: 'ssh' }, 'SSH'),
      h('option', { value: 'smb' }, 'SMB'));
    const criticality = h('select.select', null,
      h('option', { value: 'standard' }, 'Standard'),
      h('option', { value: 'sensitive' }, 'Sensitive'),
      h('option', { value: 'crown_jewel' }, 'Crown jewel'));

    modal({
      title: 'Protect an application',
      subtitle: 'Describe the asset, not the network path. Access is decided by policy, not by subnet.',
      render: (body) => {
        body.appendChild(h('div.stack', null,
          h('div.field', null, h('label', null, 'Name'), name),
          h('div.row', null,
            h('div.field.flex-1', null, h('label', null, 'Hostname'), hostname),
            h('div.field', { style: { maxWidth: '110px' } }, h('label', null, 'Port'), port)),
          h('div.row', null,
            h('div.field', null, h('label', null, 'Protocol'), protocol),
            h('div.field', null, h('label', null, 'Criticality'), criticality))));
      },
      footer: (footer) => {
        footer.appendChild(h('button.btn.btn--primary', {
          type: 'button',
          onclick: async () => {
            try {
              await api.post('/ztna/applications', {
                name: name.value.trim(),
                hostname: hostname.value.trim(),
                port: Number(port.value) || 443,
                protocol: protocol.value,
                criticality: criticality.value,
              });
              notifyOk('Application protected', name.value.trim());
              await loadApplications();
            } catch (err) {
              notifyError('Could not register', err?.message ?? 'The platform rejected the request.');
            }
          },
        }, 'Protect'));
      },
    });
  }

  // ----------------------------------------------------------------- policies --
  async function loadPolicies() {
    clear(policiesHost).appendChild(h('div.card', null, skeletonRows(3)));
    let data;
    try {
      data = await api.get('/ztna/policies');
    } catch (err) {
      clear(policiesHost).appendChild(h('div.card', null, errorState(err, loadPolicies)));
      return;
    }
    const policies = data.policies ?? [];

    clear(policiesHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Access policies'),
        h('span.small.muted', null, 'Lowest priority number wins. A device failing a mandatory posture check is denied before any policy is read.')),
      policies.length === 0
        ? emptyState({
          title: 'No policies — everything is denied',
          message: 'That is the safe default. Add a policy once your applications and posture requirements are agreed.',
          iconName: 'shield',
        })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', { class: 'num' }, 'Order'), h('th', null, 'Policy'), h('th', null, 'Action'),
              h('th', null, 'Requires'), h('th', null, 'State'), h('th', null, ''))),
            h('tbody', null, policies.map((policy) => h('tr', null,
              h('td.num', null, policy.priority),
              h('td', null,
                h('div', null, h('strong', null, policy.name)),
                h('div.small.muted', null, policy.applicationId ? 'Specific application' : 'Default for everything else')),
              h('td', null, h(`span.pill.pill--${DECISION_PILL[policy.action] ?? 'muted'}`, null,
                DECISION_LABEL[policy.action] ?? policy.action)),
              h('td.small', null, describeConditions(policy.conditions)),
              h('td', null, h(`span.pill.pill--${policy.enabled ? 'ok' : 'muted'}`, null, policy.enabled ? 'On' : 'Off')),
              h('td', null, h('button.btn.btn--sm.btn--ghost', {
                type: 'button',
                onclick: () => togglePolicy(policy),
              }, policy.enabled ? 'Disable' : 'Enable')))))))));
  }

  function describeConditions(conditions) {
    const c = conditions ?? {};
    const parts = [];
    for (const fact of c.require ?? []) parts.push(POSTURE_LABEL[fact] ?? fact);
    if (c.groups?.length) parts.push(`group ${c.groups.join('/')}`);
    if (c.platforms?.length) parts.push(c.platforms.join('/'));
    if (typeof c.maxRiskScore === 'number') parts.push(`risk ≤ ${c.maxRiskScore}`);
    return parts.length > 0 ? parts.join(' · ') : 'Nothing — matches everything';
  }

  async function togglePolicy(policy) {
    try {
      await api.patch(`/ztna/policies/${policy.id}`, { enabled: !policy.enabled });
      notifyOk(policy.enabled ? 'Policy disabled' : 'Policy enabled', policy.name);
      await loadPolicies();
    } catch (err) {
      notifyError('Could not update policy', err?.message ?? 'The platform rejected the change.');
    }
  }

  // ---------------------------------------------------------------- decisions --
  async function loadDecisions() {
    clear(decisionsHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/ztna/decisions', { limit: 50 });
    } catch (err) {
      clear(decisionsHost).appendChild(h('div.card', null, errorState(err, loadDecisions)));
      return;
    }
    const decisions = data.decisions ?? [];
    const denied = decisions.filter((d) => d.decision === 'deny').length;

    clear(decisionsHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Access log'),
        h('span.small.muted', null, `${decisions.length} decision(s) · ${denied} denied`)),
      decisions.length === 0
        ? emptyState({
          title: 'No decisions yet',
          message: 'Evaluations appear here as they happen, including the ones that were allowed.',
          iconName: 'activity',
        })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'When'), h('th', null, 'Device'), h('th', null, 'Application'),
              h('th', null, 'Decision'), h('th', null, 'Reason'), h('th', null, 'Posture'))),
            h('tbody', null, decisions.map(decisionRow))))));
  }

  /** One row of the access log. Extracted so the tree stays readable. */
  function decisionRow(d) {
    const passed = Object.values(d.posture ?? {}).filter((ok) => ok === true).length;
    const total = Object.keys(d.posture ?? {}).length;

    return h('tr', null,
      h('td.muted.small', { title: fmtDateTime(d.decidedAt) }, relTime(d.decidedAt)),
      h('td.mono.small', null, d.hostname ?? '—'),
      h('td', null, d.applicationName ?? '—'),
      h('td', null, h(`span.pill.pill--${DECISION_PILL[d.decision] ?? 'muted'}`, null,
        DECISION_LABEL[d.decision] ?? d.decision)),
      h('td.small.truncate', { style: { maxWidth: '320px' }, title: d.reason }, d.reason),
      h('td.small', null, `${passed} of ${total} checks`));
  }

  // ------------------------------------------------------------------- paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'Zero-trust access'),
        h('p.small.muted', null, 'Access follows device posture, not network location. Denied by default.')),
      h('button.btn', {
        type: 'button',
        onclick: () => Promise.all([loadApplications(), loadPolicies(), loadDecisions()]),
      }, icon(ICONS.refresh, 15), 'Refresh')),

    h('div.banner.banner--info', { role: 'note' },
      'Every decision stores the posture it was made from, so "why was this allowed?" is answerable months later.'),

    appsHost,
    policiesHost,
    decisionsHost));

  await Promise.all([loadApplications(), loadPolicies(), loadDecisions()]);
}
