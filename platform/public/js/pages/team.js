/**
 * Team & access — who can reach this workspace and with what role.
 *
 * Role changes and invitations are the two operations a security product must
 * never make easy to do by accident, so both require an explicit dialog.
 */
import { h, mount, clear, relTime, fmtDateTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError,
} from '../ui.js';

const ROLES = [
  { key: 'owner', label: 'Owner', help: 'Full control including billing, plans and deleting the workspace.' },
  { key: 'admin', label: 'Administrator', help: 'Manage devices, policies, team and settings. Cannot delete the workspace.' },
  { key: 'responder', label: 'Responder', help: 'Investigate incidents and act on endpoints. The SOC workhorse role.' },
  { key: 'analyst', label: 'Analyst', help: 'Investigate and hunt, but cannot change device state.' },
  { key: 'viewer', label: 'Viewer', help: 'Read-only. Useful for auditors and executives.' },
];

const roleHelp = (role) => ROLES.find((r) => r.key === role)?.help ?? '';

export async function render(container, ctx) {
  const membersHost = h('div');
  const invitesHost = h('div');

  mount(container, h('div.stack', null,
    h('div.row', null,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: () => loadAll() }, icon(ICONS.refresh, 15), 'Refresh'),
      h('button.btn.btn--primary', {
        type: 'button', onclick: () => openInvite(loadAll),
      }, icon(ICONS.plus, 15), 'Invite a teammate')),
    membersHost,
    invitesHost));

  async function loadAll() {
    await Promise.all([loadMembers(), loadInvitations()]);
  }

  async function loadMembers() {
    clear(membersHost).appendChild(h('div.card', null, skeletonRows(4, 4)));
    let data;
    try {
      data = await api.get('/members');
    } catch (err) {
      clear(membersHost).appendChild(h('div.card', null, errorState(err, loadAll)));
      return;
    }

    const rows = data.items ?? data.members ?? (Array.isArray(data) ? data : []);
    const card = h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Members'),
        h('span.small.muted', null, `${rows.length} seat(s) in use`)));

    if (rows.length === 0) {
      card.appendChild(emptyState({
        title: 'No members',
        message: 'Invite the people who will actually run this workspace.',
        iconName: 'team',
      }));
      membersHost.replaceChildren(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Person'), h('th', null, 'Role'), h('th', null, 'Joined'), h('th', null, 'MFA'), h('th'))),
        h('tbody', null, rows.map((member) => buildMemberRow(member, loadAll))))));

    membersHost.replaceChildren(card);
  }

  async function loadInvitations() {
    let data;
    try {
      data = await api.get('/invitations');
    } catch {
      return; // invitations are supplementary; a role without access still sees members
    }
    const rows = data.items ?? data.invitations ?? (Array.isArray(data) ? data : []);
    if (rows.length === 0) { clear(invitesHost); return; }

    clear(invitesHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Pending invitations'),
        h('span.small.muted', null, `${rows.length} waiting`)),
      h('div.table-wrap', null,
        h('table.table', null,
          h('thead', null, h('tr', null,
            h('th', null, 'Email'), h('th', null, 'Role'), h('th', null, 'Expires'), h('th'))),
          h('tbody', null, rows.map((invite) => h('tr', null,
            h('td', null, invite.email),
            h('td.secondary.small', null, invite.role),
            h('td.muted.small', null, relTime(invite.expiresAt)),
            h('td', null, h('button.btn.btn--sm', {
              type: 'button',
              onclick: async () => {
                try {
                  await api.delete(`/invitations/${invite.id}`);
                  notifyOk('Invitation revoked', invite.email);
                  await loadAll();
                } catch (err) {
                  notifyError('Could not revoke', err.message);
                }
              },
            }, 'Revoke')))))))));
  }

  await loadAll();
}

function buildMemberRow(member, reload) {
  const role = member.role ?? member.userRole;
  return h('tr', null,
    h('td', null,
      h('div', { style: { fontWeight: '500' } }, member.displayName ?? member.email ?? 'Unknown'),
      member.displayName ? h('div.table__host-sub', null, member.email) : null),
    h('td', null,
      h('span.pill.pill--plain.pill--muted', { title: roleHelp(role) }, role ?? 'member')),
    h('td.muted.small', null, fmtDateTime(member.createdAt ?? member.joinedAt)),
    h('td', null, member.mfaEnabled
      ? h('span.pill.pill--ok', null, 'Enabled')
      : h('span.pill.pill--warn', null, 'Not enabled')),
    h('td', null, h('div.row', { style: { gap: '6px' } },
      h('button.btn.btn--sm', {
        type: 'button',
        onclick: () => openRoleChange(member, reload),
      }, 'Change role'),
      h('button.btn.btn--danger.btn--sm', {
        type: 'button',
        onclick: () => openRemove(member, reload),
      }, 'Remove'))));
}

async function openRoleChange(member, reload) {
  const role = h('select.select', null, ROLES.map((r) => (
    h('option', { value: r.key, selected: (member.role ?? member.userRole) === r.key }, r.label))));
  const help = h('p.small.muted', null, roleHelp(role.value));
  role.addEventListener('change', () => { help.textContent = roleHelp(role.value); });

  await modal({
    title: `Change ${member.displayName ?? member.email ?? 'this member'}'s role`,
    render: () => h('div.stack', null,
      h('div.field', null, h('label', null, 'Role'), role, help),
      h('div.banner.banner--warn', null,
        'The change takes effect on their next request. A role that removes access also blocks the ability to act on endpoints immediately.')),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          event.currentTarget.disabled = true;
          try {
            await api.patch(`/members/${member.id ?? member.userId}`, { role: role.value });
            notifyOk('Role updated', `Now ${role.value}.`);
            close();
            await reload();
          } catch (err) {
            notifyError('Could not change the role', err.message);
            event.currentTarget.disabled = false;
          }
        },
      }, 'Save role'),
    ],
  });
}

async function openRemove(member, reload) {
  await modal({
    title: `Remove ${member.displayName ?? member.email ?? 'this member'}?`,
    render: () => h('p.secondary', null,
      'They lose access to this workspace immediately. Their audit history stays — an audit trail that could be deleted by removing a user would not be an audit trail.'),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close(false) }, 'Cancel'),
      h('button.btn.btn--danger', {
        type: 'button',
        onclick: async () => {
          try {
            await api.delete(`/members/${member.id ?? member.userId}`);
            notifyOk('Member removed', 'Their access to this workspace has ended.');
            await reload();
          } catch (err) {
            notifyError('Could not remove the member', err.message);
          }
        },
      }, 'Remove access'),
    ],
  });
}

async function openInvite(reload) {
  const email = h('input.input', { type: 'email', placeholder: 'person@company.com' });
  const role = h('select.select', null, ROLES.map((r) => (
    h('option', { value: r.key, selected: r.key === 'analyst' }, r.label))));
  const help = h('p.small.muted', null, roleHelp('analyst'));
  role.addEventListener('change', () => { help.textContent = roleHelp(role.value); });

  await modal({
    title: 'Invite a teammate',
    render: () => h('div.stack', null,
      h('div.field', null, h('label', null, 'Work email'), email),
      h('div.field', null, h('label', null, 'Role'), role, help),
      h('p.small.muted', null,
        'The invitation expires in 7 days. The invitee sets their own password; you never see it.')),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          if (!email.value.trim()) {
            notifyError('Email required', 'Enter the address to invite.');
            return;
          }
          event.currentTarget.disabled = true;
          try {
            await api.post('/invitations', { email: email.value.trim(), role: role.value });
            notifyOk('Invitation created', `An invite is waiting for ${email.value.trim()}.`);
            close();
            await reload();
          } catch (err) {
            notifyError('Could not create the invitation', err.message);
            event.currentTarget.disabled = false;
          }
        },
      }, 'Send invitation'),
    ],
  });
}
