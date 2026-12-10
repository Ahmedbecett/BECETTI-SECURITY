/**
 * Settings — workspace identity, plan, branding and the audit trail.
 *
 * Branding is here because an MSP resells this console under its own name:
 * the customer sees the provider's mark, not BECETTI's. The audit trail is
 * here because "who isolated that machine at 2am" must be answerable.
 */
import { h, mount, clear, relTime, fmtDateTime, num, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import {
  statusPill, emptyState, errorState, skeletonRows, notifyOk, notifyError, meter,
} from '../ui.js';

export async function render(container, ctx) {
  const tenantHost = h('div');
  const planHost = h('div');
  const auditHost = h('div');

  mount(container, h('div.stack', null, tenantHost, planHost, auditHost));

  await Promise.all([loadTenant(), loadPlan(), loadAudit()]);

  async function loadTenant() {
    clear(tenantHost).appendChild(h('div.card', null, skeletonRows(3, 3)));
    let tenant;
    try {
      tenant = await api.get('/tenant');
    } catch (err) {
      clear(tenantHost).appendChild(h('div.card', null, errorState(err, loadTenant)));
      return;
    }

    const t = tenant;
    const settings = t.settings ?? {};

    const name = h('input.input', { type: 'text', value: t.name ?? '', maxlength: '200' });
    const brandName = h('input.input', {
      type: 'text', value: settings.brandName ?? '', placeholder: 'Your company name (shown to end users)',
    });
    const supportEmail = h('input.input', {
      type: 'email', value: settings.supportEmail ?? '', placeholder: 'soc@yourcompany.com',
    });
    const locale = h('input.input', {
      type: 'text', value: settings.locale ?? 'en', maxlength: '10',
      placeholder: 'en',
    });

    clear(tenantHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Workspace'),
        t.slug ? h('span.pill.pill--plain.pill--muted.mono', null, t.slug) : null),
      h('div.card__body', null,
        h('div.stack', null,
          h('div.field', null, h('label', null, 'Workspace name'), name),
          h('div.banner.banner--info', null,
            icon(ICONS.building, 16),
            h('div', null,
              h('strong', null, 'White-label branding'),
              h('p.small', { style: { marginTop: '2px' } },
                'If you resell this service, set the name and support address your customers should see. The desktop agent and the reports use these instead of BECETTI’s.'))),
          h('div.field', null, h('label', null, 'Brand name shown to end users'), brandName),
          h('div.field', null, h('label', null, 'Support contact'), supportEmail),
          h('div.field', null, h('label', null, 'Default language'), locale),
          h('div.row', null,
            h('button.btn.btn--primary', {
              type: 'button',
              onclick: async (event) => {
                event.currentTarget.disabled = true;
                try {
                  await api.patch('/tenant', {
                    name: name.value.trim(),
                    settings: {
                      ...settings,
                      brandName: brandName.value.trim() || null,
                      supportEmail: supportEmail.value.trim() || null,
                      locale: locale.value.trim() || 'en',
                    },
                  });
                  notifyOk('Workspace saved', 'Endpoints and reports pick up the new branding.');
                  await loadTenant();
                } catch (err) {
                  notifyError('Could not save', err.message);
                  event.currentTarget.disabled = false;
                }
              },
            }, 'Save workspace settings'))))));
  }

  async function loadPlan() {
    clear(planHost).appendChild(h('div.card', null, skeletonRows(3, 2)));
    let entitlements;
    try {
      entitlements = await api.get('/entitlements');
    } catch (err) {
      clear(planHost).appendChild(h('div.card', null, errorState(err, loadPlan)));
      return;
    }

    const limits = entitlements.limits ?? {};
    const seats = limits.seats ?? {};
    const devices = limits.devices ?? {};

    const usageMeter = (label, used, limit) => h('div', null,
      h('div.row', { style: { justifyContent: 'space-between', marginBottom: '4px' } },
        h('span.small.secondary', null, label),
        h('span.small.mono', null, limit == null ? num(used) : `${num(used)} / ${num(limit)}`)),
      meter(used, { max: limit ?? Math.max(used, 1) }));

    clear(planHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Plan and usage'),
        h('span.pill.pill--plain.pill--info', null, entitlements.planName ?? entitlements.plan ?? 'Plan')),
      h('div.card__body', null,
        h('div.stack', null,
          usageMeter('Seats in use', seats.used ?? 0, seats.limit),
          usageMeter('Protected devices', devices.used ?? 0, devices.limit),
          h('div.row', { style: { justifyContent: 'space-between' } },
            h('span.small.muted', null, 'Telemetry retention'),
            h('span.small.mono', null, limits.telemetryDays?.limit ? `${limits.telemetryDays.limit} days` : '—')),
          h('hr.divider'),
          h('div.row', null,
            h('span.small.muted', null, 'Included features'),
            h('div.row', { style: { gap: '6px' } },
              // features is an object of enabled keys, not an array.
              Object.keys(entitlements.features ?? {}).map((f) => (
                h('span.pill.pill--plain.pill--muted', null, f.replace(/_/g, ' '))
              ))))))));
  }

  async function loadAudit() {
    clear(auditHost).appendChild(h('div.card', null, skeletonRows(3, 5)));
    let data;
    try {
      data = await api.get('/audit', { limit: 30 });
    } catch (err) {
      clear(auditHost).appendChild(h('div.card', null, errorState(err, loadAudit)));
      return;
    }

    const rows = data.items ?? data.entries ?? (Array.isArray(data) ? data : []);
    const card = h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Audit trail'),
        h('span.small.muted', null, 'Append-only and hash-chained')));

    if (rows.length === 0) {
      card.appendChild(emptyState({ title: 'No audit entries yet', message: 'Actions taken here will appear in this list.', iconName: 'reports' }));
      auditHost.replaceChildren(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'When'), h('th', null, 'Action'), h('th', null, 'Actor'), h('th', null, 'Resource'))),
        h('tbody', null, rows.map((row) => h('tr', null,
          h('td.muted.small', null, relTime(row.createdAt)),
          h('td.mono.small', null, row.action),
          h('td.secondary.small', null, row.actorEmail ?? row.actorId?.slice(0, 8) ?? 'system'),
          h('td.mono.small.muted', null, row.resourceId?.slice(0, 8) ?? '—')))))));

    card.appendChild(h('div.card__body.card__body--tight', null,
      h('div.row', { style: { justifyContent: 'space-between' } },
        h('span.small.muted', null, 'Every entry is chained to the previous one with an HMAC.'),
        h('button.btn.btn--sm', {
          type: 'button',
          onclick: async (event) => {
            event.currentTarget.disabled = true;
            try {
              const result = await api.post('/audit/verify', {});
              if (result.valid === false || result.ok === false) {
                notifyError('Audit chain broken',
                  `Verification failed at entry ${result.brokenAt ?? 'unknown'}. Treat this as an incident.`);
              } else {
                notifyOk('Audit chain intact', `${num(result.checked ?? result.entries)} entries verified.`);
              }
            } catch (err) {
              notifyError('Could not verify', err.message);
            } finally {
              event.currentTarget.disabled = false;
            }
          },
        }, 'Verify integrity'))));

    auditHost.replaceChildren(card);
  }
}
