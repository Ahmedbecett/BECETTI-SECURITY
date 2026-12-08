/**
 * Billing and usage.
 *
 * The screen exists so that the customer can check the invoice before arguing
 * with it. That means the usage chart, the price applied, and the arithmetic
 * are all visible — not just a total.
 */
import { h, mount, clear, relTime, icon, num, fmtDate } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows } from '../ui.js';

/** Cents to a display string. Formatting only; never used in arithmetic. */
function money(cents, currency = 'USD') {
  const value = Number(cents ?? 0);
  const sign = value < 0 ? '-' : '';
  return `${sign}$${Math.floor(Math.abs(value) / 100).toLocaleString('en-US')}.${String(Math.abs(value) % 100).padStart(2, '0')}`
    + (currency === 'USD' ? '' : ` ${currency}`);
}

const STATUS_PILL = { draft: 'muted', issued: 'info', paid: 'ok', void: 'muted' };

export async function render(container, ctx) {
  const projectionHost = h('div');
  const usageHost = h('div');
  const invoicesHost = h('div');

  // --------------------------------------------------------------- projection --
  async function loadProjection() {
    clear(projectionHost).appendChild(h('div.card', null, skeletonRows(2)));
    let data;
    try {
      data = await api.get('/billing/projection');
    } catch (err) {
      clear(projectionHost).appendChild(h('div.card', null, errorState(err, loadProjection)));
      return;
    }
    const projected = data.projected ?? {};

    const kpis = h('div.grid.grid--kpi', null,
      h('div.kpi', null,
        h('div.kpi__label', null, 'Enrolled devices'),
        h('div.kpi__value', null, num(data.devices, 0)),
        h('div.kpi__sub', null, `Plan: ${data.planLabel ?? data.plan}`)),
      h('div.kpi', null,
        h('div.kpi__label', null, 'This month'),
        h('div.kpi__value', null, money(projected.monthlyCents)),
        h('div.kpi__sub', null, `${num(projected.billableDevices, 0)} billable device(s)`)),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Annualised'),
        h('div.kpi__value', null, money(projected.annualCents)),
        h('div.kpi__sub', null, `${money(projected.perDeviceMonthCents)} per device per month`)));

    const planTable = h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Plan'), h('th', { class: 'num' }, 'Billable devices'),
          h('th', { class: 'num' }, 'Per device / month'), h('th', { class: 'num' }, 'Monthly'),
          h('th', { class: 'num' }, 'Annual'))),
        h('tbody', null, (data.allPlans ?? []).map((plan) => planRow(plan, data.plan)))));

    const plansCard = h('div.card', null,
      h('div.card__header', null, h('h3', null, 'What each plan would cost this fleet')),
      planTable);

    clear(projectionHost).appendChild(h('div.stack', null, kpis, plansCard));
  }

  function planRow(plan, currentPlan) {
    const row = h('tr', null,
      h('td', null, h('strong', null, plan.plan)),
      h('td.num', null, num(plan.billableDevices, 0)),
      h('td.num', null, money(plan.perDeviceMonthCents)),
      h('td.num', null, money(plan.monthlyCents)),
      h('td.num', null, money(plan.annualCents)));
    if (plan.plan === currentPlan) row.classList.add('row--current');
    return row;
  }

  // -------------------------------------------------------------------- usage --
  async function loadUsage() {
    clear(usageHost).appendChild(h('div.card', null, skeletonRows(3)));
    const to = new Date();
    const from = new Date(to.getTime() - 30 * 86_400_000);
    const fromDay = from.toISOString().slice(0, 10);
    const toDay = to.toISOString().slice(0, 10);

    let data;
    try {
      data = await api.get('/billing/usage', { from: fromDay, to: toDay, meter: 'devices' });
    } catch (err) {
      clear(usageHost).appendChild(h('div.card', null, errorState(err, loadUsage)));
      return;
    }

    const daily = data.daily ?? [];
    const peak = Number(data.peak ?? 0);
    const maxPeak = daily.reduce((max, row) => Math.max(max, Number(row.peak ?? 0)), 0) || 1;

    // A simple bar chart. Meaningful because the axis is devices over time, and
    // the reader is checking one thing: whether the number they are billed for
    // is visible in the data.
    const chart = daily.length === 0
      ? h('p.small.muted', null, 'No usage has been recorded for this period yet.')
      : h('div', {
        style: {
          display: 'flex', alignItems: 'flex-end', gap: '3px',
          height: '120px', padding: '8px 0', borderBottom: '1px solid var(--border-subtle)',
        },
        role: 'img',
        'aria-label': `Devices per day, peak ${peak}`,
      }, daily.map((row) => {
        const height = Math.max(2, Math.round((Number(row.peak ?? 0) / maxPeak) * 110));
        return h('div', {
          title: `${row.day}: ${row.peak} device(s)`,
          style: {
            flex: '1 1 0', height: `${height}px`,
            background: Number(row.peak) === peak ? 'var(--accent, #C9A227)' : 'var(--status-info, #4a9eff)',
            borderRadius: '3px 3px 0 0',
            minWidth: '3px',
          },
        });
      }));

    clear(usageHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Device usage, last 30 days'),
        h('span.small.muted', null, `Peak ${num(peak, 0)} · average ${num(data.average, 0)}`)),
      h('div.card__body', null,
        h('div.stack', null,
          chart,
          h('p.small.muted', { style: { margin: 0 } },
            'Billing uses the daily peak, so a device that was present at any point in the day is counted once.')))));
  }

  // ----------------------------------------------------------------- invoices --
  async function loadInvoices() {
    clear(invoicesHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/billing/invoices');
    } catch (err) {
      clear(invoicesHost).appendChild(h('div.card', null, errorState(err, loadInvoices)));
      return;
    }
    const invoices = data.invoices ?? [];

    clear(invoicesHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Invoices'),
        h('div.row', null,
          h('button.btn.btn--sm', { type: 'button', onclick: issueInvoice }, icon(ICONS.plus, 14), 'Issue an invoice'))),
      invoices.length === 0
        ? emptyState({
          title: 'No invoices yet',
          message: 'Issue one for a completed month once usage has been recorded.',
          iconName: 'reports',
        })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'Number'), h('th', null, 'Period'), h('th', null, 'Status'),
              h('th', { class: 'num' }, 'Total'), h('th', null, ''))),
            h('tbody', null, invoices.map((invoice) => h('tr', null,
              h('td.mono', null, invoice.number),
              h('td.small', null, `${fmtDate(invoice.periodStart)} – ${fmtDate(invoice.periodEnd)}`),
              h('td', null, h(`span.pill.pill--${STATUS_PILL[invoice.status] ?? 'muted'}`, null, invoice.status)),
              h('td.num', null, invoice.totalFormatted ?? money(invoice.totalCents, invoice.currency)),
              h('td', null, invoice.status === 'issued'
                ? h('button.btn.btn--sm', { type: 'button', onclick: () => markPaid(invoice) }, 'Mark paid')
                : h('span.small.muted', null, invoice.paidAt ? `paid ${relTime(invoice.paidAt)}` : '')))))))));
  }

  async function issueInvoice() {
    // The previous calendar month is the only period most customers ever bill.
    const now = new Date();
    const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
    const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0));
    try {
      const created = await api.post('/billing/invoices', {
        periodStart: start.toISOString().slice(0, 10),
        periodEnd: end.toISOString().slice(0, 10),
      });
      notifyOk('Invoice issued', `${created.number} — ${created.totalFormatted}`);
      await loadInvoices();
    } catch (err) {
      notifyError('Could not issue an invoice', err?.message ?? 'The platform rejected the request.');
    }
  }

  async function markPaid(invoice) {
    try {
      await api.post(`/billing/invoices/${invoice.id}/pay`);
      notifyOk('Invoice marked paid', invoice.number);
      await loadInvoices();
    } catch (err) {
      notifyError('Could not update the invoice', err?.message ?? 'The platform rejected the request.');
    }
  }

  // -------------------------------------------------------------------- paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'Billing & usage'),
        h('p.small.muted', null, 'What this fleet costs, and the evidence behind every invoice line.')),
      h('button.btn', {
        type: 'button',
        onclick: () => Promise.all([loadProjection(), loadUsage(), loadInvoices()]),
      }, icon(ICONS.refresh, 15), 'Refresh')),

    h('div.banner.banner--info', { role: 'note' },
      'Invoices are frozen when issued: changing a price later cannot rewrite a bill that has already been sent.'),

    projectionHost,
    usageHost,
    invoicesHost));

  await Promise.all([loadProjection(), loadUsage(), loadInvoices()]);
}
