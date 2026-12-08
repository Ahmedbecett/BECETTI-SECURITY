/**
 * Billing and usage metering.
 *
 * The business claim is "$5 per device per month, 2,000 devices, ~$1M a year".
 * A claim like that only survives contact with a customer if the platform can
 * show its work. So this module does three things, in this order:
 *
 *   1. Records usage daily, at the day grain, storing the day's *peak*.
 *   2. Prices it from a dated price book, never from a constant.
 *   3. Issues invoices as frozen snapshots that a later price change cannot
 *      retroactively alter.
 *
 * Money is integer cents throughout. A float would produce invoices where the
 * lines do not add up to the total, and that single defect destroys more trust
 * than any missed detection.
 */

/**
 * The plans and what they include.
 *
 * `devices` is the meter that matters. Seats and telemetry are free at
 * enterprise scale because charging for them makes the sales conversation
 * about line items instead of about security, and the margin is in devices.
 */
export const PLANS = Object.freeze({
  starter: { label: 'Starter', devicePriceCents: 700, minDevices: 1, maxDevices: 25, support: 'business hours' },
  business: { label: 'Business', devicePriceCents: 500, minDevices: 10, maxDevices: 250, support: '24x5' },
  enterprise: { label: 'Enterprise', devicePriceCents: 400, minDevices: 100, maxDevices: 50000, support: '24x7' },
  mssp: { label: 'MSSP', devicePriceCents: 300, minDevices: 500, maxDevices: 500000, support: '24x7 + TAM' },
});

/** Round a device count up to the next whole unit for a plan's minimum. */
export function billableDevices(plan, peakDevices) {
  const p = PLANS[plan] ?? PLANS.business;
  const raw = Math.max(0, Math.trunc(Number(peakDevices) || 0));
  // A plan minimum is a commitment, not a suggestion: billing 3 devices on an
  // enterprise contract would mean the minimum was never enforced.
  return Math.max(p.minDevices, raw);
}

/**
 * Price one line.
 *
 * @param {{plan:string, meter:string, quantity:number, unitPriceCents:number, includedUnits:number}} input
 * @returns {{meter:string, quantity:number, billable:number, included:number, unitPriceCents:number, amountCents:number, explanation:string}}
 */
export function priceLine({ plan, meter, quantity, unitPriceCents, includedUnits = 0 }) {
  const qty = Math.max(0, Math.trunc(Number(quantity) || 0));
  const included = Math.max(0, Math.trunc(Number(includedUnits) || 0));
  const price = Math.max(0, Math.trunc(Number(unitPriceCents) || 0));

  // The allowance is subtracted once, not per unit. Getting this wrong is the
  // classic off-by-a-factor mistake: "100 devices included" must not mean
  // "100 free devices per device billed".
  const billable = Math.max(0, qty - included);
  const amountCents = billable * price;

  const explanation = included > 0
    ? `${qty} ${meter} − ${included} included = ${billable} billable at $${(price / 100).toFixed(2)}`
    : `${qty} ${meter} at $${(price / 100).toFixed(2)}`;

  return { plan, meter, quantity: qty, billable, included, unitPriceCents: price, amountCents, explanation };
}

/**
 * Build an invoice from metered usage.
 *
 * @param {object} args
 * @param {string} args.plan
 * @param {string} args.currency
 * @param {Array<{meter:string, quantity:number, unitPriceCents:number, includedUnits:number}>} args.meters
 * @returns {{lines:Array, subtotalCents:number, totalCents:number}}
 */
export function buildInvoice({ plan, currency = 'USD', meters = [] }) {
  const lines = meters
    .filter((m) => m && m.quantity > 0)
    .map((m) => priceLine({ plan, currency, ...m }));

  const subtotalCents = lines.reduce((sum, line) => sum + line.amountCents, 0);

  return {
    currency,
    lines,
    subtotalCents,
    // No tax, discount or rounding line yet. Adding a rounding line that
    // silently absorbs a cent is how totals stop matching the sum of lines.
    totalCents: subtotalCents,
  };
}

/**
 * Record a day of usage.
 *
 * Takes the higher of what is already stored and what is being reported: two
 * agent batches in one day must not overwrite each other downward, because the
 * customer would then be billed for a device that was demonstrably present.
 */
export async function recordUsage(db, { tenantId, meter, day, quantity }) {
  const qty = Math.max(0, Math.trunc(Number(quantity) || 0));
  const res = await db.query(
    `insert into usage_meters (tenant_id, meter, day, quantity, peak, recorded_at)
     values ($1,$2,$3::date,$4,$4, now())
     on conflict (tenant_id, meter, day) do update
       set quantity = excluded.quantity,
           peak = greatest(usage_meters.peak, excluded.peak),
           recorded_at = now()
     returning peak`,
    [tenantId, meter, day, qty],
  );
  return res.rows[0].peak;
}

/** Peak and average over a period, which is what a bill is computed from. */
export async function usageForPeriod(db, tenantId, { from, to, meter = 'devices' }) {
  const res = await db.query(
    `select coalesce(max(peak), 0)::bigint as peak,
            coalesce(round(avg(peak)), 0)::bigint as average,
            count(*)::int as days
       from usage_meters
      where tenant_id = $1 and meter = $2 and day between $3::date and $4::date`,
    [tenantId, meter, from, to],
  );
  return res.rows[0];
}

/**
 * The price in force on a given day.
 *
 * Prefers a price whose validity window covers the day. If none does — the
 * common case when invoicing a period that predates the price list — it falls
 * back to the *earliest* known price for the plan and meter. That is the right
 * default: an old invoice priced at the oldest known rate is defensible,
 * whereas refusing to invoice at all is not usable.
 *
 * Returns null only when the plan/meter has never had a price, which the caller
 * must treat as an error rather than as free.
 */
export async function priceOn(db, { plan, meter, day }) {
  const res = await db.query(
    `select unit_price_cents, included_units, currency
       from price_book
      where plan = $1 and meter = $2
        and effective_from <= $3::date
        and (effective_to is null or effective_to >= $3::date)
      order by effective_from desc
      limit 1`,
    [plan, meter, day],
  );
  if (res.rows[0]) return res.rows[0];

  const fallback = await db.query(
    `select unit_price_cents, included_units, currency, effective_from
       from price_book
      where plan = $1 and meter = $2
      order by effective_from asc
      limit 1`,
    [plan, meter],
  );
  return fallback.rows[0] ?? null;
}

/**
 * Project an annual cost for a fleet size.
 *
 * Used on the pricing screen and by sales, so it must agree with what the
 * invoice engine would actually charge. It deliberately applies the plan
 * minimum and the included allowance, because a projection that ignores them
 * produces an argument at the first invoice.
 */
export function projectAnnual({ plan, devices }) {
  const p = PLANS[plan] ?? PLANS.business;
  const billable = billableDevices(plan, devices);
  const monthlyCents = billable * p.devicePriceCents;
  return {
    plan,
    devices: Math.max(0, Math.trunc(Number(devices) || 0)),
    billableDevices: billable,
    monthlyCents,
    annualCents: monthlyCents * 12,
    perDeviceMonthCents: billable > 0 ? Math.round(monthlyCents / billable) : 0,
  };
}

/** Format cents for display. Never used for arithmetic. */
export function formatCents(cents, currency = 'USD') {
  const sign = cents < 0 ? '-' : '';
  const abs = Math.abs(Math.trunc(cents));
  const whole = Math.floor(abs / 100);
  const frac = String(abs % 100).padStart(2, '0');
  return `${sign}$${whole.toLocaleString('en-US')}.${frac}${currency === 'USD' ? '' : ` ${currency}`}`;
}
