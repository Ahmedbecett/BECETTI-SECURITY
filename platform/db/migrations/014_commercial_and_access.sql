-- 014: billing and metering, partner white-label, patch management, ZTNA
--
-- Four things the product needs to be sellable that are not detection features:
--
--   * Metering  — $5/device/month only works if you can prove how many devices
--                 there were, in which month, and show the customer the number
--                 before they dispute the invoice.
--   * White-label — an MSSP reselling this under its own name cannot ship a
--                 report with our logo on it.
--   * Patching  — telling a customer "this host is unpatched" without being
--                 able to install the patch is a nag, not a product.
--   * ZTNA      — "is this device allowed to reach that application right now"
--                 decided from posture, not from network location.

-- --------------------------------------------------------------- metering ---
--
-- One row per tenant per day per meter. Daily grain is deliberate: a monthly
-- row cannot answer "you billed 40 devices but 38 were enrolled all month",
-- and a per-device-per-day row would be 60,000 rows a month for one customer.
-- Each row stores the *peak* device count seen that day, because billing on a
-- peak is the only reading that cannot be gamed by unenrolling a device for
-- two hours.

create table if not exists usage_meters (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  meter             text not null check (meter in ('devices','seats','telemetry_gb','detonations','hunts')),
  day               date not null,
  quantity          bigint not null default 0 check (quantity >= 0),
  -- Peak and average together: peak drives the bill, average shows the shape.
  peak              bigint not null default 0 check (peak >= 0),
  recorded_at       timestamptz not null default now(),
  unique (tenant_id, meter, day)
);
create index if not exists idx_usage_meters_period on usage_meters (tenant_id, day desc);

-- A price list, not a price column. Changing a price must never rewrite the
-- history of what a customer was charged under the old one.
create table if not exists price_book (
  id                uuid primary key default gen_random_uuid(),
  plan              text not null check (plan in ('starter','business','enterprise','mssp')),
  meter             text not null check (meter in ('devices','seats','telemetry_gb','detonations','hunts')),
  -- Cents per unit per month. Integer cents, never a float: 0.1 + 0.2 is a
  -- support ticket.
  unit_price_cents  integer not null check (unit_price_cents >= 0),
  included_units    bigint not null default 0 check (included_units >= 0),
  currency          text not null default 'USD' check (currency ~ '^[A-Z]{3}$'),
  effective_from    date not null default '2026-01-01',
  effective_to      date,
  created_at        timestamptz not null default now(),
  unique (plan, meter, effective_from)
);

-- Prices are effective from the start of the price list, not from the day the
-- migration happened to run. Otherwise a customer invoicing last month finds no
-- applicable price and the invoice cannot be issued at all.
insert into price_book (plan, meter, unit_price_cents, included_units, currency, effective_from) values
  ('starter',    'devices', 700,  0,    'USD', '2026-01-01'),
  ('business',   'devices', 500,  0,    'USD', '2026-01-01'),
  ('enterprise', 'devices', 400,  100,  'USD', '2026-01-01'),
  ('mssp',       'devices', 300,  500,  'USD', '2026-01-01'),
  ('enterprise', 'seats',   0,    1000, 'USD', '2026-01-01'),
  ('enterprise', 'telemetry_gb', 0, 500, 'USD', '2026-01-01')
on conflict (plan, meter, effective_from) do nothing;

-- An invoice is a *snapshot*: the lines are frozen when it is issued, so a
-- later price change or plan downgrade cannot silently alter a sent bill.
create table if not exists invoices (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  number            text not null,
  period_start      date not null,
  period_end        date not null,
  currency          text not null default 'USD',
  subtotal_cents    bigint not null default 0,
  total_cents       bigint not null default 0,
  lines             jsonb not null default '[]'::jsonb,
  status            text not null default 'draft' check (status in ('draft','issued','paid','void')),
  issued_at         timestamptz,
  paid_at           timestamptz,
  created_at        timestamptz not null default now(),
  unique (tenant_id, number)
);
create index if not exists idx_invoices_tenant on invoices (tenant_id, period_start desc);

-- ------------------------------------------------------------ white-label ---
--
-- Stored on the partner because that is who resells. A managed customer
-- inherits its partner's branding unless it has been explicitly re-branded,
-- which is why this is a separate table and not columns on `tenants`: most
-- customers will never have a row here.

create table if not exists white_label_settings (
  id                uuid primary key default gen_random_uuid(),
  -- Exactly one of these is set. Enforced by the check below.
  partner_id        uuid references partners(id) on delete cascade,
  tenant_id         uuid references tenants(id) on delete cascade,
  -- Brand name shown in the console chrome and at the top of every report.
  brand_name        text not null check (length(brand_name) between 1 and 80),
  -- Both colours are validated as hex at the API boundary; the check here is a
  -- second line of defence because these strings end up inside generated PDFs.
  primary_color     text not null default '#C9A227' check (primary_color ~ '^#[0-9A-Fa-f]{6}$'),
  accent_color      text not null default '#0B7A75' check (accent_color ~ '^#[0-9A-Fa-f]{6}$'),
  logo_url          text,
  -- Address printed in the report footer: the party the customer contracted
  -- with, which is not us. Legally this must be the reseller's details.
  support_email     text,
  support_url       text,
  legal_footer      text check (legal_footer is null or length(legal_footer) <= 500),
  hide_vendor_brand boolean not null default true,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  check ((partner_id is null) <> (tenant_id is null)),
  unique (partner_id),
  unique (tenant_id)
);

-- ---------------------------------------------------------------- patching ---
--
-- The gap that matters is not "is a patch available" (Windows Update answers
-- that) but "which of my 2,000 endpoints are still exposed to CVE-2024-21412
-- and what happened when I pushed the fix". That is a rollout, not a patch.

create table if not exists patch_catalog (
  id                uuid primary key default gen_random_uuid(),
  -- Vendor bulletin id (KB5034441) or a distro package name.
  identifier        text not null,
  platform          text not null check (platform in ('windows','macos','linux')),
  title             text not null,
  severity          text not null default 'important'
                    check (severity in ('low','moderate','important','critical')),
  -- CVE ids this patch closes. Drives the "what are we still exposed to"
  -- answer, which is the question an auditor actually asks.
  cves              text[] not null default '{}'::text[],
  released_at       date,
  requires_reboot   boolean not null default false,
  created_at        timestamptz not null default now(),
  unique (identifier, platform)
);
create index if not exists idx_patch_catalog_cves on patch_catalog using gin (cves);

create table if not exists patch_rollouts (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  patch_id          uuid not null references patch_catalog(id) on delete restrict,
  name              text not null,
  -- A rollout is a campaign with a window, not a single push: reboots during
  -- business hours cost more than the vulnerability in most companies.
  status            text not null default 'draft'
                    check (status in ('draft','scheduled','running','paused','completed','cancelled')),
  scheduled_for     timestamptz,
  maintenance_start time,
  maintenance_end   time,
  target_filter     jsonb not null default '{}'::jsonb,
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);
create index if not exists idx_patch_rollouts_tenant on patch_rollouts (tenant_id, status);

-- One row per device per rollout: the evidence that a machine was patched, and
-- the reason it was not.
create table if not exists patch_deployments (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  rollout_id        uuid not null references patch_rollouts(id) on delete cascade,
  device_id         uuid not null references devices(id) on delete cascade,
  state             text not null default 'pending'
                    check (state in ('pending','downloading','installed','failed','skipped','reboot_required','verified')),
  installed_at      timestamptz,
  failure_reason    text,
  -- Proof: the patch state the agent reported after applying it, used to move
  -- a deployment from 'installed' to 'verified'.
  verified_at       timestamptz,
  updated_at        timestamptz not null default now(),
  unique (rollout_id, device_id)
);
create index if not exists idx_patch_deployments_state on patch_deployments (tenant_id, state);

-- -------------------------------------------------------------------- ZTNA ---
--
-- The access decision is made from posture, not from whether the packet came
-- from the office. Each policy names the resource, the conditions, and what to
-- do when the conditions are not met — including the only two honest answers,
-- allow or deny, and one escalation (allow but record every session).

create table if not exists ztna_applications (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  name              text not null check (length(name) between 2 and 120),
  hostname          text not null,
  port              integer not null default 443 check (port between 1 and 65535),
  protocol          text not null default 'https' check (protocol in ('https','rdp','ssh','smb')),
  -- Crown-jewel applications get stricter defaults derived in the service.
  criticality       text not null default 'standard' check (criticality in ('standard','sensitive','crown_jewel')),
  enabled           boolean not null default true,
  created_at        timestamptz not null default now()
);
create index if not exists idx_ztna_apps_tenant on ztna_applications (tenant_id, enabled);

create table if not exists ztna_policies (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  name              text not null,
  -- Null application = the tenant default policy applied to anything without
  -- a specific rule.
  application_id    uuid references ztna_applications(id) on delete cascade,
  -- Ordered: the first matching policy wins, so the order is part of the rule.
  priority          integer not null default 100,
  action            text not null default 'deny' check (action in ('allow','deny','allow_and_record')),
  -- Every condition must hold (AND). Kept as data rather than code so an
  -- administrator can see exactly why a request was refused.
  conditions        jsonb not null default '{}'::jsonb,
  enabled           boolean not null default true,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);
create index if not exists idx_ztna_policies_order on ztna_policies (tenant_id, enabled, priority);

-- Every decision is recorded, including the allowed ones. An access log that
-- only keeps denials cannot answer "who reached the payroll app last Tuesday".
create table if not exists ztna_decisions (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  device_id         uuid references devices(id) on delete set null,
  user_id           uuid references users(id) on delete set null,
  application_id    uuid references ztna_applications(id) on delete set null,
  policy_id         uuid references ztna_policies(id) on delete set null,
  decision          text not null check (decision in ('allow','deny','allow_and_record')),
  reason            text not null,
  -- The posture snapshot the decision used. Without it the decision is
  -- unreviewable after the device's posture changes.
  posture           jsonb not null default '{}'::jsonb,
  source_ip         inet,
  decided_at        timestamptz not null default now()
);
create index if not exists idx_ztna_decisions_tenant on ztna_decisions (tenant_id, decided_at desc);
