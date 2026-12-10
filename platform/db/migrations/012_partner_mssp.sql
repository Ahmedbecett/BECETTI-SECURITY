-- 012: MSSP partner accounts
--
-- The product so far models one company per tenant, which is the right shape for
-- a customer buying their own SOC console. It is the wrong shape for the buyer
-- who actually pays the largest contracts: a managed security service provider
-- running the SOC for twenty customers at once.
--
-- An MSSP needs three things this schema could not express:
--
--   1. <b>A parent object.</b> Twenty customers that happen to share an analyst
--      are not related by anything except that analyst's memberships, so the
--      partner has nowhere to hang billing, branding, or an SLA of its own.
--
--   2. <b>A scoped role above the customer.</b> A partner analyst must be able
--      to reach all twenty customers without being owner of any of them —
--      otherwise the customer's own admin can be out-voted in their own tenant.
--
--   3. <b>A single view.</b> "Which customers are on fire right now" is the
--      partner's most important screen and cannot be answered by querying
--      twenty tenants one at a time from the client.
--
-- Design decisions worth stating:
--
--   * The partner is an *opt-in relationship*, not tenancy nesting. A customer
--     tenant keeps its own billing, plans and limits; the partner is granted
--     reach into it. `managed_by_partner_id` can be cleared without touching
--     any customer data, so offboarding is a one-row change and not a migration.
--
--   * Partner access is additive to membership, never a replacement. The access
--     check is "member of the tenant OR member of its managing partner", so a
--     customer's own admin keeps working exactly as before.
--
--   * Partner-level access is recorded per tenant (`partner_access_enabled`) so
--     a customer can revoke the provider's reach from inside their own workspace
--     without leaving the partner. This is the "right to audit" a buyer asks
--     about in every security questionnaire.

create table if not exists partners (
  id                uuid primary key default gen_random_uuid(),
  slug              text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
  name              text not null check (length(name) between 2 and 160),
  -- Set when the partner is itself a paying tenant (its own staff, own consoles).
  tenant_id         uuid references tenants(id) on delete set null,
  status            text not null default 'active'
                    check (status in ('active','suspended')),
  settings          jsonb not null default '{}'::jsonb,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create table if not exists partner_members (
  id                uuid primary key default gen_random_uuid(),
  partner_id        uuid not null references partners(id) on delete cascade,
  user_id           uuid not null references users(id) on delete cascade,
  -- partner_admin: manages customers and partner staff.
  -- partner_analyst: full SOC work across all managed customers.
  -- partner_viewer: read-only across managed customers (reporting/QA).
  role              text not null default 'partner_analyst'
                    check (role in ('partner_admin','partner_analyst','partner_viewer')),
  status            text not null default 'active'
                    check (status in ('invited','active','suspended')),
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  unique (partner_id, user_id)
);

create index partner_members_user_idx on partner_members (user_id) where status = 'active';
create index partner_members_partner_idx on partner_members (partner_id) where status = 'active';

-- A customer tenant may be managed by at most one partner.
alter table tenants
  add column if not exists managed_by_partner_id uuid references partners(id) on delete set null;

-- The customer's own switch: when false, partner staff lose reach into this
-- workspace immediately even though the management relationship still exists.
alter table tenants
  add column if not exists partner_access_enabled boolean not null default true;

create index if not exists tenants_partner_idx on tenants (managed_by_partner_id)
  where managed_by_partner_id is not null;

-- Recorded on the tenant so the relationship is visible in the customer's own
-- audit log when they inspect who can see their data.
comment on column tenants.managed_by_partner_id is
  'MSSP partner responsible for this workspace. Null for self-managed tenants.';
comment on column tenants.partner_access_enabled is
  'When false, the managing partner''s staff cannot access this workspace, even though the relationship is intact.';
