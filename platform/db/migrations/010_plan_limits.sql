-- 010: Plan entitlements
--
-- Seat and device limits were materialised on `tenants` in 001 with a single
-- set of defaults, but a SOC team does not fit the same shape as a single
-- admin. A working SOC needs at least one owner, one analyst, one responder
-- and one auditor — five seats is exactly enough to build a team and then be
-- unable to add a sixth person without a plan change mid-incident.
--
-- This migration:
--   1. centralises plan limits in one table so pricing lives in data, not code;
--   2. raises the trial ceiling to a size where a real evaluation is possible;
--   3. keeps enforcement where it already is (invite + enrol paths).
--
-- Existing tenants are not downgraded: limits only move up.

-- ------------------------------------------------------------------ plans ---
create table if not exists plan_limits (
  plan               text primary key
                     check (plan in ('free','starter','business','enterprise')),
  display_name       text not null,
  max_seats          integer not null check (max_seats > 0),
  max_devices        integer not null check (max_devices > 0),
  telemetry_days     integer not null check (telemetry_days >= 7),
  retention_audit_days integer not null check (retention_audit_days >= 30),
  -- Feature switches the API and UI read instead of branching on plan strings.
  features           text[] not null default '{}'::text[],
  sort_order         integer not null default 0
);

insert into plan_limits (plan, display_name, max_seats, max_devices, telemetry_days, retention_audit_days, features, sort_order)
values
  ('free',       'Trial',        10,    25,    90,  730,
   array['detections','incidents','dashboard'], 10),
  ('starter',    'Starter',      25,   250,   180,  730,
   array['detections','incidents','dashboard','hunting','reports','webhooks'], 20),
  ('business',   'Business',    100,  2500,   365, 1095,
   array['detections','incidents','dashboard','hunting','reports','webhooks','playbooks','compliance','intel_feeds','api_keys'], 30),
  ('enterprise', 'Enterprise', 1000, 50000,  1095, 2555,
   array['detections','incidents','dashboard','hunting','reports','webhooks','playbooks','compliance','intel_feeds','api_keys','sso','audit_export','custom_rules','priority_support'], 40)
on conflict (plan) do update set
  display_name = excluded.display_name,
  max_seats = excluded.max_seats,
  max_devices = excluded.max_devices,
  telemetry_days = excluded.telemetry_days,
  retention_audit_days = excluded.retention_audit_days,
  features = excluded.features,
  sort_order = excluded.sort_order;

-- -------------------------------------------------- re-sync live tenants ---
-- Only ever widen: never take capacity away from a tenant that is already
-- running an evaluation (that would break their SOC mid-flight).
update tenants t
set max_seats = greatest(t.max_seats, p.max_seats),
    max_devices = greatest(t.max_devices, p.max_devices)
from plan_limits p
where p.plan = t.plan;

-- The trial default changes at the column level too, so new tenants start from
-- a size where a team can actually be assembled.
alter table tenants alter column max_seats set default 10;

create index if not exists plan_limits_sort_idx on plan_limits (sort_order);
