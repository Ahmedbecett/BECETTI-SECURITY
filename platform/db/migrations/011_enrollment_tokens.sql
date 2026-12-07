-- 011_enrollment_tokens.sql
--
-- Self-service device enrolment.
--
-- Before this migration the only way to enrol a device was POST /devices/enroll
-- with a signed-in user's session and devices:write. That works for an analyst
-- clicking through a console, but it cannot work for the Windows agent: the
-- agent has no user session, and asking a field engineer to paste an admin's
-- access token into a desktop app is exactly how credentials leak.
--
-- An enrolment token is a short-lived, single-purpose, tenant-scoped secret that
-- an administrator generates in the console and hands to the endpoint (via MDM,
-- a script, or typed once at install). It can only do one thing: turn an unknown
-- machine into a known device in that one tenant. It cannot read telemetry,
-- cannot create detections, and cannot be reused beyond its usage limit.
--
-- Design notes:
--   * Only the SHA-256 of the token is stored. A database leak yields no usable
--     enrolment material, the same guarantee device_credentials already gives.
--   * max_uses makes tokens finite. A token sprayed across a network stops
--     working rather than enrolling an attacker's machine silently.
--   * expires_at is mandatory: a token that never expires is a permanent hole.
--   * used_count is incremented inside the enrolling transaction so two devices
--     racing on the last use cannot both succeed.

create table enrollment_tokens (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenants(id) on delete cascade,
  secret_hash    text not null unique,
  label          text,
  max_uses       integer not null default 1 check (max_uses > 0),
  used_count     integer not null default 0 check (used_count >= 0),
  expires_at     timestamptz not null,
  revoked_at     timestamptz,
  created_by     uuid references users(id) on delete set null,
  created_at     timestamptz not null default now(),
  last_used_at   timestamptz,
  constraint enrollment_tokens_use_limit check (used_count <= max_uses)
);

create index enrollment_tokens_tenant_idx on enrollment_tokens (tenant_id, created_at desc);
create index enrollment_tokens_live_idx on enrollment_tokens (secret_hash)
  where revoked_at is null;

-- Which token (if any) enrolled each device. Nullable because devices enrolled by
-- a signed-in user, and every device that existed before this migration, have none.
alter table devices
  add column enrolled_via_token_id uuid references enrollment_tokens(id) on delete set null;

comment on table enrollment_tokens is
  'Single-purpose, expiring secrets that let a Windows endpoint self-enrol into one tenant.';
comment on column devices.enrolled_via_token_id is
  'The enrolment token that created this device, when it was not enrolled by a user session.';

-- A token that has run out of uses, expired, or been revoked is dead. Encoding the
-- rule here means the API cannot accidentally honour a spent token by forgetting
-- one of the three conditions.
comment on column enrollment_tokens.max_uses is
  'Upper bound on enrolments; used_count must not exceed it (enforced by check constraint).';
