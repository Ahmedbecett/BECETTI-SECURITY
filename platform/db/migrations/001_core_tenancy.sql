-- ============================================================================
-- 001 · Core tenancy model
-- BECETTI SECURITY SOC platform
--
-- Every row in the platform is owned by exactly one tenant (a customer
-- organization). Users authenticate once and hold a membership — with a role —
-- in one or more tenants. Devices belong to a tenant and check in with a
-- per-device API key.
-- ============================================================================

-- gen_random_uuid() ships built-in on PostgreSQL 13+ (Supabase included) and in
-- PGlite's core, so pgcrypto is not required. Fuzzy-search indexes that need
-- pg_trgm live in 900_supabase_optional.sql and are applied only where the
-- extension exists, so the portable core schema loads on any Postgres.

-- ----------------------------------------------------------------------------
-- Tenants
-- ----------------------------------------------------------------------------
create table tenants (
  id                uuid primary key default gen_random_uuid(),
  slug              text not null check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
  name              text not null check (length(name) between 2 and 120),
  plan              text not null default 'free'
                    check (plan in ('free','starter','business','enterprise')),
  region            text not null default 'eu'
                    check (region in ('eu','us','me','ap','au')),
  -- Free-form tenant settings (retention overrides, branding, feature flags).
  settings          jsonb not null default '{}'::jsonb,
  -- Plan limits are materialised so hot paths never branch on plan strings.
  max_devices       integer not null default 25  check (max_devices > 0),
  max_seats         integer not null default 5   check (max_seats > 0),
  telemetry_retention_days integer not null default 90
                    check (telemetry_retention_days between 7 and 3650),
  status            text not null default 'active'
                    check (status in ('active','suspended','deleted')),
  -- Optional BYO Supabase project binding for enterprise tenants.
  external_ref      text,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index tenants_slug_uidx on tenants (slug);
create index tenants_created_idx on tenants (created_at desc);

-- ----------------------------------------------------------------------------
-- Users
-- Passwords are never stored in plaintext: password_hash holds a bcrypt hash.
-- MFA is TOTP (RFC 6238); the secret is encrypted at rest by the application
-- with a key that never touches the database.
-- ----------------------------------------------------------------------------
create table users (
  id                uuid primary key default gen_random_uuid(),
  email             text not null check (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  password_hash     text,
  display_name      text check (display_name is null or length(display_name) <= 120),
  locale            text not null default 'en',
  timezone          text not null default 'UTC',
  is_platform_admin boolean not null default false,
  mfa_enabled       boolean not null default false,
  mfa_secret_enc    text,
  -- Ordered list of bcrypt hashes that must not be reused for this account.
  password_history  jsonb not null default '[]'::jsonb,
  last_login_at     timestamptz,
  failed_logins     integer not null default 0,
  locked_until      timestamptz,
  status            text not null default 'active'
                    check (status in ('active','disabled','deleted')),
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index users_email_uidx on users (lower(email));
create index users_created_idx on users (created_at desc);

-- ----------------------------------------------------------------------------
-- Refresh tokens (stored hashed; the raw value is only ever returned once)
-- ----------------------------------------------------------------------------
create table refresh_tokens (
  id                uuid primary key default gen_random_uuid(),
  user_id           uuid not null references users(id) on delete cascade,
  token_hash        text not null,
  user_agent        text,
  ip_address        text,
  expires_at        timestamptz not null,
  created_at        timestamptz not null default now(),
  revoked_at        timestamptz,
  -- The token that replaced this one after rotation (for reuse detection).
  replaced_by       uuid references refresh_tokens(id) on delete set null
);

create unique index refresh_tokens_hash_uidx on refresh_tokens (token_hash);
create index refresh_tokens_user_idx on refresh_tokens (user_id, created_at desc);
create index refresh_tokens_live_idx on refresh_tokens (expires_at) where revoked_at is null;

-- ----------------------------------------------------------------------------
-- Memberships: which users may act in which tenant, and with what role.
-- ----------------------------------------------------------------------------
create table memberships (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  user_id           uuid not null references users(id) on delete cascade,
  role              text not null default 'analyst'
                    check (role in ('owner','admin','analyst','responder','viewer','auditor')),
  status            text not null default 'active'
                    check (status in ('invited','active','suspended')),
  invited_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index memberships_tenant_user_uidx on memberships (tenant_id, user_id);
create index memberships_user_idx on memberships (user_id) where status = 'active';

-- ----------------------------------------------------------------------------
-- API keys (programmatic access; only the SHA-256 of the key is stored)
-- ----------------------------------------------------------------------------
create table api_keys (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  name              text not null check (length(name) between 1 and 120),
  prefix            text not null,
  key_hash          text not null,
  scopes            text[] not null default array['read']::text[],
  created_by        uuid references users(id) on delete set null,
  last_used_at      timestamptz,
  expires_at        timestamptz,
  revoked_at        timestamptz,
  created_at        timestamptz not null default now()
);

create unique index api_keys_hash_uidx on api_keys (key_hash);
create index api_keys_tenant_idx on api_keys (tenant_id) where revoked_at is null;

-- ----------------------------------------------------------------------------
-- Sessions audit trail: every authenticated request that mutates state.
-- ----------------------------------------------------------------------------
create table audit_log (
  id                bigserial primary key,
  tenant_id         uuid references tenants(id) on delete cascade,
  actor_type        text not null default 'user' check (actor_type in ('user','api_key','system','agent')),
  actor_id          uuid,
  action            text not null,
  resource_type     text,
  resource_id       text,
  detail            jsonb not null default '{}'::jsonb,
  ip_address        text,
  user_agent        text,
  -- Hash-chain fields: each row commits to the previous row's hash so any
  -- deletion or tampering is detectable (proof of log integrity).
  prev_hash         text,
  row_hash          text,
  created_at        timestamptz not null default now()
);

create index audit_log_tenant_time_idx on audit_log (tenant_id, created_at desc);
create index audit_log_actor_idx on audit_log (actor_id, created_at desc);
create index audit_log_action_idx on audit_log (action);
create index audit_log_detail_gin on audit_log using gin (detail jsonb_path_ops);

-- ----------------------------------------------------------------------------
-- Tenant invitations
-- ----------------------------------------------------------------------------
create table invitations (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  email             text not null,
  role              text not null default 'analyst'
                    check (role in ('owner','admin','analyst','responder','viewer','auditor')),
  token_hash        text not null,
  invited_by        uuid references users(id) on delete set null,
  expires_at        timestamptz not null,
  accepted_at       timestamptz,
  created_at        timestamptz not null default now()
);

create unique index invitations_token_uidx on invitations (token_hash);
create index invitations_tenant_idx on invitations (tenant_id, created_at desc);
create unique index invitations_pending_uidx
  on invitations (tenant_id, lower(email)) where accepted_at is null;

-- ----------------------------------------------------------------------------
-- Keep updated_at honest at the database layer.
-- ----------------------------------------------------------------------------
create or replace function touch_updated_at() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

create trigger tenants_touch   before update on tenants    for each row execute function touch_updated_at();
create trigger users_touch     before update on users      for each row execute function touch_updated_at();
create trigger members_touch   before update on memberships for each row execute function touch_updated_at();
