-- ============================================================================
-- 006 · Auth support tables
--
--  - password_resets: single-use, hashed reset tokens with expiry.
--  - users.mfa_recovery: hashed one-time recovery codes (jsonb array).
--  - invitations lookups by token (created in 001, indexed there).
-- ============================================================================

alter table users
  add column if not exists mfa_recovery jsonb not null default '[]'::jsonb;

create table if not exists password_resets (
  id                uuid primary key default gen_random_uuid(),
  user_id           uuid not null references users(id) on delete cascade,
  token_hash        text not null,
  expires_at        timestamptz not null,
  used_at           timestamptz,
  created_at        timestamptz not null default now()
);

create unique index password_resets_hash_uidx on password_resets (token_hash);
create index password_resets_user_idx on password_resets (user_id, created_at desc);

-- Email change history (proves who owned a mailbox, useful for auditors).
create table if not exists email_changes (
  id                bigserial primary key,
  user_id           uuid not null references users(id) on delete cascade,
  old_email         text not null,
  new_email         text not null,
  changed_at        timestamptz not null default now()
);
