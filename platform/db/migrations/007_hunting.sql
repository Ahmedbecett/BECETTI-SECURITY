-- ============================================================================
-- 007 · Saved hunts (reusable analyst query packs)
-- ============================================================================
create table if not exists saved_hunts (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  name              text not null check (length(name) between 2 and 200),
  description       text,
  query             jsonb not null,
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now()
);

create index if not exists saved_hunts_tenant_idx on saved_hunts (tenant_id, created_at desc);
