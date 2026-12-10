-- ============================================================================
-- 004 · Threat intelligence
--
-- Indicators of compromise (IOCs) from internal curation, abuse.ch feeds and
-- customer submissions. Intel is matched against telemetry at ingest time and
-- can also power hunts. Feeds are versioned with provenance so every verdict is
-- attributable and age-aware.
-- ============================================================================

create table intel_feeds (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid references tenants(id) on delete cascade,
  name              text not null,
  kind              text not null check (kind in ('ip','domain','url','hash','mixed','yara','sigma')),
  source            text not null,
  url               text,
  -- How intel from this feed should be treated when matching.
  confidence        smallint not null default 70 check (confidence between 0 and 100),
  ttl_hours         integer not null default 168 check (ttl_hours between 1 and 8760),
  enabled           boolean not null default true,
  last_fetched_at   timestamptz,
  last_error        text,
  etag              text,
  created_at        timestamptz not null default now()
);

create unique index intel_feeds_tenant_name_uidx
  on intel_feeds (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), name);

-- ----------------------------------------------------------------------------
-- Indicators.
-- 'kind' encodes the value type; 'value_norm' is the canonical matching form
-- (lower-case domain, dotted-quad IP, lower-case SHA-256, normalised URL).
-- ----------------------------------------------------------------------------
create table intel_indicators (
  id                bigserial primary key,
  tenant_id         uuid references tenants(id) on delete cascade,
  feed_id           uuid references intel_feeds(id) on delete cascade,
  kind              text not null check (kind in ('ip','domain','url','sha256','md5','email')),
  value             text not null,
  value_norm        text not null,
  confidence        smallint not null default 70 check (confidence between 0 and 100),
  severity          text not null default 'medium' check (severity in ('info','low','medium','high','critical')),
  -- Malware family or campaign attribution when known.
  family            text,
  campaign          text,
  description       text,
  -- Score contribution when this indicator matches endpoint telemetry.
  score             integer not null default 50 check (score between 0 and 100),
  source            text not null,
  first_seen_at     timestamptz not null default now(),
  last_seen_at      timestamptz not null default now(),
  expires_at        timestamptz,
  -- Times this indicator matched real telemetry (drives feed quality scores).
  hit_count         bigint not null default 0
);

create unique index intel_indicators_uidx on intel_indicators (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, value_norm);
create index intel_indicators_lookup_idx on intel_indicators (kind, value_norm);
create index intel_indicators_family_idx on intel_indicators (family) where family is not null;
create index intel_indicators_expiry_idx on intel_indicators (expires_at) where expires_at is not null;
create index intel_indicators_feed_idx on intel_indicators (feed_id);

-- ----------------------------------------------------------------------------
-- IOC matches: durable join between an indicator and the telemetry event.
-- ----------------------------------------------------------------------------
create table intel_matches (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  indicator_id      bigint references intel_indicators(id) on delete set null,
  device_id         uuid references devices(id) on delete cascade,
  detection_id      uuid references detections(id) on delete set null,
  matched_kind      text not null,
  matched_value     text not null,
  context           jsonb not null default '{}'::jsonb,
  created_at        timestamptz not null default now()
);

create index intel_matches_tenant_idx on intel_matches (tenant_id, created_at desc);
create index intel_matches_indicator_idx on intel_matches (indicator_id);

-- ----------------------------------------------------------------------------
-- Enrichment cache: GeoIP/ASN/reputation lookups. Cached so the platform can
-- serve enrichment offline and never hammers upstream providers.
-- ----------------------------------------------------------------------------
create table enrichment_cache (
  kind              text not null check (kind in ('ip','domain','hash')),
  value_norm        text not null,
  payload           jsonb not null,
  source            text not null,
  fetched_at        timestamptz not null default now(),
  expires_at        timestamptz not null,
  primary key (kind, value_norm)
);

create index enrichment_cache_expiry_idx on enrichment_cache (expires_at);

-- ----------------------------------------------------------------------------
-- YARA rules managed centrally and shipped to agents.
-- ----------------------------------------------------------------------------
create table yara_rules (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid references tenants(id) on delete cascade,
  name              text not null,
  namespace         text not null default 'becetti',
  source            text not null,
  description       text,
  tags              text[] not null default '{}'::text[],
  severity          text not null default 'medium' check (severity in ('info','low','medium','high','critical')),
  enabled           boolean not null default true,
  version           integer not null default 1,
  -- Result of the last compile check performed by the server (yarac).
  compile_status    text not null default 'unchecked' check (compile_status in ('unchecked','valid','invalid')),
  compile_error     text,
  compiled_at       timestamptz,
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index yara_rules_tenant_name_uidx
  on yara_rules (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), name, version);
create index yara_rules_enabled_idx on yara_rules (tenant_id) where enabled;
create trigger yara_rules_touch before update on yara_rules for each row execute function touch_updated_at();
