-- ============================================================================
-- 003 · Detections, incidents and alert lifecycle
--
-- Detections are the engine's output. Incidents group related detections so an
-- analyst works one case instead of hundreds of alerts. Every state change is
-- timestamped and attributed.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- Rule overrides: tenants can tune, disable or extend a built-in rule, or add
-- their own (source='custom'). Built-in rule bodies live in code; the DB holds
-- only tenant overrides and originals, keeping rule logic versioned in git.
-- ----------------------------------------------------------------------------
create table detection_rules (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid references tenants(id) on delete cascade,
  rule_id           text not null,
  source            text not null default 'builtin' check (source in ('builtin','custom')),
  name              text not null,
  description       text,
  severity          text not null check (severity in ('info','low','medium','high','critical')),
  category          text not null,
  techniques        text[] not null default '{}'::text[],
  platforms         text[] not null default '{}'::text[],
  event_types       text[] not null default '{}'::text[],
  condition         jsonb not null,
  correlation       jsonb,
  suppression       jsonb,
  enabled           boolean not null default true,
  -- Per-tenant tuning applied on top of the built-in rule (severity, enabled).
  severity_override text check (severity_override in ('info','low','medium','high','critical')),
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index detection_rules_tenant_uidx on detection_rules (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), rule_id);
create index detection_rules_tenant_idx on detection_rules (tenant_id) where enabled;

-- ----------------------------------------------------------------------------
-- Incidents
-- ----------------------------------------------------------------------------
create table incidents (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  -- Human-friendly sequential id per tenant (INC-2026-000123).
  number            bigint not null,
  title             text not null check (length(title) between 3 and 300),
  summary           text,
  severity          text not null default 'medium' check (severity in ('info','low','medium','high','critical')),
  status            text not null default 'open'
                    check (status in ('open','triaged','investigating','contained','eradicated','recovered','closed','false_positive')),
  -- Impact scope
  affected_devices  uuid[] not null default '{}'::uuid[],
  affected_users    text[] not null default '{}'::text[],
  techniques        text[] not null default '{}'::text[],
  -- SLA: target time to acknowledge / resolve, and whether they were met.
  priority          smallint not null default 3 check (priority between 1 and 5),
  sla_response_due  timestamptz,
  sla_resolve_due   timestamptz,
  first_seen_at     timestamptz not null default now(),
  acknowledged_at   timestamptz,
  contained_at      timestamptz,
  resolved_at       timestamptz,
  closed_at         timestamptz,
  -- Who is on the case
  assignee_id       uuid references users(id) on delete set null,
  -- Free-form case data: RCA, lessons learned, containment notes.
  resolution        jsonb not null default '{}'::jsonb,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index incidents_tenant_number_uidx on incidents (tenant_id, number);
create index incidents_tenant_status_idx on incidents (tenant_id, status, severity, created_at desc);
create index incidents_assignee_idx on incidents (assignee_id) where status not in ('closed','false_positive');
create index incidents_sla_idx on incidents (tenant_id, sla_resolve_due) where status not in ('closed','false_positive');
create index incidents_techniques_idx on incidents using gin (techniques);
create trigger incidents_touch before update on incidents for each row execute function touch_updated_at();

-- ----------------------------------------------------------------------------
-- Detections (the engine output).
-- ----------------------------------------------------------------------------
create table detections (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  device_id         uuid not null references devices(id) on delete cascade,
  rule_id           text not null,
  rule_name         text not null,
  severity          text not null check (severity in ('info','low','medium','high','critical')),
  category          text not null,
  description       text,
  techniques        text[] not null default '{}'::text[],
  tags              text[] not null default '{}'::text[],
  event_type        text,
  event_uid         text,
  occurred_at       timestamptz not null,
  detected_at       timestamptz not null default now(),
  evidence          jsonb not null default '{}'::jsonb,
  correlated        boolean not null default false,
  correlation       jsonb,
  suppressed        boolean not null default false,
  suppression_reason text,
  status            text not null default 'new'
                    check (status in ('new','acknowledged','in_progress','resolved','false_positive','suppressed')),
  incident_id       uuid references incidents(id) on delete set null,
  -- Deduplication key: rule + originating event (unique per tenant).
  dedupe_key        text not null,
  created_at        timestamptz not null default now()
);

create unique index detections_dedupe_uidx on detections (tenant_id, dedupe_key);
create index detections_tenant_time_idx on detections (tenant_id, detected_at desc);
create index detections_tenant_sev_idx on detections (tenant_id, severity, status) where suppressed = false;
create index detections_device_idx on detections (device_id, detected_at desc);
create index detections_rule_idx on detections (tenant_id, rule_id, detected_at desc);
create index detections_incident_idx on detections (incident_id) where incident_id is not null;
create index detections_techniques_idx on detections using gin (techniques);
create index detections_tags_idx on detections using gin (tags);
create index detections_evidence_gin on detections using gin (evidence jsonb_path_ops);

-- ----------------------------------------------------------------------------
-- Incident timeline: every action taken on a case, in order.
-- ----------------------------------------------------------------------------
create table incident_events (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  incident_id       uuid not null references incidents(id) on delete cascade,
  actor_id          uuid references users(id) on delete set null,
  actor_type        text not null default 'user' check (actor_type in ('user','system','automation','integration')),
  kind              text not null,
  detail            jsonb not null default '{}'::jsonb,
  created_at        timestamptz not null default now()
);

create index incident_events_incident_idx on incident_events (incident_id, created_at);

-- ----------------------------------------------------------------------------
-- Alert suppressions managed by analysts (e.g. "noisy rule on build server").
-- ----------------------------------------------------------------------------
create table alert_suppressions (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  rule_id           text not null,
  -- Optional field-level match: only suppress when this path equals this value.
  match_field       text,
  match_value       text,
  reason            text not null,
  created_by        uuid references users(id) on delete set null,
  expires_at        timestamptz,
  created_at        timestamptz not null default now()
);

-- Expiry is evaluated at query time; the index just narrows by tenant+rule.
create index alert_suppressions_tenant_idx on alert_suppressions (tenant_id, rule_id);

-- ----------------------------------------------------------------------------
-- Comments on detections / incidents (analyst collaboration).
-- ----------------------------------------------------------------------------
create table comments (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  target_type       text not null check (target_type in ('incident','detection','device')),
  target_id         uuid not null,
  author_id         uuid not null references users(id) on delete cascade,
  body              text not null check (length(body) between 1 and 20000),
  mentions          uuid[] not null default '{}'::uuid[],
  created_at        timestamptz not null default now(),
  edited_at         timestamptz,
  deleted_at        timestamptz
);

create index comments_target_idx on comments (tenant_id, target_type, target_id, created_at desc);
