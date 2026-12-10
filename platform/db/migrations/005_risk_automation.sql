-- ============================================================================
-- 005 · Risk scoring, asset context and automation (SOAR)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- Risk factors: explainable inputs to a device's risk score. Every factor has
-- a rule, a weight and an expiry so risk decays when the cause goes away.
-- ----------------------------------------------------------------------------
create table risk_factors (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  device_id         uuid not null references devices(id) on delete cascade,
  factor            text not null,
  weight            smallint not null check (weight between 0 and 100),
  detail            jsonb not null default '{}'::jsonb,
  created_at        timestamptz not null default now(),
  expires_at        timestamptz
);

create index risk_factors_device_idx on risk_factors (device_id, created_at desc);
-- Liveness (expires_at > now()) is evaluated per query, not baked into the index.
create index risk_factors_live_idx on risk_factors (device_id, expires_at);

-- ----------------------------------------------------------------------------
-- Posture checks: per-device evaluation of security controls.
-- ----------------------------------------------------------------------------
create table posture_checks (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  device_id         uuid not null references devices(id) on delete cascade,
  check_id          text not null,
  title             text not null,
  status            text not null check (status in ('pass','fail','warn','unknown','not_applicable')),
  severity          text not null default 'medium' check (severity in ('info','low','medium','high','critical')),
  weight            smallint not null default 10 check (weight between 0 and 100),
  detail            jsonb not null default '{}'::jsonb,
  remediation       text,
  evaluated_at      timestamptz not null default now()
);

create index posture_checks_device_idx on posture_checks (device_id, evaluated_at desc);
create index posture_checks_tenant_idx on posture_checks (tenant_id, status, severity);

-- ----------------------------------------------------------------------------
-- Automation: playbooks triggered by detection/incident conditions.
-- Actions run server-side (create incident, isolate device, notify) through the
-- same audited response-action path used by humans.
-- ----------------------------------------------------------------------------
create table playbooks (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  name              text not null,
  description       text,
  trigger           jsonb not null default '{"kind":"detection"}'::jsonb,
  steps             jsonb not null default '[]'::jsonb,
  enabled           boolean not null default true,
  -- Simple guardrails: max executions per hour, and dry-run mode.
  rate_limit_per_hour integer not null default 60 check (rate_limit_per_hour between 0 and 100000),
  dry_run           boolean not null default false,
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create index playbooks_tenant_idx on playbooks (tenant_id) where enabled;
create trigger playbooks_touch before update on playbooks for each row execute function touch_updated_at();

create table playbook_runs (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  playbook_id       uuid not null references playbooks(id) on delete cascade,
  trigger_payload   jsonb not null default '{}'::jsonb,
  status            text not null default 'running'
                    check (status in ('running','succeeded','failed','partial','skipped')),
  steps_result      jsonb not null default '[]'::jsonb,
  error             text,
  started_at        timestamptz not null default now(),
  finished_at       timestamptz
);

create index playbook_runs_tenant_idx on playbook_runs (tenant_id, started_at desc);
create index playbook_runs_book_idx on playbook_runs (playbook_id, started_at desc);

-- ----------------------------------------------------------------------------
-- Asset criticality: business context that modulates risk and SLA priority.
-- ----------------------------------------------------------------------------
create table asset_context (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  device_id         uuid not null references devices(id) on delete cascade,
  criticality       text not null default 'standard'
                    check (criticality in ('low','standard','high','critical','crown_jewel')),
  owner             text,
  department        text,
  data_classification text check (data_classification in ('public','internal','confidential','restricted')),
  notes             text,
  updated_at        timestamptz not null default now()
);

create unique index asset_context_device_uidx on asset_context (device_id);

-- ----------------------------------------------------------------------------
-- Reports: generated artifacts (SOC summaries, executive reports, compliance
-- evidence packs). Stored as structured sections + optional rendered HTML.
-- ----------------------------------------------------------------------------
create table reports (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  kind              text not null check (kind in ('soc_summary','executive','compliance','incident','threat_landscape','device_posture','custom')),
  title             text not null,
  period_start      timestamptz not null,
  period_end        timestamptz not null,
  status            text not null default 'ready' check (status in ('generating','ready','failed')),
  sections          jsonb not null default '[]'::jsonb,
  metrics           jsonb not null default '{}'::jsonb,
  rendered_html     text,
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now()
);

create index reports_tenant_idx on reports (tenant_id, created_at desc);

-- ----------------------------------------------------------------------------
-- Webhooks: notify external systems (Slack, Teams, ServiceNow, SIEM) of events.
-- Deliveries are queued and retried with exponential backoff; every attempt is
-- recorded for observability.
-- ----------------------------------------------------------------------------
create table webhooks (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  name              text not null,
  url               text not null check (url ~ '^https://'),
  secret_hash       text not null,
  -- Secret used to sign payloads (HMAC-SHA256 header). Rotatable.
  secret_enc        text not null,
  events            text[] not null default array['detection.created']::text[],
  enabled           boolean not null default true,
  created_by        uuid references users(id) on delete set null,
  created_at        timestamptz not null default now(),
  last_delivery_at  timestamptz,
  failure_count     integer not null default 0
);

create index webhooks_tenant_idx on webhooks (tenant_id) where enabled;

create table webhook_deliveries (
  id                bigserial primary key,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  webhook_id        uuid not null references webhooks(id) on delete cascade,
  event             text not null,
  payload           jsonb not null default '{}'::jsonb,
  status            text not null default 'pending'
                    check (status in ('pending','delivering','delivered','failed','abandoned')),
  attempts          smallint not null default 0,
  next_attempt_at   timestamptz not null default now(),
  last_status_code  integer,
  last_error        text,
  delivered_at      timestamptz,
  created_at        timestamptz not null default now()
);

create index webhook_deliveries_queue_idx on webhook_deliveries (next_attempt_at)
  where status in ('pending','failed');
create index webhook_deliveries_webhook_idx on webhook_deliveries (webhook_id, created_at desc);

-- ----------------------------------------------------------------------------
-- Notification channels + per-user preferences.
-- ----------------------------------------------------------------------------
create table notification_channels (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  kind              text not null check (kind in ('email','slack','teams','pagerduty','webhook','sms')),
  target            text not null,
  config            jsonb not null default '{}'::jsonb,
  min_severity      text not null default 'high' check (min_severity in ('info','low','medium','high','critical')),
  enabled           boolean not null default true,
  created_at        timestamptz not null default now()
);

create index notification_channels_tenant_idx on notification_channels (tenant_id) where enabled;

create table user_notification_prefs (
  user_id           uuid not null references users(id) on delete cascade,
  tenant_id         uuid not null references tenants(id) on delete cascade,
  channel           text not null default 'email' check (channel in ('email','in_app','slack','digest')),
  min_severity      text not null default 'high' check (min_severity in ('info','low','medium','high','critical')),
  digest_frequency  text not null default 'daily' check (digest_frequency in ('off','hourly','daily','weekly')),
  quiet_hours       jsonb not null default '{}'::jsonb,
  primary key (user_id, tenant_id, channel)
);

-- ----------------------------------------------------------------------------
-- Billing / subscription scaffolding (Stripe-compatible IDs).
-- The platform never talks to Stripe directly: the billing service writes plan
-- state here, this table is the single source of truth for entitlements.
-- ----------------------------------------------------------------------------
create table subscriptions (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         uuid not null references tenants(id) on delete cascade,
  plan              text not null default 'free' check (plan in ('free','starter','business','enterprise')),
  status            text not null default 'active'
                    check (status in ('trialing','active','past_due','canceled','incomplete')),
  seats             integer not null default 1 check (seats >= 0),
  devices           integer not null default 0 check (devices >= 0),
  currency          text not null default 'usd',
  amount_cents      integer not null default 0 check (amount_cents >= 0),
  interval          text not null default 'month' check (interval in ('month','year')),
  external_customer text,
  external_sub      text,
  trial_ends_at     timestamptz,
  current_period_end timestamptz,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create unique index subscriptions_tenant_uidx on subscriptions (tenant_id);

-- ----------------------------------------------------------------------------
-- Feature flags / entitlements per tenant (resolved plan defaults + overrides).
-- ----------------------------------------------------------------------------
create table entitlements (
  tenant_id         uuid not null references tenants(id) on delete cascade,
  feature           text not null,
  enabled           boolean not null default false,
  limits            jsonb not null default '{}'::jsonb,
  primary key (tenant_id, feature)
);

-- ----------------------------------------------------------------------------
-- Usage metering: counts per tenant per period for quota enforcement & billing.
-- ----------------------------------------------------------------------------
create table usage_counters (
  tenant_id         uuid not null references tenants(id) on delete cascade,
  metric            text not null,
  period_start      date not null,
  value             bigint not null default 0,
  primary key (tenant_id, metric, period_start)
);
