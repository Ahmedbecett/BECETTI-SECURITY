-- 013: AI security, detonation, red teaming and post-quantum crypto
--
-- Six capabilities that share one property: each stores an *evidence trail*
-- rather than a verdict. A detonation report keeps the observed behaviour, not
-- just "malicious"; a red-team finding keeps the path taken, not just a score.
-- That is what an auditor buys, and it is why every table here has a detail
-- column rather than a boolean.

-- ---------------------------------------------------------------- LLM firewall --
--
-- DLP for generative-AI tools. An employee pastes a customer database into
-- ChatGPT and the company loses the data in a way no antivirus can see. The
-- endpoint agent inspects prompts *locally* and reports only the finding
-- (category, severity, redacted excerpt) — never the prompt itself.

create table if not exists ai_dlp_rules (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references tenants(id) on delete cascade,
  name            text not null,
  -- Pattern kinds the agent can evaluate on-device without a model:
  -- regex, keyword, entropy (API keys), and structural (IBAN/card numbers).
  kind            text not null check (kind in ('regex','keyword','entropy','card','iban','pii')),
  pattern         text not null,
  category        text not null check (category in
                    ('credentials','personal_data','source_code','financial','trade_secret','patient_data','classified')),
  severity        text not null default 'high' check (severity in ('info','low','medium','high','critical')),
  -- Block the prompt before it leaves the machine, or only record it?
  action          text not null default 'alert' check (action in ('alert','block')),
  enabled         boolean not null default true,
  builtin         boolean not null default false,
  created_by      uuid references users(id) on delete set null,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
create index if not exists idx_ai_dlp_rules_tenant on ai_dlp_rules (tenant_id, enabled);

create table if not exists ai_dlp_events (
  id              bigserial primary key,
  tenant_id       uuid not null references tenants(id) on delete cascade,
  device_id       uuid references devices(id) on delete cascade,
  user_name       text,
  -- Which AI service the paste was destined for. Free text because the
  -- catalogue changes faster than a release cycle.
  destination     text,
  rule_id         uuid references ai_dlp_rules(id) on delete set null,
  category        text not null,
  severity        text not null,
  action_taken    text not null check (action_taken in ('allowed','blocked','warned')),
  -- A redacted excerpt only: enough to verify the finding, never the secret.
  excerpt         text,
  match_count     integer not null default 1,
  occurred_at     timestamptz not null default now()
);
create index if not exists idx_ai_dlp_events_tenant_time on ai_dlp_events (tenant_id, occurred_at desc);
create index if not exists idx_ai_dlp_events_device on ai_dlp_events (device_id, occurred_at desc);

-- ------------------------------------------------------------- detonation sandbox --
--
-- A verdict from a sandbox is only trustworthy if you can see how it was
-- reached, so the report keeps the observed behaviour and the YARA rule that
-- was generated from it.

create table if not exists detonation_jobs (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references tenants(id) on delete cascade,
  device_id       uuid references devices(id) on delete set null,
  -- Content hash is the identity of the sample; the same file detonated twice
  -- is one row, not two. This is also what makes immunity collective: a verdict
  -- on a hash is reusable for every customer that sees the file.
  sha256          text not null,
  file_name       text,
  file_size       bigint,
  file_type       text,
  status          text not null default 'queued'
                  check (status in ('queued','running','completed','failed','timeout','skipped')),
  verdict         text check (verdict in ('malicious','suspicious','clean','unknown')),
  -- 0..100. Deliberately separate from verdict: a 61 is "suspicious" but the
  -- number tells an analyst how close it is to flipping.
  score           integer check (score >= 0 and score <= 100),
  -- Observed behaviour: process tree, file writes, registry keys, network peers.
  behaviour       jsonb not null default '{}'::jsonb,
  -- IOCs extracted from the run, ready to push into intel_indicators.
  iocs            jsonb not null default '{}'::jsonb,
  generated_rule  text,
  -- Sandbox environment, so a result can be reproduced (or distrusted).
  engine          text,
  os_version      text,
  duration_ms     integer,
  error           text,
  requested_by    uuid references users(id) on delete set null,
  created_at      timestamptz not null default now(),
  started_at      timestamptz,
  completed_at    timestamptz
);
create index if not exists idx_detonation_tenant on detonation_jobs (tenant_id, created_at desc);
create index if not exists idx_detonation_hash on detonation_jobs (sha256);
create index if not exists idx_detonation_pending on detonation_jobs (status) where status in ('queued','running');

-- Auto-generated detection rules awaiting human review before they protect
-- anybody. A machine that writes its own detection rules must never deploy
-- them unreviewed: one bad rule quarantines a customer's legitimate software.
create table if not exists generated_rules (
  id              uuid primary key default gen_random_uuid(),
  -- Null tenant = platform-wide, produced from a verdict that applies to
  -- everyone. Per-tenant rows are tenant-scoped suggestions.
  tenant_id       uuid references tenants(id) on delete cascade,
  job_id          uuid references detonation_jobs(id) on delete set null,
  name            text not null,
  source          text not null,
  status          text not null default 'pending_review'
                  check (status in ('pending_review','approved','rejected','deployed')),
  -- Why the generator believes this rule is safe and specific.
  rationale       text,
  false_positive_risk text check (false_positive_risk in ('low','medium','high')),
  reviewed_by     uuid references users(id) on delete set null,
  reviewed_at     timestamptz,
  review_note     text,
  created_at      timestamptz not null default now()
);
create index if not exists idx_generated_rules_status on generated_rules (status, created_at desc);

-- ------------------------------------------------------------ red team / BAS --
--
-- Breach-and-attack simulation. Each run answers "could an attacker do this
-- here, and if so, what would have stopped them" — never "we are 87% secure".

create table if not exists red_team_scenarios (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid references tenants(id) on delete cascade,
  key             text not null,
  name            text not null,
  description     text,
  -- The ATT&CK technique this scenario exercises, so a failed test maps onto a
  -- detection gap rather than a generic warning.
  technique       text,
  category        text not null check (category in
                    ('credential_access','lateral_movement','privilege_escalation',
                     'persistence','defense_evasion','discovery','exfiltration')),
  -- Simulation steps are declarative and non-destructive by construction:
  -- the service refuses to run anything that is not in this vocabulary.
  steps           jsonb not null default '[]'::jsonb,
  enabled         boolean not null default true,
  created_at      timestamptz not null default now()
);

create table if not exists red_team_runs (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references tenants(id) on delete cascade,
  scenario_id     uuid references red_team_scenarios(id) on delete set null,
  scenario_key    text not null,
  status          text not null default 'running'
                  check (status in ('running','completed','failed','aborted')),
  -- Did the simulated attack succeed? Success is bad news, so the column is
  -- named to make that obvious at the call site.
  attack_succeeded boolean,
  -- What was reached, step by step, with the detection that fired (if any).
  path            jsonb not null default '[]'::jsonb,
  detections_fired integer not null default 0,
  -- Plain-language remediation, written for a manager, not a pentester.
  findings        jsonb not null default '[]'::jsonb,
  severity        text check (severity in ('info','low','medium','high','critical')),
  started_by      uuid references users(id) on delete set null,
  started_at      timestamptz not null default now(),
  completed_at    timestamptz
);
create index if not exists idx_red_team_runs_tenant on red_team_runs (tenant_id, started_at desc);

-- ---------------------------------------------------------------- deepfake guard --
--
-- Real-time audio/video deepfake detection cannot run in the cloud — the call
-- audio is the most sensitive data a company has. The agent scores it locally
-- and reports only the verdict and the features that drove it.

create table if not exists deepfake_events (
  id              bigserial primary key,
  tenant_id       uuid not null references tenants(id) on delete cascade,
  device_id       uuid references devices(id) on delete cascade,
  -- Which meeting client the call was in.
  application     text,
  media_kind      text not null check (media_kind in ('audio','video')),
  verdict         text not null check (verdict in ('likely_genuine','uncertain','likely_synthetic')),
  confidence      numeric(4,3) check (confidence >= 0 and confidence <= 1),
  -- Feature vector that produced the verdict: spectral flatness, pitch jitter,
  -- face-landmark micro-motion energy. Stored so a verdict can be argued with.
  features        jsonb not null default '{}'::jsonb,
  duration_seconds integer,
  occurred_at     timestamptz not null default now()
);
create index if not exists idx_deepfake_tenant on deepfake_events (tenant_id, occurred_at desc);

-- ------------------------------------------------------------------------ PQC --
--
-- Post-quantum key material for the vault and transport. ML-KEM-768 (NIST
-- FIPS 203). Key material is encrypted with the platform's crypto box before
-- it ever reaches this table — the column holds ciphertext, not a private key.

create table if not exists pqc_keys (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid references tenants(id) on delete cascade,
  device_id       uuid references devices(id) on delete cascade,
  algorithm       text not null default 'ML-KEM-768' check (algorithm in ('ML-KEM-512','ML-KEM-768','ML-KEM-1024')),
  purpose         text not null check (purpose in ('vault','transport','enrollment','backup')),
  -- Encrypted secret key (never plaintext), and the public key in base64url.
  public_key      text not null,
  secret_key_enc  text not null,
  status          text not null default 'active' check (status in ('active','rotated','revoked')),
  created_at      timestamptz not null default now(),
  rotated_at      timestamptz,
  expires_at      timestamptz
);
create index if not exists idx_pqc_keys_scope on pqc_keys (tenant_id, purpose, status);

create table if not exists pqc_envelopes (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references tenants(id) on delete cascade,
  -- Ciphertext produced by ML-KEM encapsulation, held until the recipient
  -- decapsulates it. Short-lived by design.
  key_id          uuid not null references pqc_keys(id) on delete cascade,
  cipher_text     text not null,
  purpose         text not null,
  consumed_at     timestamptz,
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null default now() + interval '15 minutes'
);
create index if not exists idx_pqc_envelopes_key on pqc_envelopes (key_id, consumed_at);

-- ------------------------------------------------------------------ XDR sources --
--
-- One row per external security product feeding this workspace. The value of
-- XDR is correlation: a phishing email and a file on a laptop are one incident.

create table if not exists xdr_sources (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references tenants(id) on delete cascade,
  kind            text not null check (kind in ('microsoft365','google_workspace','linux_host','aws_cloudtrail','okta','generic_webhook')),
  name            text not null,
  -- Webhook secret, encrypted. Sources push events; the platform never reaches
  -- out to a customer's tenant, which keeps the deployment local-only.
  secret_enc      text not null,
  enabled         boolean not null default true,
  last_event_at   timestamptz,
  event_count     bigint not null default 0,
  created_by      uuid references users(id) on delete set null,
  created_at      timestamptz not null default now()
);
create unique index if not exists idx_xdr_sources_name on xdr_sources (tenant_id, name);

create table if not exists xdr_events (
  id              bigserial primary key,
  tenant_id       uuid not null references tenants(id) on delete cascade,
  source_id       uuid not null references xdr_sources(id) on delete cascade,
  -- Normalised category so correlation does not care which vendor produced it.
  category        text not null check (category in
                    ('email_delivery','email_click','identity_signin','identity_mfa',
                     'endpoint_file','endpoint_process','cloud_api_call','cloud_storage','linux_process')),
  severity        text not null default 'info' check (severity in ('info','low','medium','high','critical')),
  -- Who and what: normalised actor/target rather than each vendor's schema.
  actor           text,
  target          text,
  -- The device or user this event can be joined on.
  hostname        text,
  user_email      text,
  source_ip       text,
  detail          jsonb not null default '{}'::jsonb,
  occurred_at     timestamptz not null default now(),
  ingested_at     timestamptz not null default now()
);
create index if not exists idx_xdr_events_tenant_time on xdr_events (tenant_id, occurred_at desc);
create index if not exists idx_xdr_events_correlate on xdr_events (tenant_id, user_email, occurred_at desc);
create index if not exists idx_xdr_events_host on xdr_events (tenant_id, hostname, occurred_at desc);

-- A correlation the engine believes is one real attack spanning sources.
create table if not exists xdr_correlations (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references tenants(id) on delete cascade,
  kind            text not null,
  title           text not null,
  severity        text not null check (severity in ('info','low','medium','high','critical')),
  -- The narrative: which events, in which order, and why they belong together.
  story           jsonb not null default '[]'::jsonb,
  event_ids       bigint[] not null default '{}',
  -- Join keys that made the match possible (email, hostname, IP).
  pivot           text,
  incident_id     uuid references incidents(id) on delete set null,
  status          text not null default 'open' check (status in ('open','acknowledged','dismissed')),
  created_at      timestamptz not null default now()
);
create index if not exists idx_xdr_corr_tenant on xdr_correlations (tenant_id, created_at desc, status);

-- ------------------------------------------------------------------ catalogues --
--
-- Seeded once, tenant-agnostic. Scenarios are data, not code, so the product
-- can ship new attacks without shipping a new binary.

insert into red_team_scenarios (tenant_id, key, name, description, technique, category, steps)
values
  (null, 'credential_dump_memory',
   'Credential theft from memory',
   'Simulates an attacker dumping logon credentials from a process in memory — the step after almost every intrusion.',
   'T1003', 'credential_access',
   '[{"op":"read_process_memory","target":"lsass"},{"op":"assert_detected","expect":"credential_access"},{"op":"assert_blocked"}]'::jsonb),
  (null, 'lateral_smb_admin_share',
   'Lateral movement over SMB admin shares',
   'Attempts to reach another host over admin shares the way ransomware spreads across a network.',
   'T1021.002', 'lateral_movement',
   '[{"op":"connect_smb","target":"peer"},{"op":"assert_detected","expect":"lateral_movement"},{"op":"assert_blocked"}]'::jsonb),
  (null, 'privilege_escalation_uac_bypass',
   'UAC bypass attempt',
   'Tries a known user-account-control bypass to gain administrator rights without a prompt.',
   'T1548.002', 'privilege_escalation',
   '[{"op":"elevate_via_autoelevate"},{"op":"assert_detected","expect":"privilege_escalation"},{"op":"assert_blocked"}]'::jsonb),
  (null, 'persistence_scheduled_task',
   'Persistence through a scheduled task',
   'Creates a scheduled task that would re-launch a payload after reboot — the most common way malware survives.',
   'T1053.005', 'persistence',
   '[{"op":"create_scheduled_task","target":"simulated"},{"op":"assert_detected","expect":"persistence"},{"op":"assert_blocked"}]'::jsonb),
  (null, 'evasion_amsi_bypass',
   'Script evasion via AMSI bypass',
   'Attempts to disable the antimalware scan interface that inspects scripts.',
   'T1562.001', 'defense_evasion',
   '[{"op":"patch_amsi","target":"simulated"},{"op":"assert_detected","expect":"defense_evasion"},{"op":"assert_blocked"}]'::jsonb),
  (null, 'discovery_network_sweep',
   'Network discovery sweep',
   'Enumerates hosts and open ports to find the next target, the step that precedes lateral movement.',
   'T1046', 'discovery',
   '[{"op":"scan_network","target":"local_subnet"},{"op":"assert_detected","expect":"discovery"}]'::jsonb),
  (null, 'exfiltration_dns_tunnel',
   'Data exfiltration over DNS',
   'Encodes data in DNS queries to leave the network through a channel that is usually allowed out.',
   'T1048.003', 'exfiltration',
   '[{"op":"exfil_dns","target":"simulated"},{"op":"assert_detected","expect":"exfiltration"},{"op":"assert_blocked"}]'::jsonb)
on conflict do nothing;

-- Built-in DLP rules. Seeded per tenant on first read, because a rule needs a
-- tenant_id and tenants are created at runtime.
comment on table ai_dlp_rules is 'Prompt-level DLP for generative AI tools; evaluations run on the endpoint.';
