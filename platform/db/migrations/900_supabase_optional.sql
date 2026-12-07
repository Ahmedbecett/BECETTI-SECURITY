-- ============================================================================
-- 900 · Supabase-only tuning (OPTIONAL)
--
-- Applied only when the target platform provides the pg_trgm extension
-- (Supabase always does; PGlite does not). Everything here is an index or a
-- search helper: the application works without it, just with slower fuzzy
-- search. tools/migrate.js skips this file unless ENABLE_SUPABASE_EXTRAS=1.
-- ============================================================================
create extension if not exists pg_trgm;

create index if not exists devices_hostname_trgm
  on devices using gin (hostname gin_trgm_ops);

create index if not exists telemetry_process_name_trgm
  on telemetry_events using gin ((data -> 'process' ->> 'name') gin_trgm_ops);

-- Full-text search over telemetry payloads (used by the hunt console).
create index if not exists telemetry_data_fts
  on telemetry_events using gin (to_tsvector('simple', data::text));
