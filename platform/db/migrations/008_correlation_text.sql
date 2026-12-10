-- ============================================================================
-- 008 · Correlation ids as opaque text
--
-- Agents assign correlation ids to tie a causal chain together; they are opaque
-- tokens (e.g. "corr-9f3a-phish"), not database foreign keys. Storing them as
-- text lets agents use any stable format without server-side UUID coercion.
-- ============================================================================
alter table telemetry_events
  alter column correlation_id type text using correlation_id::text;
