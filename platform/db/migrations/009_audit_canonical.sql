-- ============================================================================
-- 009 · Audit chain canonicalisation
--
-- The audit hash chain commits to a canonical serialisation of each row. Two
-- subtleties broke verification on the first attempt:
--   1. JSONB normalises key order on write, so a structural hash never matched
--      the value read back. detail_json stores the canonical text that was hashed
--      (detail_b is a generated JSONB view for querying).
--   2. The row timestamp used in the hash is now supplied by the database so the
--      hashed value and the stored value are identical.
-- ============================================================================
alter table audit_log add column if not exists detail_json text not null default '{}';

update audit_log set detail_json = detail::text where detail_json = '{}' and detail is not null;

alter table audit_log add column if not exists detail_b jsonb
  generated always as (detail_json::jsonb) stored;

create index if not exists audit_log_detail_b_gin on audit_log using gin (detail_b jsonb_path_ops);
