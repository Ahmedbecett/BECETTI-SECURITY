# Operations runbook

How to run, watch and recover the platform. Written for the person on call,
including the parts that are easy to forget.

---

## Deploy checklist

```bash
# 1. Secrets — the process refuses to start in production without these.
export DATABASE_URL='postgres://user:pass@host:5432/becetti'
export JWT_SIGNING_KEYS='k2:<32+ chars>,k1:<32+ chars>'   # first signs, all verify
export ENCRYPTION_KEY='<32+ chars, random>'
export CORS_ORIGINS='https://soc.example.com'

# 2. Start (migrations run automatically and are safe to repeat)
npm start
```

Verify:

```bash
curl -fsS https://soc.example.com/health          # {"status":"ok"}
curl -fsS https://soc.example.com/health/ready    # workers.status must be "ok"
```

`/health/ready` reports `workers.status: "ok"` only when the background
scheduler is actually running. A deployment that silently forgot
`WORKERS_ENABLED` looks healthy on `/health` but never drains the webhook queue
or enforces retention — always check the ready endpoint.

### Key rotation

1. Prepend the new key: `JWT_SIGNING_KEYS='k3:new,k2:old,k1:older'`.
2. Deploy. New tokens are signed with `k3`; existing tokens still verify.
3. After the access-token TTL (15 min) and refresh TTL have passed, drop the
   oldest key.

Rotating `ENCRYPTION_KEY` is **not** hot — it would make stored webhook secrets
and MFA seeds unreadable. Re-encrypt first (see *Re-encrypting secrets*).

---

## Health and metrics

| Endpoint | Meaning | Alert on |
|----------|---------|----------|
| `GET /health` | process is alive | no response for 30s |
| `GET /health/ready` | database reachable, migrations applied, workers running | `503`, or `workers.status != "ok"` |
| `GET /api/v1/version` | build identity and capability list | unexpected change |

There is no Prometheus endpoint yet; scrape `/health/ready` and the webhook
delivery table (below) until one exists.

---

## Routine checks

```sql
-- Webhook backlog: deliveries that keep failing
select webhook_id, count(*) filter (where status = 'failed') as failed,
       count(*) filter (where status = 'abandoned') as abandoned
from webhook_deliveries
where created_at > now() - interval '24 hours'
group by webhook_id
having count(*) filter (where status in ('failed','abandoned')) > 0;

-- Detections the engine is raising (a sudden drop can mean ingest is stalled)
select date_trunc('hour', detected_at) as hour, count(*)
from detections
where detected_at > now() - interval '24 hours'
group by 1 order by 1 desc;

-- Agents that stopped checking in
select hostname, last_seen_at
from devices
where last_seen_at < now() - interval '24 hours'
  and decommissioned_at is null
order by last_seen_at;
```

A detection count that falls to zero while ingest volume is normal means the
rule catalog is broken, not that the estate is clean. Run `npm run check` — it
compiles every rule regex and would have caught exactly that.

---

## Audit chain verification

```bash
curl -sS -X POST https://soc.example.com/api/v1/audit/verify \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{}'
# {"valid":true,"checked":1234}
```

A failure returns `{"valid":false,"checked":N,"brokenAtId":ID,"reason":"…"}`.

**Reading a failure:**

| `reason` | Likely cause |
|----------|--------------|
| `row-hash mismatch` at the first row of a tenant | the chain was written with a different format or signer — rows written before the change can never verify |
| `previous-hash mismatch` mid-chain | a row was deleted, or two writers raced |
| fails immediately after deploy | `ENCRYPTION_KEY` differs from the one that signed the rows |

The chain is signed with `ENCRYPTION_KEY`. Replacing that key makes every
existing chain unverifiable — this is by design, but it means key rotation needs
a re-signing migration, not just an env change.

Run verification on a schedule (nightly is plenty) and store the result
somewhere outside the database, otherwise an attacker with write access can also
erase the evidence that the chain was broken.

---

## Background workers

| Worker | Interval | What breaks if it stops |
|--------|----------|-------------------------|
| webhook | 15s | alerts are queued but never delivered |
| rollups | 10m | dashboard trend charts go flat |
| retention | 6h | tables grow without bound |
| SLA | 5m | breaches never flagged, no escalation |
| playbooks | 30s | automation and scheduled runs stop |

Workers are idempotent and safe to run in several instances: retention deletes
by primary key, SLA inserts only when no breach event exists, and webhook
delivery claims rows with `for update skip locked`.

**If the webhook queue is stuck**, check `webhook_deliveries.status`. Rows in
`failed` retry on a 1/5/30/120-minute backoff, then become `abandoned`. An
abandoned delivery is not retried — recreate the webhook if the endpoint has
been fixed.

---

## Retention

| Data | Default | Configurable |
|------|---------|--------------|
| Telemetry events | 90 days | per tenant (`telemetry_retention_days`, minimum 7) |
| Detections | 365 days | `DETECTIONS_RETENTION_DAYS` |
| Audit log | 730 days | `AUDIT_RETENTION_DAYS` |
| Webhook deliveries | 30 days | `DELIVERY_RETENTION_DAYS` |

Detections are only deleted once they are `resolved`, `false_positive` or
`suppressed` — an open investigation never loses its evidence. Audit retention
defaults to two years because most frameworks require at least one, and
retention shorter than your compliance period turns an audit into a scramble.

---

## Backups and recovery

The platform stores everything in PostgreSQL; there is no local state to lose.

```bash
# Logical backup
pg_dump "$DATABASE_URL" --format=custom --file=becetti-$(date +%F).dump

# Restore into a clean database, then start the app (migrations verify checksums)
pg_restore --dbname="$DATABASE_URL" --clean --if-exists becetti-2026-01-01.dump
npm start
```

Restore testing matters more than backup frequency: restore into a scratch
database monthly and run `/api/v1/audit/verify` against it. A backup whose
audit chain does not verify is not a usable backup.

PGlite deployments keep a data directory instead. Stop the process before
copying it — copying a live PGlite directory produces a corrupt snapshot.

---

## Incident response for the platform itself

If the platform is compromised:

1. **Preserve first.** Snapshot the database before touching anything; the audit
   chain is evidence and restarting with a new key destroys it.
2. **Rotate** `ENCRYPTION_KEY` and `JWT_SIGNING_KEYS` after the snapshot. This
   invalidates all sessions and forces re-enrolment of MFA.
3. **Re-issue agent keys** — assume every `dk_…` credential is known to the
   attacker; revoke by setting `device_credentials.revoked_at`.
4. **Diff the chain** against your exported nightly verification results to find
   the window in which rows were altered.
5. Notify affected tenants with the specific time window and the data classes
   exposed, not a generic notice.

---

## Common failures

| Symptom | Cause | Fix |
|---------|-------|-----|
| Process exits at boot: `ENCRYPTION_KEY is required` | production without secrets | set the env var |
| `migration checksum mismatch` | a migration file was edited after being applied | restore the original file; add a new migration instead |
| `relation "pg_trgm" does not exist` | Supabase extras enabled on plain Postgres | leave `ENABLE_SUPABASE_EXTRAS` unset |
| Agent gets `403 Invalid agent key` | key revoked, expired or from another device | re-enrol the device; enrolment returns a new key once |
| Every request `401` after deploy | JWT keys changed without keeping the old key for verification | add the previous key back to `JWT_SIGNING_KEYS` |
| `429` storms from one office | shared egress IP hitting the auth bucket | raise the `auth` preset or move login behind SSO |
| Chain verifies for new tenants, fails for old | signer changed | see *Audit chain verification* |

---

## Scaling

The API is stateless; scale horizontally behind a load balancer. Watch:

* **Ingest** is the write-heavy path. Batch on the agent side (the API accepts
  arrays) rather than adding replicas.
* **Detection runs inline with ingest.** If p95 ingest latency climbs, the
  engine is the bottleneck — it is CPU-bound, so add instances.
* **Hunts** are serialised per request and capped at a 30-day window by default;
  a heavy hunt holds a connection, so cap concurrent hunts per tenant.

PostgreSQL is the first real limit. `telemetry_events` is the largest table:
partition it monthly (`occurred_at`) once it exceeds roughly 100 million rows,
and keep the retention window honest.

---

## Re-encrypting secrets

Needed only when rotating `ENCRYPTION_KEY`:

1. Start with both keys available (`ENCRYPTION_KEY` new, `ENCRYPTION_KEY_OLD`).
2. For each encrypted column (`webhooks.secret_enc`, `users.mfa_secret`,
   integration credentials): decrypt with the old box, encrypt with the new.
3. Audit rows signed with the old key will no longer verify. Either accept a
   documented chain break at a known timestamp, or extend the audit library with
   a key-id column so verification can select the right key per row. The second
   option is the correct one for a customer already under audit.

---

## Pre-launch checklist

- [ ] `DATABASE_URL`, `ENCRYPTION_KEY`, `JWT_SIGNING_KEYS` set from a secret manager
- [ ] `CORS_ORIGINS` lists only real front-end origins
- [ ] `/health/ready` returns `workers.status: "ok"`
- [ ] `npm test` and `npm run check` pass on the deployed commit
- [ ] Audit verification is scheduled and results stored externally
- [ ] Backup restored into a scratch database and verified
- [ ] Alerting on: readiness, webhook backlog, detection-rate collapse, agent silence
- [ ] TLS enforced; HSTS on; HTTP redirects to HTTPS
- [ ] Demo data **not** seeded (`SEED_DEMO_DATA` unset)
