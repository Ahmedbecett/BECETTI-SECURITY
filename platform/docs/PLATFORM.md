# BECETTI SECURITY — Cloud SOC Platform

A multi-tenant Security Operations Centre backend that complements the Windows
agent (`src/Becetti.Security.App`) and the ASP.NET Core licensing API
(`src/Becetti.Security.Api`). The platform is where agent telemetry becomes
detections, incidents, hunts, reports and compliance evidence.

Everything here is source code, migrations and documentation. Nothing is wired
to a live Supabase or Vercel project — deploy when you choose.

---

## Why it exists

An endpoint agent alone is a toolbox. Customers buy *outcomes*: "who broke in,
what did they touch, is it contained, and can I prove it to an auditor?" The
platform turns raw agent events into those answers, which is what makes the
product sellable to a business rather than only to an enthusiast.

```
 Windows agent ──HTTPS──▶  /ingest/agent  ──▶  normalize ──▶ detection engine
                                                                   │
                                            ┌──────────────────────┼───────────────────┐
                                            ▼                      ▼                   ▼
                                       detections             correlations         intel match
                                            │                      │                   │
                                            └──────────┬───────────┴───────────────────┘
                                                       ▼
                                                   incidents ◀── playbooks (SOAR)
                                                       │
                                        dashboard · hunts · reports · compliance
```

---

## Quick start

```bash
cd platform
npm install
npm run seed            # optional: demo tenant, fleet, telemetry, detections
npm start               # http://localhost:8080
```

```bash
npm test                # 124 unit + integration tests
npm run check           # four static audits, see below
```

`npm run check` runs four independent audits, each of which has caught a real
defect:

| Audit | What it proves |
|-------|----------------|
| `validate-rules` | every rule regex compiles, every MITRE id exists, rules fire on scenario data |
| `audit-sql` | every SQL statement receives as many parameters as it has placeholders |
| `audit-perms` | every permission a route enforces is held by some role, and no read-only role can mutate |
| `audit-schema` | PostgreSQL plans all 203 static statements, so no query names a missing column |

Demo credentials (only when `SEED_DEMO_DATA=1`):

| Role | Email | Password |
|------|-------|----------|
| Owner | `admin@demo.becetti.security` | `Becetti-Demo-2026!` |
| Analyst | `analyst@demo.becetti.security` | `Becetti-Analyst-2026!` |

### Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` / `HOST` | `8080` / `0.0.0.0` | Listen address |
| `DATABASE_URL` | `:memory:` | `postgres://…` for Postgres, otherwise a PGlite data directory |
| `JWT_SIGNING_KEYS` | dev key | `kid:secret` pairs, comma separated; first is active. ≥32 chars each |
| `ENCRYPTION_KEY` | dev key | AES-256-GCM key for webhook secrets and MFA seeds. Required in production |
| `SEED_DEMO_DATA` | `false` | Insert the demo tenant |
| `WORKERS_ENABLED` | on unless production | Background webhook/rollup/retention/SLA/playbook workers |
| `CORS_ORIGINS` | none | Comma-separated allow-list |
| `TELEMETRY_RETENTION_DAYS` | `90` | Default retention when a tenant sets none (floor of 7) |

Production requires `DATABASE_URL`, a strong `ENCRYPTION_KEY` and JWT keys;
the process refuses to start otherwise rather than run with dev secrets.

---

## Layout

```
platform/
├── api/
│   ├── app.js              Fastify assembly: CORS, headers, auth, rate limits, errors
│   ├── index.js            Entry point: migrate → seed → workers → listen
│   ├── lib/                db, config, auth, password, totp, crypto-box, audit, rate-limit, normalize
│   ├── detection/          MITRE catalog, condition evaluator, rule catalog, engine
│   ├── routes/             16 route modules, one per resource
│   ├── services/           intel, telemetry, playbook, report, compliance, retention, severity
│   └── workers/            scheduler + webhook, rollup, retention, SLA, playbook workers
├── db/migrations/          Numbered, checksum-verified SQL (001 … 009, 900 optional)
├── tests/                  detection, security, api, workers
├── tools/                  seed, scenarios, rule validator, SQL auditor
└── docs/                   this file, SECURITY.md, OPERATIONS.md
```

### Migrations

`NNN_name.sql`, applied in order and checksum-locked in `schema_migrations`. An
edited migration fails loudly instead of being silently skipped. Files named
`900_*` (Supabase-only extensions such as `pgcrypto`, `pg_trgm`) are skipped
unless `ENABLE_SUPABASE_EXTRAS=1`.

---

## Detection engine

49 built-in rules across execution, persistence, privilege escalation, defence
evasion, credential access, lateral movement, C2, impact, discovery, LOLBins and
hunting heuristics, mapped to 85 MITRE ATT&CK techniques.

A rule is a **condition tree** over normalised events, optionally windowed by a
**correlation**:

```js
{
  id: 'becetti.net.005',
  eventTypes: ['network.connect'],
  condition: { field: 'network.destination.port', op: 'in', value: [445, 3389, 135] },
  correlation: { windowSeconds: 600, threshold: 5, distinctBy: 'network.destination.ip' },
}
```

Two correlation modes exist and they are not interchangeable:

* **count** (`groupBy`) — N occurrences *of the same value*: five failed logons
  for one account.
* **distinct** (`distinctBy`) — N *different* values in one window anchored on
  the device: RDP fan-out to five distinct peers from a single workstation.
  Modelling fan-out as `groupBy: destination.ip` never fires, because each peer
  creates its own window of size one.

### Rule quality gates

`npm run check` enforces these before a rule can ship:

1. every `regex` leaf compiles — a rule whose regex throws is silently dead;
2. every referenced MITRE technique exists;
3. the rule fires on a labelled scenario corpus.

Regexes over Windows paths are written with helpers (`winPath`, `winKey`) rather
than hand-escaped string literals. `'C:\\temp\\x.exe'` in a JS string is already
down to one backslash when the regex engine reads it, so `\t` becomes a tab and
the rule silently never matches. The helpers compose plain path segments into
correct regex, which removes the entire class of bug.

---

## Tenancy and authorisation

Every row that belongs to a customer carries `tenant_id`, and the value always
comes from the authenticated principal — never from the request body. A request
for another tenant's object returns **404**, not 403, so existence is not leaked.

| Role | Capability |
|------|------------|
| `owner` | `*` |
| `admin` | everything except billing and tenant deletion |
| `analyst` | read telemetry, triage detections, run hunts |
| `responder` | analyst + response actions |
| `viewer` | read-only |
| `auditor` | read-only + audit log |

Destructive response actions (isolate, kill process, quarantine) use **four
eyes**: the requester enqueues, a *different* admin approves. Self-approval is
rejected.

API keys (`bck_…`, `X-API-Key`) carry scopes that may be written at three
granularities: `devices:read`, `read` (all reads), or `*`.

Agent keys (`dk_…`, `x-agent-key`) are shown once at enrolment, stored as
SHA-256, bound to one device, and expire after 180 days.

---

## Audit: tamper-evident, not tamper-apparent

Every mutating action appends to `audit_log` with
`row_hash = HMAC(key, prev_hash ‖ canonical_row)`.

Three details make the chain actually verifiable, and all three were bugs we hit:

1. **Sign with a key, not a bare hash.** A plain SHA-256 chain can be recomputed
   by anyone who can write to the table, and if the append path and the verify
   path disagree about HMAC usage every chain looks tampered. The signer is
   therefore configured once at startup (`configureChainSigner`) and used by both
   paths.
2. **Hash the bytes you store.** `detail` is persisted as canonical JSON *text*
   (`detail_json`) and hashed in exactly that form. A generated `detail_b` jsonb
   column mirrors it for querying. Hashing a structural object never matches
   what comes back out of the database.
3. **Hash the timestamp the database wrote.** The transaction takes `now()` and
   inserts it explicitly, so the hashed value and the stored value are the same
   datum, not two clock reads.

`POST /api/v1/audit/verify` walks the chain and returns the first broken link.
Rows written before a chain-format change can never verify — start from an empty
database when changing the format.

---

## Ingest

```
POST /api/v1/ingest/agent        header: x-agent-key
{ "events": [ { "event_uid": "...", "event_type": "process.start", ... } ] }
```

* Events are normalised to an ECS-inspired shape (`process`, `file`, `network`,
  `registry`, `user`, `dns`, `hash`).
* `event_uid` makes ingest idempotent: replaying a batch reports
  `duplicates: N` and creates no new detections.
* Detection runs inside ingest, so the response already lists what fired.
* Rate limit: 600-event burst, 10 events/second sustained per IP.

---

## Tests

124 tests, no external services required — every suite runs against a real
PostgreSQL (PGlite) with all migrations applied.

| File | Covers |
|------|--------|
| `detection.test.js` | MITRE integrity, condition operators, five kill-chain scenarios, windows, suppression, hot-swap, throughput (~5k events) |
| `security.test.js` | scrypt hashing, password policy, RFC 6238 TOTP, key rotation, RBAC, AES-GCM, rate limiting, SSRF guards, hunt-query injection safety |
| `api.test.js` | register/login/refresh, cross-tenant isolation, enrolment→check-in→four-eyes isolation, ingest→detect→incident, hunts, intel, compliance, reports, dry-run playbooks, audit tamper detection |
| `workers.test.js` | retention windows and minimums, per-framework evidence, SLA breach idempotency |
| `rbac.test.js` | all six roles driven against the live API: permitted actions succeed, forbidden ones 403 |
| `features.test.js` | YARA validation and versioning, email change, plan entitlements and seat enforcement |

`npm run check` additionally validates the rule catalog and audits all ~206
parameterised SQL statements for missing or misnumbered parameters — a bug class
that otherwise only appears in a worker log at 3am.

---

## Deployment

The same code runs against PGlite (single-node, zero-configuration) and
PostgreSQL (managed, HA).

```bash
DATABASE_URL=postgres://user:pass@host/db \
JWT_SIGNING_KEYS=k2:...,k1:... \
ENCRYPTION_KEY=... \
npm start
```

* **Migrations** run on boot and are safe to re-run.
* **Workers** are in-process. Running several instances is safe: retention and
  SLA sweeps are idempotent, and webhook delivery uses `for update skip locked`
  so two workers cannot send the same delivery.
* **Health**: `/health` is liveness, `/health/ready` reports database,
  migration count and worker status.

Supabase-specific extensions are isolated in `900_supabase_optional.sql`
(`pgcrypto`, `pg_trgm`). The core schema needs neither, so the platform is not
locked to a single provider.

---

## Known limits

* Notification channels are webhooks only; email and SMS require an external
  provider and are deliberately not wired.
* Threat-intel feeds are pulled on demand; there is no scheduled sync worker.
* Detection is single-event plus time-window correlation. There is no
  stateful multi-entity graph (asset × identity × time) yet.
* The web UI lives outside this directory.
