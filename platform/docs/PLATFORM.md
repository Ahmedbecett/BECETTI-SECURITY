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

Demo credentials (only when `SEED_DEMO_DATA=1`, never in production): the seed
requires `DEMO_EMAIL` and `DEMO_PASSWORD` to be set explicitly — no demo
credentials are compiled into the product. An optional analyst account is
created only when `DEMO_ANALYST_EMAIL` and `DEMO_ANALYST_PASSWORD` are also
provided.

### Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` / `HOST` | `8080` / `0.0.0.0` | Listen address |
| `DATABASE_URL` | `:memory:` | `postgres://…` for Postgres, otherwise a PGlite data directory |
| `JWT_SIGNING_KEYS` | dev key | `kid:secret` pairs, comma separated; first is active. ≥32 chars each |
| `ENCRYPTION_KEY` | dev key | AES-256-GCM key for webhook secrets and MFA seeds. Required in production |
| `SEED_DEMO_DATA` | `false` | Insert the demo tenant (requires explicit `DEMO_EMAIL`/`DEMO_PASSWORD`; refused in production) |
| `DEMO_EMAIL` / `DEMO_PASSWORD` | — | Credentials for the seeded demo owner; required when seeding |
| `DEMO_ANALYST_EMAIL` / `DEMO_ANALYST_PASSWORD` | — | Optional seeded demo analyst |
| `SANDBOX_ENGINE` | `none` | `simulated` runs the fixture detonation engine (CI/local dev only; refused in production). `none` makes the API report that no analysis engine is connected |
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

## Tenancy, MSSP partners and workspaces

Three overlapping shapes, deliberately kept separate:

| Shape | Table | Means |
|-------|-------|-------|
| Tenant | `tenants` | One customer's workspace and their data |
| Membership | `memberships` | A person works in that workspace (their own employer) |
| Partner | `partners` + `partner_members` | A provider works across many customers |

**Multi-workspace login.** A user may hold several memberships or partner reach.
`GET /auth/workspaces` lists them all; `POST /auth/workspaces/:id/switch` moves
between them. Switching **rotates** the session — new access token for the target
tenant, membership re-read at switch time, presented refresh token revoked — so a
stolen token is confined to the one tenant it was minted for.

**Partner access is mapped down, never across.** `partner_admin` and
`partner_analyst` become `responder` inside a customer tenant; `partner_viewer`
becomes `viewer`. A provider is never `admin` or `owner` there, so it cannot
invite its own staff, change the customer's settings, or mint device keys. Those
are the four ways access is entrenched, and none of them is needed to run a SOC.

**The customer holds the switch.** `PATCH /tenant { "partnerAccessEnabled": false }`
closes every partner path for that workspace immediately — the check is per
request, not cached in a token. Detaching a customer (`DELETE
/partners/:id/customers/:tenantId`) clears one column and deletes no customer
data, so offboarding cannot be used as leverage over evidence.

**Operator provisioning.** Partner accounts are created by the platform operator
(`POST /admin/platform/partners`), not self-served. Suspending a partner closes
every customer path at once because access joins on `partners.status`.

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
* The response reports `detections` for **newly created** detections only. A
  replayed batch returns `detections: []` so the endpoint does not alert twice.

### The Windows endpoint agent

`src/Becetti.Security.Core/Services/PlatformAgent*.cs` is the client half of this
system, shipped inside the WinUI app. It exists because the platform is useless if
nothing feeds it.

| File | Role |
|------|------|
| `Models/PlatformModels.cs` | DTOs — `PlatformEvent` and the `snake_case` JSON contract |
| `Services/PlatformEventMapper.cs` | Windows observations → platform event shape |
| `Services/PlatformAgentService.cs` | Consent gate, on-disk spool, batched delivery, check-in |
| `Services/PlatformAgentRunner.cs` | Collection loop: event logs, WMI process diff, actions |

**Enrolment.** An administrator mints an enrolment token in the console
(`POST /enrollment-tokens`). The endpoint redeems it at `POST /enroll/with-token`,
which is the only unauthenticated write in the API and can only create one device
in one tenant. The returned `dk_…` agent key is stored with DPAPI and used for all
later calls.

**Delivery guarantees.** Events append to
`%LOCALAPPDATA%\Becetti\Security\platform-spool.jsonl`; a batch is removed from
the spool only after a 2xx response. On the first failure delivery stops and
retains everything, so a network outage delays evidence instead of losing it. The
spool is capped at 5,000 events — beyond that new events are dropped rather than
filling the disk, because a full system disk is a worse outcome than a gap.

**Privacy.** Capture is gated on `TelemetryOptIn`, which defaults to **off**.
Nothing is written to the spool while it is off — the gate is on capture, not just
transmission, so turning reporting off also stops the on-disk trace.

**What is collected.** Security/System/Defender event log records (time-bounded
queries), a diff of new processes with command lines via WMI, and nothing else. No
file contents, no keystrokes, no screen capture.

**Response actions.** `CheckinAsync` polls every 15 minutes and the runner acts on
`full_scan`, `yara_scan`, `collect_triage`, `collect_forensics`,
`update_signatures`, `flush_dns`, and records `isolate`/`release` requests. Unknown
action types are refused and logged rather than guessed at.

---

## Tests

190 tests, no external services required — every suite runs against a real
PostgreSQL (PGlite) with all migrations applied.

| File | Covers |
|------|--------|
| `detection.test.js` | MITRE integrity, condition operators, five kill-chain scenarios, windows, suppression, hot-swap, throughput (~5k events) |
| `agent-contract.test.js` | the exact payloads the Windows agent sends; every event type the mapper emits; the detections those payloads must raise; replay dedup; check-in action field names |
| `enrollment.test.js` | self-service enrolment: one-use tokens, use limits, revocation, expiry, indistinguishable failures, no tenant leakage |
| `workspaces.test.js` | listing and switching workspace; role re-checked at switch; token rotation; cross-tenant switching refused |
| `partners.test.js` | MSSP partner provisioning, customer onboarding, cross-customer rollup, role containment, customer kill switch, offboarding |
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

## Verifying the agent end to end

The agent and the platform are written in different languages, so nothing catches
a drift between them at compile time. `tests/agent-contract.test.js` pins the exact
payloads the C# client sends and asserts the expected detections still fire. To
exercise the same path by hand against a running server:

```bash
# 1. an administrator mints a one-use code
TOKEN=et_…   # POST /api/v1/enrollment-tokens

# 2. the endpoint redeems it — no session, exactly like the Windows app
curl -X POST $BASE/api/v1/enroll/with-token -H 'content-type: application/json' \
  -d "{\"token\":\"$TOKEN\",\"deviceKey\":\"win-check-01\",\"hostname\":\"FIN-WS-014\",
       \"platform\":\"windows\",\"agentVersion\":\"1.0.0\"}"
# → { "device": {...}, "agentKey": "dk_…" }

# 3. send what PlatformEventMapper produces for a Word→PowerShell chain
curl -X POST $BASE/api/v1/ingest/agent -H "x-agent-key: $KEY" \
  -H 'content-type: application/json' -d @win-events.json
# → becetti.exec.001 (high) and becetti.exec.003 (critical)

# 4. replay it: accepted must be 0 and detections must be []
```

---

## Known limits

* Notification channels are webhooks only; email and SMS require an external
  provider and are deliberately not wired.
* Threat-intel feeds are pulled on demand; there is no scheduled sync worker.
* Detection is single-event plus time-window correlation. There is no
  stateful multi-entity graph (asset × identity × time) yet.
* The web UI lives outside this directory.
