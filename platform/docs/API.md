# API reference

Base URL `/api/v1`. All bodies are JSON. Dates are ISO 8601 UTC.

## Conventions

**Auth** — one of:

```
Authorization: Bearer <jwt>      # user session
X-API-Key: bck_…                 # scoped machine key
X-Agent-Key: dk_…                # enrolled device (ingest and check-in only)
```

**Errors** — every failure uses one shape:

```json
{ "error": { "code": "not_found", "message": "…", "details": { } } }
```

| Status | `code` | Meaning |
|--------|--------|---------|
| 400 | `validation_failed` | body/query failed validation; `details.issues` lists field paths |
| 400 | `bad_request` | semantically invalid (e.g. unknown framework) |
| 401 | `unauthorized` | missing/expired/invalid credential, or revoked membership |
| 403 | `forbidden` | authenticated but lacking permission or scope |
| 404 | `not_found` | absent, *or* belongs to another tenant |
| 409 | `conflict` | unique violation (duplicate email, slug, key) |
| 413 | `payload_too_large` | body exceeds the limit |
| 429 | `rate_limited` | see `retry-after` and `x-ratelimit-*` |
| 500 | `internal_error` | never carries internals |

**Pagination** — list endpoints accept `limit` (default 50, max 200) and
`cursor`; responses return `nextCursor`.

---

## Health

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/health` | none | liveness |
| GET | `/health/ready` | none | `503` when the DB is unreachable |
| GET | `/api/v1/version` | none | build id + capability list |

```json
{ "status": "ready",
  "checks": { "database": { "status": "ok", "latencyMs": 1 },
              "migrations": { "status": "ok", "applied": 9 },
              "workers": { "status": "ok" } } }
```

---

## Auth

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| POST | `/auth/register` | none | creates user + tenant, role `owner`. `acceptTerms: true` required |
| POST | `/auth/login` | none | returns tokens, or `mfaRequired: true` |
| POST | `/auth/mfa/verify` | none | completes an MFA login |
| POST | `/auth/mfa/enroll` | bearer | returns `otpauth://` URI |
| POST | `/auth/mfa/activate` | bearer | confirms enrolment |
| POST | `/auth/mfa/disable` | bearer | password + code |
| POST | `/auth/refresh` | none | rotates; reuse revokes the family |
| POST | `/auth/logout` | bearer | revokes the presented refresh token |
| POST | `/auth/logout-all` | bearer | revokes every session |
| GET | `/auth/me` | bearer | account, tenants, permissions |
| GET | `/auth/sessions` | bearer | active sessions |
| DELETE | `/auth/sessions/:id` | bearer | revoke one |
| POST | `/auth/password/change` | bearer | history enforced |
| POST | `/auth/email/change` | bearer | password + revocation of other sessions |
| POST | `/auth/password/forgot` | none | always `200` (no account enumeration) |
| POST | `/auth/password/reset` | none | consumes a reset token |
| GET | `/auth/password/strength` | none | estimate for a candidate password |

Register:

```json
{ "email": "soc@example.com", "password": "…", "organization": "Acme",
  "acceptTerms": true }
```

Login response:

```json
{ "accessToken": "…", "refreshToken": "…", "expiresIn": 900,
  "user": { "id": "…", "email": "…" }, "tenant": { "id": "…", "slug": "…" },
  "role": "owner", "permissions": ["*"] }
```

A weak password is rejected with a reason:

```json
{ "error": { "code": "bad_request", "message": "Password rejected: password_common.",
             "details": { "reason": "password_common" } } }
```

---

## Devices

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| POST | `/devices/enroll` | bearer | returns the agent key **once** |
| GET | `/devices` | bearer | fleet list with risk and status |
| GET | `/devices/:id` | bearer | detail, posture, recent activity |
| PATCH | `/devices/:id` | bearer | tags, name, policy |
| POST | `/devices/:id/checkin` | agent key | heartbeat + pending actions |
| POST | `/devices/:id/isolate` | bearer | queues a four-eyes action |
| POST | `/devices/:id/release` | bearer | releases isolation |
| POST | `/devices/:id/scan` | bearer | request an on-demand scan |
| POST | `/devices/:id/decommission` | bearer | retires the device |
| GET | `/devices/:id/actions` | bearer | response-action history |
| POST | `/enrollment-tokens` | bearer | mint a self-enrolment code |
| GET | `/enrollment-tokens` | bearer | list tokens, with remaining uses |
| POST | `/enrollment-tokens/:id/revoke` | bearer | kill a token immediately |
| POST | `/enroll/with-token` | **public** | an endpoint redeems a code |

### Two ways to enrol

**By an administrator (bearer).** `POST /devices/enroll` requires a signed-in user
with `devices:write`. Use this for a device an administrator is setting up at their
own desk, or for a one-off device.

**By the endpoint itself (enrolment token).** A machine that has never been seen
has no agent key and no user session, so it cannot use the route above. Mint a
token once in the console and hand the code to the endpoint (MDM, a script, or
typed into the app). The endpoint then calls:

```json
POST /api/v1/enroll/with-token
{ "token": "et_…", "deviceKey": "stable-per-install-id", "hostname": "FIN-WS-014",
  "platform": "windows", "agentVersion": "1.0.0" }
```

```json
201 { "device": { "id": "…", "hostname": "FIN-WS-014", "status": "online" },
      "agentKey": "dk_…",
      "ingestUrl": "https://soc.example.com/api/v1/ingest/agent" }
```

The token is a credential with a deliberately narrow reach:

- It is stored only as a SHA-256 hash; the plaintext is returned once at creation.
- It is bounded by `maxUses` (default 1) and `expiresInHours` (default 168).
- It can only create a device in its own tenant — it grants no read access and
  cannot be used after it is spent, expired, or revoked.
- Unknown, expired, revoked and exhausted tokens all return the *same* 403 with the
  same message, so a token cannot be probed by trying it.
- The plan's device ceiling is enforced, so a token cannot exceed a paid seat count.
- The redemption is audited as `device.enrolled_via_token`, and the token is
  recorded on the device row for later forensics.

Create a token:

```json
POST /api/v1/enrollment-tokens
{ "label": "finance laptop rollout", "maxUses": 25, "expiresInHours": 48 }
```

```json
201 { "id": "…", "token": "et_…", "max_uses": 25, "used_count": 0,
      "expires_at": "2026-…" }
```

Enrolment by an administrator:

```json
{ "deviceKey": "stable-per-install-id", "hostname": "FIN-WS-014",
  "platform": "windows", "agentVersion": "2.4.1" }
```

```json
{ "device": { "id": "…", "hostname": "FIN-WS-014", "platform": "windows" },
  "agentKey": "dk_…",
  "ingestUrl": "/api/v1/ingest/agent",
  "warning": "Store this key — it is shown only once." }
```

Check-in returns queued work:

```json
{ "ok": true, "pendingActions": [ { "id": "…", "type": "isolate" } ] }
```

---

## Ingest & telemetry

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| POST | `/ingest/agent` | agent key | batch events; detection runs inline |
| GET | `/telemetry` | bearer | search with filters |
| GET | `/telemetry/aggregate` | bearer | group-by counts |
| GET | `/telemetry/timeline` | bearer | bucketed series |
| GET | `/telemetry/:id` | bearer | one event |
| POST | `/telemetry/rollup` | bearer | materialise rollups now |
| GET | `/telemetry/export` | bearer | CSV/JSONL export, rate limited |

```json
{ "events": [
  { "event_uid": "9f2c…", "event_type": "process.start", "severity": "high",
    "occurred_at": "2026-01-01T10:00:00Z",
    "process": { "name": "powershell.exe", "command_line": "powershell -enc …",
                 "parent": { "name": "winword.exe" } } } ] }
```

```json
{ "accepted": 1, "duplicates": 0,
  "detections": [ { "id": "…", "ruleId": "becetti.exec.001",
                    "ruleName": "Encoded PowerShell", "severity": "high" } ] }
```

Replaying an `event_uid` returns `duplicates: 1` and creates no detection.

---

## Detections & incidents

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/detections` | bearer | filters: severity, status, rule, device, window |
| GET | `/detections/:id` | bearer | full context + matching events |
| POST | `/detections/bulk` | bearer | status/assignment in bulk |
| POST | `/detections/:id/promote` | bearer | create or attach to an incident |
| GET | `/incidents` | bearer | queue with SLA state |
| GET | `/incidents/:id` | bearer | timeline, linked detections, comments |
| POST | `/incidents/:id/assign` | bearer | |
| POST | `/incidents/:id/status` | bearer | |
| POST | `/incidents/:id/comment` | bearer | |
| POST | `/incidents/:id/close` | bearer | requires `resolution` + `rootCause` |
| POST | `/incidents/:id/merge` | bearer | fold another incident in |

SLA: response targets 1h (critical), 4h (high), 12h (medium), 24h (low), 48h
(info); resolution target is four times the response target. Breaches are
recorded once by the SLA worker — they are idempotent.

---

## Hunting

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| POST | `/hunt` | bearer | ad-hoc query over telemetry |
| GET | `/hunts/saved` | bearer | saved hunts |
| POST | `/hunts/saved` | bearer | save a query |
| DELETE | `/hunts/saved/:id` | bearer | |

```json
{ "eventTypes": ["process.start"],
  "where": [ { "field": "process.name", "op": "eq", "value": "cmd.exe" } ],
  "since": "2026-01-01T00:00:00Z", "limit": 200 }
```

Fields are restricted to a server-side allow-list; an unknown field is a `400`.
Operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`, `startsWith`,
`endsWith`, `exists`, `regex` (length- and class-limited). Windows are capped
(30 days by default).

Saved hunts support aggregation (`count`/`min`/`max`/`avg`/`sum`) grouped by an
allow-listed field.

---

## Rules

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/rules` | bearer | built-in catalog + tenant overrides |
| GET | `/rules/:ruleId` | bearer | one rule with documentation |
| PUT | `/rules/:ruleId/override` | bearer | enable/disable or change severity |
| DELETE | `/rules/:ruleId/override` | bearer | revert to the built-in |
| POST | `/rules/custom` | bearer | tenant-authored rule |
| POST | `/rules/:ruleId/test` | bearer | dry-run against supplied events |

Custom rules are validated before they are stored: condition shape, operators,
regex compilation and MITRE technique ids. A rule whose regex does not compile
is rejected at creation rather than silently failing in production.

---

## Threat intel

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/intel/indicators` | bearer | list with filters |
| POST | `/intel/indicators` | bearer | bulk upsert |
| DELETE | `/intel/indicators/:id` | bearer | |
| POST | `/intel/lookup` | bearer | verdict for one value |
| GET | `/intel/feeds` | bearer | configured feeds |
| POST | `/intel/feeds` | bearer | add a feed |
| POST | `/intel/feeds/:id/import` | bearer | import now |
| POST | `/intel/tor/exit-nodes` | bearer | load a TOR exit list |
| GET | `/intel/yara` | bearer | tenant YARA rules (metadata only) |
| GET | `/intel/yara/:id` | bearer | one rule including source |
| POST | `/intel/yara` | bearer | create a versioned rule |
| PATCH | `/intel/yara/:id` | bearer | enable/disable, severity, tags |
| DELETE | `/intel/yara/:id` | bearer | |
| POST | `/intel/yara/validate` | bearer | validate source without saving |
| GET | `/intel/summary` | bearer | coverage by kind and severity |

Lookup always returns a verdict, including for unknown values:

```json
{ "verdict": "malicious",
  "indicator": { "kind": "ip", "value": "203.0.113.9", "family": "test_malware" } }
```

`verdict` is one of `malicious`, `suspicious`, `benign`, `unknown`.

---

## Playbooks (SOAR)

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/playbooks` | bearer | |
| POST | `/playbooks` | bearer | create |
| PATCH | `/playbooks/:id` | bearer | |
| DELETE | `/playbooks/:id` | bearer | |
| POST | `/playbooks/:id/run` | bearer | execute now |
| POST | `/playbooks/:id/dry-run` | bearer | simulate, no side effects |
| GET | `/playbooks/:id/runs` | bearer | run history |
| GET | `/playbooks/runs/:runId` | bearer | one run with step outcomes |

Steps: `notify`, `create_incident`, `isolate_device`, `add_tag`, `comment`,
`assign_incident`, `set_status`, `wait`, `condition`. Maximum 25 steps.

References: `$trigger.…` (the event that fired the trigger) and `$steps.N.…`
(a previous step's output).

```json
{ "name": "Ransomware containment", "trigger": { "kind": "detection", "ruleIds": ["becetti.impact.001"] },
  "steps": [
    { "type": "isolate_device", "params": { "deviceId": "$trigger.deviceId" } },
    { "type": "create_incident", "params": { "title": "Ransomware on $trigger.hostname", "severity": "critical" } },
    { "type": "notify", "params": { "channel": "webhook", "webhookId": "…" } }
  ] }
```

Dry runs execute the same control flow and report what *would* happen
(`steps[].dryRun: true`), which is how you validate a playbook safely.

---

## Reports & compliance

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/reports` | bearer | generated reports |
| POST | `/reports` | bearer | generate |
| GET | `/reports/:id` | bearer | metadata + metrics |
| GET | `/reports/:id/html` | bearer | self-contained HTML |
| DELETE | `/reports/:id` | bearer | |
| GET | `/compliance` | bearer | framework summaries |
| GET | `/compliance/:framework` | bearer | per-control evaluation |
| POST | `/compliance/evidence` | bearer | export an evidence pack |

Report kinds: `soc_summary`, `executive`, `incident`, `device_posture`,
`threat_landscape`, `compliance`, `custom`. Period is capped at 365 days.

Frameworks: **ISO 27001:2022**, **SOC 2 (TSC)**, **NIST CSF 2.0**, **CIS v8 IG1**.
Each control is evaluated against live data (`pass` / `partial` / `fail`) with a
score of `(pass + 0.5 × partial) / total × 100`. Controls carry their evidence
query so an auditor can see *why* a control passed.

---

## Integrations

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/integrations/webhooks` | bearer | |
| POST | `/integrations/webhooks` | bearer | returns the signing secret **once** |
| PATCH | `/integrations/webhooks/:id` | bearer | |
| DELETE | `/integrations/webhooks/:id` | bearer | |
| POST | `/integrations/webhooks/:id/test` | bearer | immediate test delivery |
| GET | `/integrations/webhooks/:id/deliveries` | bearer | delivery audit trail |
| GET | `/integrations/channels` | bearer | Slack/Teams/email channel config |
| POST | `/integrations/channels` | bearer | |
| PATCH | `/integrations/channels/:id` | bearer | |
| DELETE | `/integrations/channels/:id` | bearer | |

Deliveries are signed:

```
X-Becetti-Signature: sha256=<hex hmac of the raw body>
X-Becetti-Event: detection.created
X-Becetti-Delivery: <uuid>
```

Verify by recomputing the HMAC over the **raw** body with the webhook secret and
comparing in constant time. URLs must be `https` and public; loopback and
private ranges are refused. Retries: 1, 5, 30, 120 minutes, then `abandoned`.

---

## Tenant administration

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/tenant` | bearer | org profile and settings |
| PATCH | `/tenant` | bearer | |
| GET | `/members` | bearer | |
| PATCH | `/members/:id` | bearer | role change |
| DELETE | `/members/:id` | bearer | remove |
| POST | `/invitations` | bearer | returns an invite token |
| GET | `/invitations` | bearer | pending |
| DELETE | `/invitations/:id` | bearer | revoke |
| POST | `/invitations/accept` | none | consumes a token, creates the user |
| POST | `/api-keys` | bearer | returns the key **once** |
| GET | `/api-keys` | bearer | metadata only |
| DELETE | `/api-keys/:id` | bearer | revoke |
| GET | `/audit` | bearer | filterable audit log |
| POST | `/audit/verify` | bearer | walk the hash chain |
| GET | `/entitlements` | bearer | plan limits, live usage and remaining capacity |
| GET | `/plans` | bearer | catalogue of sellable plans |
| GET | `/dashboard/overview` | bearer | fleet, posture, detections, incidents |
| GET | `/admin/response-actions` | bearer | queue |
| POST | `/admin/response-actions/:id/approve` | bearer | **different** admin required |
| POST | `/admin/response-actions/:id/reject` | bearer | |

Four eyes: the admin who requested a response action cannot approve it. The API
returns `403` with an explanation that names the rule, so the UI can say why.

```json
{ "error": { "code": "forbidden",
             "message": "Four-eyes: a response action must be approved by a different admin." } }
```

---

## YARA rules

Tenant-authored detection content. The platform validates, versions and
distributes; it does not execute YARA server-side.

```json
{ "name": "becetti_test_marker", "namespace": "becetti",
  "source": "rule becetti_test_marker { … }",
  "description": "Detects the test marker", "tags": ["test"],
  "severity": "high", "enabled": true }
```

Validation is structural, not a full compile: the source must parse into
`meta` → `strings` → `condition` in that order, declare the rule it claims to,
balance braces and quotes, define at least one `$string`, and avoid
`import`/`include` (unsupported). Invalid rules are **stored** so the author can
fix them, but `enabled` is forced to `false` and enabling them is refused — a
broken rule must never reach an agent.

Re-posting a rule with the same `name` creates `version + 1`; it never
overwrites history.

---

## Email change

```json
{ "currentPassword": "…", "newEmail": "new@example.com" }
```

Requires the current password: a stolen session token alone must not be able to
move the account to an attacker-controlled address. The change is written to
`email_changes`, audited as `auth.email_changed`, and every other refresh token
is revoked because the login identifier changed. An address already in use
returns `409`.

---

## Workspaces (multi-tenant login)

A user may belong to several workspaces. `GET /auth/me` lists them; these routes
move between them without re-authenticating.

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/auth/workspaces` | bearer | every reachable workspace, current flagged |
| POST | `/auth/workspaces/:tenantId/switch` | bearer | new token bound to that tenant |

```json
POST /api/v1/auth/workspaces/8f2…/switch
{ "refreshToken": "rft_…" }        // optional; revoked if supplied

200 { "tenant": { "id": "8f2…", "role": "responder", "viaPartner": true },
      "accessToken": "…", "refreshToken": "rft_…" }
```

Switching **rotates** rather than mutates the session: the new access token is
minted for the target tenant, the membership is re-checked at switch time (a role
removed after login cannot be carried across), and the presented refresh token is
revoked. A switch attempt for a tenant the user cannot reach returns the same 403
whether the tenant is unknown or forbidden, so workspace existence is not
probeable. Users with MFA enabled must have verified MFA within the last 15
minutes.

---

## MSSP partners

A partner (managed security service provider) operates the SOC for many customer
workspaces. Partner membership is separate from customer membership; a partner
member has no membership row in the customer tenants they cover.

### Partner staff

| Method | Path | Role |
|--------|------|------|
| GET | `/partners` | any partner member |
| GET | `/partners/:id` | any partner member |
| GET | `/partners/:id/rollup` | any partner member |
| POST | `/partners/:id/customers` | partner_admin |
| DELETE | `/partners/:id/customers/:tenantId` | partner_admin |
| GET/POST/PATCH/DELETE | `/partners/:id/staff…` | partner_admin |

### The cross-customer rollup

`GET /partners/:id/rollup?hours=24` returns every managed customer with devices,
online devices, detections, critical detections, open incidents and SLA breaches,
**sorted worst-first**. This is the partner's triage screen and the reason a
partner buys the product. It returns aggregates only — never event contents,
detection evidence or incident text — so a `partner_viewer` can run it.

### Access containment — the part that closes deals

Every access decision about a provider inside a customer tenant is deliberate:

| Property | Behaviour | Why |
|----------|-----------|-----|
| Role mapping | `partner_admin`/`partner_analyst` → **responder**; `partner_viewer` → **viewer** | A provider must never out-rank the customer who owns the workspace |
| Cannot invite | `POST /invitations` → 403 | Otherwise the provider plants its own staff and entrenches |
| Cannot change tenant | `PATCH /tenant` → 403 | Plan, retention and settings belong to the customer |
| Cannot mint device keys | `POST /enrollment-tokens` → 403 | Prevents silent device enrolment |
| Can do SOC work | devices, telemetry, detections, incidents, response | The actual job |
| Customer kill switch | `PATCH /tenant { "partnerAccessEnabled": false }` | Customer revokes reach **without** leaving the partner |
| Detachment | `DELETE /partners/:id/customers/:tenantId` | Removes reach; deletes no customer data |

The customer's own switch is the control security questionnaires ask about, and
it is a **customer-side** permission: a partner cannot re-enable it for itself.

### Operator provisioning

Partner accounts are created by the platform operator, not self-served.

| Method | Path | Auth |
|--------|------|------|
| GET | `/admin/platform/partners` | platform admin |
| POST | `/admin/platform/partners` | platform admin |
| POST | `/admin/platform/partners/:id/suspend` | platform admin |

Suspending a partner closes every customer path at once because the access check
joins on `partners.status`; restoring it restores reach without re-adding staff.

---

## Plans and entitlements

```json
{ "plan": "free", "planName": "Trial",
  "limits": {
    "seats":   { "limit": 10, "used": 3, "remaining": 7 },
    "devices": { "limit": 25, "used": 1, "remaining": 24 },
    "telemetryDays": { "limit": 90 },
    "auditDays": { "limit": 730 }
  },
  "features": { "detections": true, "incidents": true },
  "usage": { "detections30d": 42 } }
```

| Plan | Seats | Devices | Telemetry | Audit |
|------|-------|---------|-----------|-------|
| Trial | 10 | 25 | 90 d | 730 d |
| Starter | 25 | 250 | 180 d | 730 d |
| Business | 100 | 2,500 | 365 d | 1,095 d |
| Enterprise | 1,000 | 50,000 | 1,095 d | 2,555 d |

Seats in use counts **active members plus pending invitations**, so minting
invitations cannot exceed the plan. Limits live in the `plan_limits` table, not
in code, so pricing changes ship without a deploy.

---

## WebSocket / streaming

Not implemented. Poll `/detections` and `/incidents` (or receive webhooks).
Polling intervals below 15 seconds add load without improving the result, since
the webhook worker itself runs every 15 seconds.
