# Security model

What the platform protects, how, and where the trust boundaries are. Written to
be read by a customer's security reviewer, not only by the team building it.

---

## Trust boundaries

```
 untrusted ──▶ [agent key]  /ingest/*      validates device credential, normalises, never trusts shape
           ──▶ [bearer/api key] /api/v1/*   resolves principal → tenant → RBAC → tenant-scoped SQL
           ──▶ [public]  /auth/*, /health   rate limited, no tenant context
```

Three rules hold everywhere:

1. **The tenant is never read from the request.** It comes from the verified
   JWT or the API key row. A handler that took `tenantId` from a body would be a
   cross-tenant read waiting to happen.
2. **Cross-tenant access is indistinguishable from absence.** Other tenants'
   objects return `404`.
3. **Authorisation is checked per route**, not in a global "is logged in" gate.

---

## Credentials

| Kind | Format | Storage | Lifetime |
|------|--------|---------|----------|
| Password | user-chosen | scrypt, per-password salt | until changed |
| Access token | JWT ES/HS | not stored | 15 minutes |
| Refresh token | opaque | SHA-256 | rotated on use; reuse revokes the family |
| MFA secret | base32 | AES-256-GCM | until disabled |
| Recovery code | `XXXXX-XXXXX` | SHA-256, single use | until used |
| API key | `bck_…` | SHA-256 | configurable expiry |
| Agent key | `dk_…` | SHA-256, device-bound | 180 days |
| Webhook secret | `whk_…` | AES-256-GCM | until rotated |

Secrets are shown **once**, at creation. There is no endpoint that returns a
stored secret, because the platform cannot read most of them.

### Password policy

Length ≥ 12, ≤ 128; not a dictionary word including `word`+digits padding
(`password123`); not repeated characters; not a keyboard sequence; must not
contain the user's email local-part. Rejections return a machine-readable reason
so the UI can explain the failure instead of saying "invalid".

### Refresh token rotation

Refresh tokens are single-use. Presenting a consumed token revokes the entire
token family and all sessions for the user — the standard detection for a
stolen refresh token.

---

## Session and token validation

Every authenticated request re-reads the membership row:

```sql
select m.role, m.status, u.status, u.mfa_enabled
from memberships m join users u on u.id = m.user_id
where m.user_id = $1 and m.tenant_id = $2
```

so demoting or suspending a user takes effect immediately, not at token expiry.
A valid signature is not sufficient — a revoked membership still fails.

---

## Encryption

* **In transit**: TLS terminated by the proxy; `trustProxy` is honoured only
  when configured.
* **At rest (application level)**: webhook secrets, MFA seeds and integration
  credentials use AES-256-GCM with a random IV per value and an authentication
  tag, so tampering is detected on decrypt (`decrypt` returns `null`, never
  plaintext).
* **Database**: rely on the provider's disk encryption for bulk data. Field-level
  encryption is reserved for values that must not appear in a backup dump.

Key rotation: `JWT_SIGNING_KEYS` accepts several `kid:secret` pairs. Sign with
the first; the rest stay valid for verification until old tokens expire.

---

## The audit chain

`row_hash = HMAC-SHA256(key, prev_hash ‖ canonical(row))`, chained per tenant.

The properties this gives you:

* **Editing a row** breaks its own hash.
* **Deleting a row** breaks the next row's `prev_hash` link.
* **Recomputing the chain** requires the HMAC key, which lives in the app, not
  the database — an attacker with SQL write access alone cannot forge history.

What it does **not** give you: it cannot stop an attacker with write access from
deleting the *tail* of the chain, and it does not prove the events were accurate,
only that the record of them is unmodified. Export the chain (see
`docs/OPERATIONS.md`) if you need external anchoring.

Verification returns the first broken link (`brokenAtId` + `reason`) rather than
a boolean, so an investigator knows where to look.

---

## Third-party (MSSP) access

A managed service provider holding reach into a customer's workspace is the
single most scrutinised relationship in a SOC purchase, because it is the one
place where "who can see my data" has an answer the customer does not fully
control. The model here is built around four rules:

**1. A provider never out-ranks its customer.**
Partner roles map down, not across. `partner_admin` and `partner_analyst` become
`responder`; `partner_viewer` becomes `viewer`. A partner is never `admin` or
`owner` inside a customer tenant, so it cannot invite its own staff into that
tenant, change its plan or settings, mint API keys, or mint enrolment tokens.
Every one of those is a way to entrench access, and none of them is needed to
run the SOC.

**2. The customer can revoke reach unilaterally.**
`partner_access_enabled` on the tenant is a customer-side switch. The customer's
own owner flips it in their workspace, and the partner's next request fails —
without the customer having to leave the partner, lose their history, or ask the
provider to co-operate. The switch is checked on every request, not cached in a
token, so it takes effect immediately rather than at token expiry.

**3. Access is resolved from the caller, never the request.**
The tenant a partner may act on is derived from `partner_members` joined to the
tenant's `managed_by_partner_id`. A partner id in a URL can never widen scope,
because the URL's tenant is validated against the caller's own user id.

**4. Offboarding destroys nothing.**
Detaching a customer clears one column. Every device, event, detection, incident
and audit row stays exactly where it was. A provider cannot use detachment — or
the threat of it — as leverage over a customer's evidence.

Access decisions are tested, not just documented: `tests/partners.test.js` asserts
that a partner admin is refused `PATCH /tenant`, `POST /invitations` and
`POST /enrollment-tokens` inside a customer workspace while still being allowed
the read paths it needs.

### Workspace switching

Switching workspace rotates the session rather than mutating it. The new access
token is minted for the target tenant, the membership is re-read at switch time
(so a role revoked after login cannot travel), and the presented refresh token is
revoked. This means a stolen access token is confined to the single tenant it was
minted for, which is the whole point of putting the tenant in the token.

---

## Rate limiting

Token buckets, per IP, per policy. Presets are **per app instance** — a
module-level bucket map would let one tenant's auth flood throttle every other
tenant in the process.

| Policy | Capacity | Sustained |
|--------|----------|-----------|
| `default` | 240 | 4/s |
| `auth` | 10 | 10/min |
| `password` (login, password ops) | 5 | 5 per 5 min |
| `ingest` | 600 | 10/s |
| `search` (hunts) | 60 | 1/s |
| `export` | 10 | 10/hour |

Blocked requests return `429` with `retry-after` and `x-ratelimit-*` headers.
Password operations are deliberately far stricter than general traffic.

---

## Input handling

* **Validation** is Zod at the route boundary; failures return `400` with
  field paths. A validation failure is never allowed to surface as `500`, which
  would both mislead the client and hide a real bug.
* **SQL** is always parameterised. There is no string interpolation of user
  values into SQL, including `LIKE` patterns (`contains` binds `%value%` rather
  than concatenating).
* **Hunts** compile through a `FIELD_MAP` allow-list; an unknown field is
  rejected before any SQL is built, so a hunt body cannot widen the query
  surface.
* **SSRF**: webhook URLs must be `https`, and loopback, link-local, private
  ranges and non-http schemes are refused at creation *and* at delivery time.
* **Payload size** is capped by Fastify's `bodyLimit`; oversized bodies return
  `413`.

---

## Response safety

Device isolation, process termination and file quarantine all pass through a
response-action queue:

```
requested → awaiting_approval → queued → dispatched → completed | failed
```

* A **different** admin must approve (four eyes). Self-approval is rejected.
* Actions are recorded in the audit chain with the requester and approver.
* The agent polls `pendingActions` on check-in; the API never initiates a
  connection to an endpoint.

---

## Reporting a vulnerability

Security issues should be reported privately to the maintainers rather than in a
public issue. Include reproduction steps, affected version and impact. We aim to
acknowledge within two business days.

---

## Out of scope in this repository

* TLS certificate management
* Database provider hardening (backups, network ACLs, disk encryption)
* Secret manager integration (env vars are used as the delivery mechanism)
* Email/SMS delivery providers

These are deployment responsibilities, documented in `OPERATIONS.md`.
