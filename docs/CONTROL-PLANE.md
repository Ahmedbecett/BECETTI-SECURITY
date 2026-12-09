# BECETTI SECURITY control plane (release 1.3)

The control plane is the enterprise / MSP side of BECETTI SECURITY: a multi-tenant API that
enrolls endpoints, receives their telemetry and posture, pushes central policies, issues signed
remote commands and forwards alerts to SIEM / PSA / chat systems.

Everything in this document is implemented in this repository. What is *not* implemented yet is
listed at the end; nothing there is described anywhere as if it existed.

| Part | Where |
| --- | --- |
| Server (ASP.NET Core 8, PostgreSQL) | `src/Becetti.Security.Api` |
| Endpoint agent library | `src/Becetti.Security.Core/Services/ControlPlane*.cs`, `Agent*.cs`, `CommandSignatureVerifier.cs` |
| Desktop wiring (agent loop, `--enroll`) | `src/Becetti.Security.App/App.xaml.cs` |
| Silent deployment | `scripts/Deploy-BecettiAgent.ps1` |
| API tests (end to end, SQLite) | `tests/Becetti.Security.Api.Tests/ControlPlaneTests.cs`, `OrchestrationTests.cs` |
| Agent tests | `tests/Becetti.Security.Core.Tests/ControlPlaneAgentTests.cs` |

## 1. Server configuration

Secrets are supplied through environment variables (double underscore), never in the repository.

| Variable | Required | Purpose |
| --- | --- | --- |
| `ConnectionStrings__Postgres` | yes | PostgreSQL connection string |
| `Jwt__SigningKey` | yes | at least 32 characters |
| `CommandSigning__Pkcs8PrivateKeyBase64` | for remote commands | ECDSA P-256 private key (PKCS#8, base64). Without it command creation answers `503` |
| `MasterKey__Base64` | for connector secrets | exactly 32 random bytes (base64); AES-256-GCM key for stored connector credentials |
| `Connectors__PollSeconds` | no | dispatcher interval (default 15) |
| `Connectors__AllowInsecureEndpoints` | no | allow `http://` connector endpoints (default false) |
| `Connectors__AllowPrivateEndpoints` | no | allow loopback / private connector endpoints (default false) |
| `Retention__IntervalMinutes` | no | telemetry retention pass interval (default 60) |
| `RateLimits__AuthPerMinute`, `RateLimits__ApiPerMinute`, `RateLimits__AgentPerMinute`, `RateLimits__EnrollPerMinute` | no | per-IP limits (defaults 10 / 120 / 600 / 120) |
| `OpenApi__EnableUi` | no | serve the Swagger UI at `/swagger` (the JSON document is always served) |
| `ForwardedHeaders__KnownProxies__0`, `ForwardedHeaders__KnownNetworks__0` | no | reverse proxies whose `X-Forwarded-For` is trusted |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | when set, traces are exported over OTLP |

Generating the two keys (PowerShell):

```powershell
$key = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::NamedCurves.nistP256)
[Convert]::ToBase64String($key.ExportPkcs8PrivateKey())        # CommandSigning__Pkcs8PrivateKeyBase64
[Convert]::ToBase64String($key.ExportSubjectPublicKeyInfo())   # public key handed to endpoints

$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
[Convert]::ToBase64String($bytes)                              # MasterKey__Base64
```

Operational endpoints: `GET /health` (process), `GET /health/ready` (database probe),
`GET /swagger/v1/swagger.json` (OpenAPI document). Logs are structured JSON with the trace id.

## 2. Tenancy, roles and API keys

* Every console call is resolved to exactly one organization by `TenantAccessService`.
  A user JWT needs membership in the organization named by `X-Organization-Id` (required when
  the account belongs to several). An Owner/Admin of a parent organization may act on its
  child tenants (MSP), up to 10 levels.
* Roles: `Owner` (4) > `Admin` (3) > `Analyst` (2) > `Viewer` (1). Every tenant-scoped query
  filters on the resolved organization; a cross-tenant id answers `404`.
* Organization API keys (`X-Api-Key: bsk_...`) are scoped to one tenant. `read` maps to Viewer,
  `write` to Analyst, `admin` to Admin. Only the SHA-256 hash is stored; a key can be revoked.

## 3. Endpoint agent API (`/api/v1/agent`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `enroll` | none (rate limited) | redeem a tenant enrollment token, receive the device credential |
| GET | `keys` | none | command verification key (key id + SPKI public key) |
| POST | `heartbeat` | device | check-in; answers isolation state, policy version, pending commands |
| POST | `telemetry` | device | upload events (max 500 per batch) |
| POST | `posture` | device | upload measured posture |
| GET | `policy` | device | effective central policy |
| POST | `policy/ack` | device | confirm the applied policy version |
| GET | `commands` | device | poll pending commands |
| POST | `commands/{id}/ack` | device | acknowledge a command |
| POST | `commands/{id}/complete` | device | report the real result |
| POST | `threat-intel/lookup` | device | Threat Cloud hash lookup |

The device credential is sent as `Authorization: Device <token>`. Only its SHA-256 hash is
stored, it is revocable, and re-enrolling the same machine replaces it. Deleting the device from
the console (`DELETE /api/v1/devices/{deviceId}`) invalidates the credential immediately.

### Enrollment

1. An Admin creates an enrollment token (`POST /api/v1/enrollment-tokens`): `bse_...`, shown
   once, limited by uses, expiry and an optional device group.
2. The endpoint calls `POST /api/v1/agent/enroll` with the token, its stable device id, name,
   platform and app version.
3. The server answers with the device credential, the organization and the command
   verification key.

From the command line (deployment):

```powershell
Becetti.Security.App.exe --enroll https://api.example.com bse_<token>   # exit code 0 = enrolled
```

## 4. Telemetry, alerts and Threat Cloud

* An event needs `eventType` (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`), `severity`
  (`Info|Low|Medium|High|Critical`), `title` and `occurredAt` (not older than 30 days, not more
  than 5 minutes in the future). Optional: `detail`, `mitreTechnique` (`T1059`, `T1059.001`),
  `sha256` (64 hex), `dedupeKey`.
* Invalid events are rejected one by one (`events[3]: reason`); the rest of the batch is stored.
  A repeated `dedupeKey` for the same device is counted as a duplicate.
* Every stored event of severity `High` or `Critical` raises an alert. Automation rules
  (`AutomationRules`: event type, minimum severity, title filter; action
  `Alert | Isolate | AlertAndIsolate | Notify`) can raise more alerts, queue a connector
  notification or issue a server-side isolation command.
* Threat Cloud: a tenant that opted in (`threatSharingOptIn`) contributes anonymous sightings
  of a hash. The indicator stores sighting counts and the number of distinct opted-in tenants -
  never which tenant or device. Withdrawing the opt-in removes the tenant from every count
  immediately.

Alert workflow: `New -> Acknowledged -> Resolved` (`Suppressed` is reserved), with assignee,
resolution note, comments and audit entries.

## 5. Central policy

A policy is the tenant-managed subset of the endpoint settings (real-time YARA guard, auto
quarantine, ransomware canary, clipboard guard, USB auto-scan, hosts guard, FIM auto-watch,
scheduled scan and interval, app lock, self-heal, behavioural biometrics, lock on anomaly,
threat mesh, critical-alert notifications and webhook, AI device-state sharing, heartbeat
interval, telemetry/posture upload).

* `null` means "not managed": the endpoint keeps its local value.
* Precedence: a direct device assignment, then the earliest assignment of one of the device's
  groups, then the tenant default (at most one).
* Every edit bumps the version. The endpoint sees the new version in the heartbeat, fetches the
  policy, applies it and acknowledges the exact version it applied. The fleet view shows
  *effective* versus *applied* version per device.

## 6. Remote commands

Types: `Isolate`, `Release`, `Scan`, `CollectEvidence`, `Quarantine`, `RefreshPolicy`.
`Isolate`, `Quarantine` and `CollectEvidence` require `confirm: true`.

* `POST /api/v1/devices/{deviceRecordId}/commands` with `type`, optional `parameters`, an
  `idempotencyKey` (8-128 characters) and `ttlSeconds` (60-86400, default 900).
* Repeating a create with the same key returns the first command (`200`); the same key with a
  different device or type is a conflict (`409`).
* States: `Pending -> Delivered -> Acknowledged -> Completed | Failed`, plus `Expired` and
  `Cancelled`. A command delivered but not acknowledged for five minutes is offered again; an
  expired command is never offered.
* The endpoint reports only what really happened; the console shows the result payload or the
  error message, and `Device.Isolated` follows a successful `Isolate` / `Release`.

### Signature (protocol `BECETTI-COMMAND-V1`)

The signed payload is the newline-joined string

```
BECETTI-COMMAND-V1
<command id>            (D format)
<organization id>       (D format)
<device record id>      (D format)
<type>
<parameters JSON, compact, or empty>
<created at, Unix milliseconds>
<expires at, Unix milliseconds>
<key id>
```

signed with ECDSA P-256 / SHA-256 (IEEE P1363, base64). The key id is the first 16 hex
characters of SHA-256 over the SPKI public key. The endpoint
(`CommandSignatureVerifier`) rebuilds the payload from the command it received and refuses to
run anything whose signature, key id, expiry or issue time does not check out, and it never runs
the same command id twice.

## 7. Connectors

Types: `WebhookJson`, `WebhookTemplate`, `ConnectWise`, `HaloPsa`, `NinjaOne`, `Slack`,
`Teams`, `SplunkHec`, `Sentinel`, `SyslogCef`.

* A delivery is queued per alert (or per event / test message) for every enabled connector
  whose `minSeverity` is at or below the alert severity.
* The background dispatcher delivers with exponential backoff (30 s, 2, 10, 30 min, 2 h, 6 h);
  after six failed attempts the delivery is moved to `DeadLetter`.
* Secrets are write-only: the complete header value, the Sentinel shared key or a syslog PSK is
  encrypted with AES-256-GCM (`MasterKey`) and never returned.
* Endpoint rules: HTTPS only, and no loopback / private addresses, unless explicitly allowed
  by configuration. Sentinel signs its request with
  `Base64(HMAC-SHA256(key, "POST\n<length>\napplication/json\nx-ms-date:<date>\n/api/logs"))`.
* `SyslogCef` sends RFC 5424 messages carrying a `CEF:0` payload over UDP or TCP
  (option `{"transport":"tcp"}`, `facility` default 16).

## 8. Retention

Each tenant has `RetentionDays` (7-3650, default 90). A background pass deletes telemetry
events older than that, in bounded batches; alerts are kept.

## 9. Deployment

`scripts/Deploy-BecettiAgent.ps1` (elevated / SYSTEM):

```powershell
.\Deploy-BecettiAgent.ps1 -MsixPath .\Becetti.Security.msix -CertificatePath .\Becetti.cer `
    -ServerUrl https://api.example.com -EnrollmentToken bse_<token>
```

It trusts the signing certificate (sideloading), installs the MSIX silently, enrolls the
machine and logs to `%ProgramData%\BecettiSecurity\deploy.log`. `-DetectionScript` prints the
Intune detection text; `-Uninstall` removes the package. For Intune, wrap the script and the
MSIX with `IntuneWinAppUtil.exe -c <folder> -s Deploy-BecettiAgent.ps1 -o <out>`; for GPO use
it as a startup script with the token supplied by a preference or environment variable.

## 10. Patch orchestration, scripts and inventory

* **Rings** (`/api/v1/patch-rings`): a ring names pinned winget package identifiers (never a
  command line), an optional device group and an optional maintenance window. `Draft -> Active`
  needs a second administrator (or the owner); any edit returns the ring to `Draft`. Dispatch
  requires `confirm=true`, an `Active` ring and an open window (a window whose time zone the
  server cannot resolve is refused when it is created, and counts as closed at dispatch). Each device/package gets at most three attempts.
  App-version rings (`Kind = Agent`) are refused: nothing on the endpoint can report an outcome
  across the restart an MSIX update causes.
* **Endpoint**: `InstallPatch` upgrades one identifier through the local package manager with a
  30-minute limit; the outcome is reported with `POST /api/v1/agent/commands/{id}/complete` and
  stored as the ring's result row.
* **Inventory**: the endpoint uploads what its package manager reports
  (`POST /api/v1/agent/inventory`, first cycle and then every 24th); the console reads it at
  `/api/v1/inventory`.
* **Scripts** (`/api/v1/scripts`): a body is accepted only when every command it calls is on its
  allow-list and not on the deny-list (`Invoke-*`, `Start-Process`, `New-Object`, ...), with no
  here-strings, sub-expressions, call operator or dot-sourcing. Approval pins the SHA-256 and the
  version; `RunScript` carries both in the signed command and the endpoint fetches exactly that
  body from `/api/v1/agent/scripts/{id}` (approved scripts only) before it runs, with a timeout
  and an output limit. `POST /api/v1/scripts/emergency-disable` disables every script of the
  tenant and cancels runs that were not picked up.

## 11. Compliance evidence (`/api/v1/compliance`)

`POST evidence` builds a bundle from values the product measured (posture reports, last
check-in, applied policy version, patch results, telemetry activity, console MFA, applied
clipboard DLP policy). Thirteen checks per device; each row has a status (`Pass`, `Fail`,
`NotMeasured`), the observed value, when it was measured, its source, a limitation and
informational framework references. The bundle is hashed, chained to the previous bundle of the
tenant and signed (`BECETTI-EVIDENCE-V1`); `GET evidence/{id}/json` exports everything needed to
verify it offline, `GET evidence/{id}/pdf` a PDF, `GET evidence/{id}/verify` re-checks the hash,
the signature and the chain. Schedules run per tenant (`Evidence:IntervalMinutes`, default 15).
The bundle states that it is not a certification.

## 12. Identity: single sign-on and account security

* **OIDC** (`/api/v1/auth/sso`): authorization code with PKCE against the provider configured on
  the server (`Sso:Authority`, `Sso:ClientId`, `Sso:ClientSecret`). The one-time state (nonce,
  verifier, organization, redirect) is stored encrypted for ten minutes and consumed once; the
  ID token's signature, issuer, audience, lifetime and nonce are validated. An organization can
  require SSO and restrict the e-mail domains that may join. Accounts are linked through
  `ExternalIdentity`; `Sso:AutoProvision=true` creates them with `Sso:DefaultRole` (Viewer by
  default).
* **Console accounts** (`/api/v1/auth`): TOTP multi-factor authentication with ten single-use
  recovery codes (`mfa/setup`, `mfa/confirm`, `mfa/disable`), a five-attempt sign-in lockout,
  password reset and e-mail verification through single-use hashed tokens (`Smtp:*`,
  `Public:BaseUrl`). A password reset revokes every existing session.

## 13. Cloud posture (`/api/v1/cloud-connections`)

Read-only checks with fixed provider endpoints; credentials are write-only and encrypted with
the server master key. Findings are `Pass`, `Fail` or `Unknown` and name what was observed.

| Provider | Credential | Checks |
| --- | --- | --- |
| Microsoft 365 | `clientId:clientSecret` | verified domains, security defaults, MFA registration, sign-in audit logs |
| AWS | `accessKeyId:secretAccessKey` (SigV4, `us-east-1`) | root MFA, root access keys, S3 account public access block, IAM user MFA (first 20 users) |
| GitHub | token | organization 2FA, default repository permission, public repository creation, open Dependabot and secret-scanning alerts |

## 14. Data loss prevention (clipboard channel)

The central policy carries `dlpClipboardInspection`, `dlpClipboardAction` (`Audit` or `Block`),
`dlpDetectors` (`CreditCard`, `Iban`, `Secret`), a notice text and process exceptions. On the
endpoint the clipboard guard hands every copied text to the inspector: a match raises a
`dlp.clipboard` telemetry event (detector names, the foreground process, the action, the
length - never the content), shows the tenant's notice and, in `Block` mode, clears the
clipboard. **This is the only DLP channel enforced in this release.** Removable media, cloud
uploads and browser or AI-site destinations are not inspected or blocked.

## 15. Signed plugin catalog and branding

* **Plugins** (`/api/v1/plugins`): immutable versions of YARA rule packs. A version is stored
  only when the server can sign it (`BECETTI-PLUGIN-V1` over plugin id, version, hash and size);
  content must be self-contained (no `include`, limited modules, 512 KiB). Enablement pins one
  version and needs a second administrator (or the owner). The endpoint receives the content at
  `/api/v1/agent/plugins`, verifies the hash and the signature with the key it enrolled with,
  and only then lets the native YARA compiler validate and import it; versions that are no
  longer enabled are removed. `POST /api/v1/plugins/emergency-disable` stops delivery.
* **Branding** (`/api/v1/branding`, `/api/v1/agent/branding`): the logo is an asset stored by
  the server - PNG, JPEG or WebP whose magic bytes match the declared type, at most 256 KiB -
  and is served with `nosniff` and a locked-down CSP. External logo URLs are refused. The
  endpoint applies the organization's name and color to the window title and title bar; the rest
  of the desktop palette is not themed in this release.

## 16. What is verified, and how

* **CI (GitHub Actions, real Windows + real PostgreSQL)** - `build-and-test` compiles the whole
  solution and runs every test; `postgres-migrations` applies the migrations to PostgreSQL 16,
  checks the model against the snapshot, checks the tables and diffs the schema produced by the
  migrations against the schema produced by the model; `package-msix` builds the Store package.
* **API tests** (`ControlPlaneTests`, `OrchestrationTests`) drive the real pipeline: enrollment,
  heartbeat, telemetry, alerts, commands, policies, connectors, API keys, tenant isolation,
  retention; then patch rings (validation, second-person activation, maintenance window,
  attempt limit, signed commands, results), scripts (scanner, approval per version, hash-pinned
  fetch, emergency stop), evidence (chain, signature, exports, tamper detection, schedules),
  cloud posture for Microsoft 365, AWS and GitHub, the OIDC flow with PKCE and ID-token validation, TOTP,
  recovery codes, lockout, password reset, e-mail verification, the DLP policy, the plugin
  catalog and branding. The only things replaced are the outbound HTTP transports (cloud
  providers, identity provider) and the account e-mail sender.
* **Agent tests** (`ControlPlaneAgentTests`) cover signature verification against a reference
  signature produced by an independent implementation, execution rules, policy application, the
  telemetry buffer, the HTTP client, the agent cycle, the script scanner, the DLP detectors,
  the script fetch and hash check, inventory upload, plugin verification and branding validation.
* **Not verified here**: the WinUI desktop app cannot be run in the build environment used to
  write this code, so the `--enroll` command line, the background loop inside the app, the
  branded window chrome and the PowerShell deployment script are compiled (the app) but not
  executed end to end on a real Windows desktop. No external identity provider, cloud tenant,
  SIEM or SMTP server was contacted: those integrations are exercised only against stubs.

## 17. Not implemented yet (planned, see `docs/ENTERPRISE-NEXT-RELEASE.md`)

* Web console user interface (the API it would use is complete and documented in the OpenAPI
  document).
* DLP beyond the clipboard channel; USB encryption with managed recovery keys.
* SCIM provisioning; conditional access through identity-provider APIs; billing, plans and
  licensing; MSP white-label beyond branding and support contacts.
* SOC AI analyst over tenant data; Linux / macOS sensors; certifications, pen test, DPA, SLA
  and status page (documents and audits, not code).
