# Enterprise release scope and verification

**Version constraint:** keep the product version at `1.3.0.0`. Do not edit `Directory.Build.props`, Store identity/version, or release version as part of this work unless Ahmed explicitly authorizes a version change. CI-only package revisioning is not a product version bump, but must be disclosed for installable test packages.

This document tracks the requested enterprise capabilities against the code that exists today. A feature is not considered complete merely because a page, setting, or local-only prototype exists: it must have an end-to-end implementation, tenant authorization where relevant, error handling, tests, and a successful Windows build/test run. Compliance reports must describe measured controls and must never claim certification or that a company is "fully protected".

## Current baseline (confirmed in repository)

**Implementation status for the current branch:** Phase 1 has now begun. The API contains tenant, membership, role, tenant-branding, hierarchical-parent, device-scope, and tenant-audit models/endpoints plus a PostgreSQL migration that backfills existing users and devices into individual owner tenants. Integration tests cover tenant creation, cross-tenant denial, viewer permissions, and branding validation. This is not yet declared complete until a .NET CI build, database migration job, and integration test run pass; invitations, remote commands/isolation, and a cloud MSP console remain unimplemented.

| Capability | Current implementation | Enterprise gap |
|---|---|---|
| Devices / fleet | Authenticated per-user device heartbeat, list, and remove API | No organizations, MSP parent/customer hierarchy, tenant RBAC, organization-wide fleet, enrollment policy, or remote command channel |
| Host isolation | Local Windows network kill switch exists | No server-authorized remote isolation/recovery workflow or auditable fleet command queue |
| Branding | Desktop UI branding is static | No tenant-managed logo/name/color themes or cloud-console branding |
| DLP | Local USB protection and file vault features exist | No cross-channel content policy for removable media, cloud uploads, browser/AI paste, or managed key escrow; no automatic encryption workflow for copied media |
| Compliance | Local Windows compliance audit and HTML/JSON exports exist | Not a centrally collected fleet report; no PDF evidence workflow or verified ISO/SOC 2/GDPR certification claim |
| Deployment | MSIX build/release workflow exists | No MSI/GPO/Intune enrollment package or organization bootstrap provisioning |
| SIEM | Local Windows event collection/correlation and user-configured alert webhook exist | No tenant-scoped CEF/Syslog/JSON connector management, delivery queue/retry, or Teams/Slack administration |
| Patching | Local Winget audit and package upgrade exist | No central inventory, approval rings, fleet rollout, maintenance windows, or rollback reporting |
| Identity | Local account/auth and Windows Hello-related protections exist | No Entra ID SSO, device posture signal integration, or conditional-access enforcement |
| Cloud posture | Some local cloud-security features exist | No authenticated tenant connectors for Microsoft 365/AWS/GitHub posture checks or managed secret rotation |
| Scripts/plugins | Local Sigma/YARA rule workflows and local SOAR playbooks exist | No signed and reviewed plugin catalog or tenant-scoped remote script execution/approval/audit |

## Implementation sequence and acceptance gates

1. **MSP control plane foundation:** tenant/customer records, tenant membership and least-privilege roles, invitation/enrollment lifecycle, tenant-scoped device queries, immutable audit events, and database migration/backfill. Prove cross-tenant reads and writes are denied in integration tests before any remote fleet actions are exposed.
2. **Fleet command channel and deployment:** signed, expiring, idempotent commands; explicit operator authorization; endpoint acknowledgment and recovery path; device enrollment packaging for Intune/GPO. Test isolation and recovery on managed test VMs; no silent destructive action by default.
3. **SIEM connectors and alerts:** normalized event schema, CEF/JSON/Syslog exporters, HTTPS webhook delivery with SSRF restrictions, retries/dead-letter observability, and tenant-owned connector secrets held server-side only. Test serialization, auth, retries, timeouts, and secret redaction.
4. **Patch orchestration:** central inventory and updates using vendor/package-manager metadata, staged rollout rings, approval/maintenance controls, result reporting, and safe failure/retry behavior. Test with disposable Windows VMs and pinned package IDs; never accept arbitrary shell input as a package command.
5. **Identity and cloud posture:** Entra OIDC/SAML integration with tenant-specific issuer/audience validation; conditional access via supported identity-provider APIs; read-only cloud posture integrations first, with least-privilege scopes and no credentials in source or MSIX. Validate each provider in a dedicated test tenant.
6. **DLP and insider-risk controls:** policy-based device/browser signals, transparent policy notice, auditable exceptions, and reversible enforcement. USB encryption requires managed recovery keys and documented data-recovery tests before rollout. Do not claim coverage of arbitrary browsers or AI sites without verified enforcement points.
7. **Compliance evidence:** map each report row to an observed control, timestamp, device, evidence source, and limitation. Export signed PDF/JSON bundles; distinguish "control checked" from "certified" and keep auditor-ready provenance. Test report integrity and redaction.
8. **Branding and extensibility:** tenant-scoped themes with strict asset validation and isolation; signed/versioned plugin catalog and role-gated scripts with approvals, allow-lists, timeouts, output limits, audit logs, and emergency disable. Do not execute unsigned customer scripts across a fleet.

## Verification policy

- Keep secrets in deployment-managed environment/secret stores; never commit credentials or package them in `.msix`.
- Do not invent successful deliveries, device states, cloud findings, compliance status, or test outcomes.
- For device control, patching, DLP, and scripts, test both authorized and unauthorized requests, timeout/retry paths, auditing, tenant isolation, and recovery.
- Report local and CI checks separately. A successful build is not proof that an external identity/cloud/SIEM integration is configured or operational.
- Preserve the current product version unless explicitly instructed otherwise.
