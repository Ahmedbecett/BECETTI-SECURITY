# BECETTI SECURITY — recovered modules (branch audit, 2026-12-10)

Twelve branches on `origin` were never merged into `main`, because they share no
common ancestor with it (`unrelated histories`). Deleting them would have
destroyed the only copy of several complete product modules, so each branch was
archived as a permanent annotated tag before anything was touched:

    git tag -l 'archive/*'          # 12 tags, one per branch
    git branch restore-<name> archive/<name>   # bring any branch back

Nothing was lost. This file records what was recovered, what is active, and what
is deliberately parked.

## Active — restored and part of the product

| Area | What it is | Verified |
|---|---|---|
| `platform/` | Multi-tenant cloud SOC platform (Node/Fastify): enrolment, telemetry ingest, detection engine, MITRE mapping, incident response, RBAC, audit, console UI, DB schema + migrations | `npm test` → **346 tests, 0 failures** |
| `observability/` | Prometheus + Grafana dashboards for the platform | config only |
| `store/art/`, `store/trailer/` | Real Microsoft Store artwork (13 assets) and the store trailer + thumbnail | binary assets |
| `packaging/msi/` | MSI packaging support | scripts |
| `services/control-plane/` | Enterprise ASP.NET Core API (organisations, fleet, policies, patching, identity, DLP, SIEM, evidence, branding) with its own tests, **kept outside the shipping solution** | see its README |
| `.gitlab-ci.yml`, `azure-pipelines.yml`, `.github/workflows/ef-migration.yml` | Alternative CI entry points recovered with the platform | config only |
| `backend/becetti-ai/api/_ratelimit.js`, `_security.js`, `support-ticket.js` + 3 test files | Rate limiting, request hardening and support intake for the AI backend | JS tests included |
| `scripts/build-mgads-host.ps1`, `src/Becetti.Security.MgAdsHost/`, `src/Becetti.Security.App/MgAds/`, `Services/MgAdsService.cs` | MG Ads out-of-process host (.NET Framework 4.7.2 + official SDK) and the WinUI client | source only |
| `src/Becetti.Security.Enroll/` | Device enrolment CLI (.NET) | source only |

## Parked — source restored, compilation staged

These came back with the same audit, but each one was written against an older
Core surface (`IEventLogService`, `IQuarantineService`, `IYaraEngineService`,
`IAppUpdaterService` with different members). They are in the tree, annotated in
the `.csproj` files, and **not compiled**, so the product build cannot break:

* Desktop modules: Autonomous Defence, Support Assistant, Anti-Infostealer,
  Incident Correlation, SOC Analytics, Threat Intel Lookup, Enterprise Lab,
  PowerShell Console, ETW Monitoring, YARA false-positive exclusions,
  Behavioural biometrics, TPM binding, self-healing, threat gossip, incident
  response, syslog export, AMSI scan, process threat watch, unbacked-memory
  hunter, Windows sandbox, support tickets.

The eight recovered WinUI pages sit in `services/staged-app-modules/Views/`
(see its README for why a `<Page Remove>` entry is not enough), the ViewModels
stay in `src/Becetti.Security.App/ViewModels/` excluded from compilation, and the
services/models in `src/Becetti.Security.Core/` are excluded the same way.

To finish one: reconcile its interfaces with today's Core, move its view back
into `Views/`, delete its `<Compile Remove>` lines in the App/Core `.csproj`, and
enable the matching `services.AddSingleton<...>` line in `App.xaml.cs` — in the
same change.

## Why not a merge

Attempting a real merge was measured, not assumed: `main` ×
`arena/1590a9fd-becetti-security` produced **82 conflicting files**, and
`main` × `arena/014054dd-becetti-security` **6**. With unrelated histories every
file appears as add/add, so a merge would have presented the old tree as if it
were an update to the new one. Restoring by area keeps the shipping app intact
and makes each recovered module's status explicit.
