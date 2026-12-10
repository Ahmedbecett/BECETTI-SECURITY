# Control plane (cloud API) — restored, not part of the shipping solution

This directory is the **enterprise control plane**: a multi-tenant ASP.NET Core
API (organisations, fleet commands, policies, patching, identity, DLP, SIEM
forwarding, evidence, branding) recovered during the 2026-12-10 branch audit from
`archive/014054dd-becetti-security` (branch `arena/014054dd-becetti-security`).

It is deliberately **not** referenced by `Becetti.Security.sln` and not part of
the desktop package. Why:

* It targets a different deployment surface (a PostgreSQL-backed web service),
  not the WinUI client that ships as the MSIX.
* It was written against its own `AppDbContext`/migration lineage; merging it
  into `src/Becetti.Security.Api` — the small service the desktop app talks to —
  would replace that service's schema rather than extend it.
* No `dotnet` toolchain is available where this restore ran, so "it compiles"
  cannot be claimed here. Treat it as source to be built and reconciled
  deliberately, exactly like the staged desktop modules listed in
  `src/Becetti.Security.Core/Becetti.Security.Core.csproj`.

Build it on its own when you pick it up:

    dotnet build services/control-plane/api/Becetti.Security.Api.csproj
    dotnet test  services/control-plane/api-tests/Becetti.Security.Api.Tests.csproj

Its tests were part of the same branch and are copied verbatim under `api-tests/`.
