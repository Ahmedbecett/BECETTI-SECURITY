#!/usr/bin/env bash
# The part of the pipeline that needs no Windows: the Core and API test projects (both net8.0).
# The WinUI 3 app and the MSIX package are not built here; see scripts/ci/Run-CiLocally.ps1.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export DOTNET_NOLOGO=1

for project in \
  tests/Becetti.Security.Core.Tests/Becetti.Security.Core.Tests.csproj \
  tests/Becetti.Security.Api.Tests/Becetti.Security.Api.Tests.csproj; do
  echo "==> $project"
  dotnet test "$project" -c Release
done
