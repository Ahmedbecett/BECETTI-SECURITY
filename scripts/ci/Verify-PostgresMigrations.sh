#!/usr/bin/env bash
# Applies the EF Core migrations to a real PostgreSQL server and checks that the model and the
# migrations are in sync (the postgres-migrations job of .github/workflows/ci.yml, without the
# schema dump comparison).
#
#   ConnectionStrings__Postgres  connection string of a reachable server (required)
#   PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE  used by the optional table check when psql exists
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export DOTNET_NOLOGO=1
export PATH="$PATH:$HOME/.dotnet/tools"

project="src/Becetti.Security.Api/Becetti.Security.Api.csproj"
connection="${ConnectionStrings__Postgres:?ConnectionStrings__Postgres is not set}"

dotnet restore "$project"
if ! dotnet tool install --global dotnet-ef --version '8.*'; then
  dotnet tool update --global dotnet-ef --version '8.*'
fi

dotnet ef database update --project "$project" --connection "$connection"
dotnet ef migrations has-pending-model-changes --project "$project"

if command -v psql >/dev/null 2>&1 && [ -n "${PGHOST:-}" ]; then
  tables="$(psql -At -c "select tablename from pg_tables where schemaname = 'public'")"
  for t in Users RefreshTokens ReputationEntries ReleaseVersions AuditLogs Devices Organizations \
           OrganizationMemberships EnrollmentTokens DeviceCredentials DevicePostures TelemetryEvents Alerts \
           DevicePolicies DevicePolicyAssignments DeviceGroups DeviceGroupMembers RemoteCommands ApiKeys \
           UserTokens ExternalIdentities OrganizationInvitations MaintenanceWindows AutomationRules \
           OutboundConnectors ConnectorDeliveries ComplianceEvidence PatchRings PatchResults Subscriptions \
           LicenseKeys BillingEvents ThreatIndicators AiAnalyses; do
    echo "$tables" | grep -qx "$t" || { echo "Expected table $t was not created by the migrations." >&2; exit 1; }
  done
  echo "All expected tables exist in the real PostgreSQL database."
fi

echo "Migrations applied; the EF Core model matches the migrations snapshot."
