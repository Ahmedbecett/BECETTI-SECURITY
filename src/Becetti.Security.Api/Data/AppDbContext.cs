using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Becetti.Security.Api.Data;

/// <summary>PostgreSQL database context. Schema is managed by EF Core migrations.</summary>
public sealed class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<User> Users => Set<User>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<ReputationEntry> ReputationEntries => Set<ReputationEntry>();
    public DbSet<ReleaseVersion> ReleaseVersions => Set<ReleaseVersion>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<Device> Devices => Set<Device>();
    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<OrganizationMembership> OrganizationMemberships => Set<OrganizationMembership>();

    // Control plane (enterprise / MSP edition).
    public DbSet<EnrollmentToken> EnrollmentTokens => Set<EnrollmentToken>();
    public DbSet<DeviceCredential> DeviceCredentials => Set<DeviceCredential>();
    public DbSet<DevicePosture> DevicePostures => Set<DevicePosture>();
    public DbSet<TelemetryEvent> TelemetryEvents => Set<TelemetryEvent>();
    public DbSet<Alert> Alerts => Set<Alert>();
    public DbSet<DevicePolicy> DevicePolicies => Set<DevicePolicy>();
    public DbSet<DevicePolicyAssignment> DevicePolicyAssignments => Set<DevicePolicyAssignment>();
    public DbSet<DeviceGroup> DeviceGroups => Set<DeviceGroup>();
    public DbSet<DeviceGroupMember> DeviceGroupMembers => Set<DeviceGroupMember>();
    public DbSet<OrganizationInvitation> OrganizationInvitations => Set<OrganizationInvitation>();
    public DbSet<MaintenanceWindow> MaintenanceWindows => Set<MaintenanceWindow>();
    public DbSet<AutomationRule> AutomationRules => Set<AutomationRule>();
    public DbSet<BillingEvent> BillingEvents => Set<BillingEvent>();
    public DbSet<RemoteCommand> RemoteCommands => Set<RemoteCommand>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<UserToken> UserTokens => Set<UserToken>();
    public DbSet<AlertComment> AlertComments => Set<AlertComment>();
    public DbSet<EvidenceSchedule> EvidenceSchedules => Set<EvidenceSchedule>();
    public DbSet<ExternalIdentity> ExternalIdentities => Set<ExternalIdentity>();
    public DbSet<OutboundConnector> OutboundConnectors => Set<OutboundConnector>();
    public DbSet<ConnectorDelivery> ConnectorDeliveries => Set<ConnectorDelivery>();
    public DbSet<ComplianceEvidence> ComplianceEvidence => Set<ComplianceEvidence>();
    public DbSet<PatchRing> PatchRings => Set<PatchRing>();
    public DbSet<PatchResult> PatchResults => Set<PatchResult>();
    public DbSet<Subscription> Subscriptions => Set<Subscription>();
    public DbSet<LicenseKey> LicenseKeys => Set<LicenseKey>();
    public DbSet<ThreatIndicator> ThreatIndicators => Set<ThreatIndicator>();
    public DbSet<AiAnalysis> AiAnalyses => Set<AiAnalysis>();
    public DbSet<DeviceInventory> DeviceInventories => Set<DeviceInventory>();
    public DbSet<ManagedScript> ManagedScripts => Set<ManagedScript>();
    public DbSet<CloudConnection> CloudConnections => Set<CloudConnection>();
    public DbSet<Plugin> Plugins => Set<Plugin>();
    public DbSet<PluginVersion> PluginVersions => Set<PluginVersion>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>(entity =>
        {
            entity.HasIndex(e => e.Email).IsUnique();
            // Columns that were added to the pre-existing Users table carry a database
            // default so the migration can backfill existing rows. The model declares the
            // same defaults, which keeps `dotnet ef dbcontext script` (model) and
            // `dotnet ef migrations script` (migrations) producing one identical schema —
            // the postgres-migrations CI job diffs the two and fails on any drift.
            entity.Property(e => e.EmailVerified).HasDefaultValue(false);
            entity.Property(e => e.MfaEnabled).HasDefaultValue(false);
            entity.Property(e => e.FailedLoginAttempts).HasDefaultValue(0);
        });

        modelBuilder.Entity<RefreshToken>(entity =>
        {
            entity.HasIndex(e => e.TokenHash).IsUnique();
            entity.HasOne(e => e.User)
                .WithMany(u => u.RefreshTokens)
                .HasForeignKey(e => e.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ReputationEntry>(entity =>
        {
            entity.HasIndex(e => e.Sha256).IsUnique();
        });

        modelBuilder.Entity<ReleaseVersion>(entity =>
        {
            entity.HasIndex(e => new { e.Channel, e.Version }).IsUnique();
        });

        modelBuilder.Entity<AuditLog>(entity =>
        {
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => new { e.OrganizationId, e.Timestamp });
            entity.HasOne(e => e.Organization)
                .WithMany(o => o.AuditLogs)
                .HasForeignKey(e => e.OrganizationId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<Organization>(entity =>
        {
            entity.HasIndex(e => e.ParentOrganizationId);
            entity.Property(e => e.RetentionDays).HasDefaultValue(90);
            entity.Property(e => e.ThreatSharingOptIn).HasDefaultValue(false);
            entity.Property(e => e.SsoRequired).HasDefaultValue(false);
            entity.HasOne(e => e.CreatedBy)
                .WithMany()
                .HasForeignKey(e => e.CreatedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(e => e.ParentOrganization)
                .WithMany()
                .HasForeignKey(e => e.ParentOrganizationId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<OrganizationMembership>(entity =>
        {
            entity.ToTable(table => table.HasCheckConstraint(
                "CK_OrganizationMemberships_Role", "\"Role\" IN ('Owner', 'Admin', 'Analyst', 'Viewer')"));
            entity.HasIndex(e => new { e.OrganizationId, e.UserId }).IsUnique();
            entity.HasIndex(e => e.UserId);
            entity.HasOne(e => e.Organization)
                .WithMany(o => o.Memberships)
                .HasForeignKey(e => e.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.User)
                .WithMany(u => u.OrganizationMemberships)
                .HasForeignKey(e => e.UserId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.AddedBy)
                .WithMany()
                .HasForeignKey(e => e.AddedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<Device>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.DeviceId }).IsUnique();
            entity.HasIndex(e => e.UserId);
            entity.Property(e => e.Enrolled).HasDefaultValue(false);
            entity.Property(e => e.Isolated).HasDefaultValue(false);
            entity.HasOne(e => e.User)
                .WithMany(u => u.Devices)
                .HasForeignKey(e => e.UserId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Organization)
                .WithMany(o => o.Devices)
                .HasForeignKey(e => e.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // ---------------- Control plane (enterprise / MSP edition) ----------------
        // Relationships are configured without navigation properties: every tenant-owned row
        // points at Organization (cascade) and, when device-scoped, at Devices (cascade).
        // User references are nullable and use SET NULL so accounts can be erased (GDPR)
        // without deleting security records.
        modelBuilder.Entity<EnrollmentToken>(entity =>
        {
            entity.HasIndex(e => e.TokenHash).IsUnique();
            entity.HasIndex(e => e.OrganizationId);
            entity.HasIndex(e => e.GroupId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<DeviceGroup>().WithMany().HasForeignKey(e => e.GroupId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<DeviceCredential>(entity =>
        {
            entity.HasIndex(e => e.TokenHash).IsUnique();
            entity.HasIndex(e => e.DeviceRecordId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<DevicePosture>(entity =>
        {
            entity.HasIndex(e => e.DeviceRecordId).IsUnique();
            entity.HasIndex(e => new { e.OrganizationId, e.ReportedAt });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<TelemetryEvent>(entity =>
        {
            // DedupeKey is nullable; SQL treats NULLs as distinct, so only keyed events are deduplicated.
            entity.HasIndex(e => new { e.OrganizationId, e.DeviceRecordId, e.DedupeKey }).IsUnique();
            entity.HasIndex(e => new { e.OrganizationId, e.OccurredAt });
            entity.HasIndex(e => e.DeviceRecordId);
            // Threat Cloud counts the distinct tenants that reported a hash.
            entity.HasIndex(e => e.Sha256);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<Alert>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Status, e.CreatedAt });
            entity.HasIndex(e => e.DeviceRecordId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<TelemetryEvent>().WithMany().HasForeignKey(e => e.TelemetryEventId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.AssigneeUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.AcknowledgedByUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.ResolvedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<DevicePolicy>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Name }).IsUnique();
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<DevicePolicyAssignment>(entity =>
        {
            // Exactly one target per row, and at most one assignment per target.
            entity.HasIndex(e => e.DeviceRecordId).IsUnique().HasFilter("\"DeviceRecordId\" IS NOT NULL");
            entity.HasIndex(e => e.GroupId).IsUnique().HasFilter("\"GroupId\" IS NOT NULL");
            entity.HasIndex(e => e.PolicyId);
            entity.ToTable(t => t.HasCheckConstraint(
                "CK_DevicePolicyAssignments_Target",
                "(\"DeviceRecordId\" IS NOT NULL) <> (\"GroupId\" IS NOT NULL)"));
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<DeviceGroup>().WithMany().HasForeignKey(e => e.GroupId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<DevicePolicy>().WithMany().HasForeignKey(e => e.PolicyId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.AssignedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<DeviceGroup>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Name }).IsUnique();
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<DeviceGroupMember>(entity =>
        {
            entity.HasIndex(e => new { e.GroupId, e.DeviceRecordId }).IsUnique();
            entity.HasIndex(e => e.DeviceRecordId);
            entity.HasOne<DeviceGroup>().WithMany().HasForeignKey(e => e.GroupId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<OrganizationInvitation>(entity =>
        {
            entity.HasIndex(e => e.TokenHash).IsUnique();
            entity.HasIndex(e => new { e.OrganizationId, e.Email });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.InvitedByUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.AcceptedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<MaintenanceWindow>(entity =>
        {
            entity.HasIndex(e => e.OrganizationId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AutomationRule>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Enabled });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<BillingEvent>(entity =>
        {
            entity.HasIndex(e => new { e.Provider, e.ExternalId }).IsUnique();
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<RemoteCommand>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.IdempotencyKey }).IsUnique();
            entity.HasIndex(e => new { e.DeviceRecordId, e.Status });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<ApiKey>(entity =>
        {
            entity.HasIndex(e => e.KeyHash).IsUnique();
            entity.HasIndex(e => e.OrganizationId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<UserToken>(entity =>
        {
            entity.HasIndex(e => e.TokenHash).IsUnique();
            entity.HasIndex(e => e.UserId);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AlertComment>(entity =>
        {
            entity.HasIndex(e => new { e.AlertId, e.CreatedAt });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Alert>().WithMany().HasForeignKey(e => e.AlertId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<EvidenceSchedule>(entity =>
        {
            entity.HasIndex(e => new { e.Enabled, e.NextRunAt });
            entity.HasIndex(e => e.OrganizationId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<ExternalIdentity>(entity =>
        {
            entity.HasIndex(e => new { e.Provider, e.Subject }).IsUnique();
            entity.HasIndex(e => e.UserId);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<OutboundConnector>(entity =>
        {
            entity.HasIndex(e => e.OrganizationId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ConnectorDelivery>(entity =>
        {
            entity.HasIndex(e => new { e.Status, e.NextAttemptAt });
            entity.HasIndex(e => e.ConnectorId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<OutboundConnector>().WithMany().HasForeignKey(e => e.ConnectorId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Alert>().WithMany().HasForeignKey(e => e.AlertId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<ComplianceEvidence>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.GeneratedAt });
            entity.HasIndex(e => e.DeviceRecordId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<DeviceInventory>(entity =>
        {
            entity.HasIndex(e => e.DeviceRecordId).IsUnique();
            entity.HasIndex(e => e.OrganizationId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ManagedScript>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Name }).IsUnique();
            entity.HasIndex(e => new { e.OrganizationId, e.Status });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.ApprovedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<CloudConnection>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Provider });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<Plugin>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.Name }).IsUnique();
            entity.HasOne(e => e.Organization)
                .WithMany()
                .HasForeignKey(e => e.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.EnabledVersion)
                .WithMany()
                .HasForeignKey(e => e.EnabledVersionId)
                .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.EnabledByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<PluginVersion>(entity =>
        {
            entity.HasIndex(e => new { e.PluginId, e.Version }).IsUnique();
            entity.HasOne(e => e.Plugin)
                .WithMany(p => p.Versions)
                .HasForeignKey(e => e.PluginId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.PublishedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<PatchRing>(entity =>
        {
            entity.HasIndex(e => e.OrganizationId);
            entity.HasIndex(e => e.GroupId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<MaintenanceWindow>().WithMany().HasForeignKey(e => e.MaintenanceWindowId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<DeviceGroup>().WithMany().HasForeignKey(e => e.GroupId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<PatchResult>(entity =>
        {
            // One result per device per package per ring; re-reports update the same row.
            entity.HasIndex(e => new { e.RingId, e.DeviceRecordId, e.PackageId }).IsUnique();
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<PatchRing>().WithMany().HasForeignKey(e => e.RingId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Device>().WithMany().HasForeignKey(e => e.DeviceRecordId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<Subscription>(entity =>
        {
            entity.HasIndex(e => e.OrganizationId).IsUnique();
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<LicenseKey>(entity =>
        {
            entity.HasIndex(e => e.KeyHash).IsUnique();
            entity.HasIndex(e => e.OrganizationId);
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ThreatIndicator>(entity =>
        {
            entity.HasIndex(e => new { e.Type, e.Value }).IsUnique();
        });

        modelBuilder.Entity<AiAnalysis>(entity =>
        {
            entity.HasIndex(e => new { e.OrganizationId, e.CreatedAt });
            entity.HasOne<Organization>().WithMany().HasForeignKey(e => e.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Alert>().WithMany().HasForeignKey(e => e.AlertId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne<User>().WithMany().HasForeignKey(e => e.CreatedByUserId).OnDelete(DeleteBehavior.SetNull);
        });

        // SQLite (used only by the integration test host, never in production) has no
        // native DateTimeOffset comparison/ordering support: "SQLite cannot order by
        // expressions of type 'DateTimeOffset'" (NotSupportedException) hits every
        // OrderBy(... .PublishedAt/Timestamp/etc.) query at runtime even though the model
        // and migrations are correct. PostgreSQL has no such limitation, so this conversion
        // is applied only when the active provider actually is Sqlite.
        if (Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite")
        {
            var converter = new DateTimeOffsetToBinaryConverter();
            foreach (var entityType in modelBuilder.Model.GetEntityTypes())
            {
                foreach (var property in entityType.ClrType.GetProperties())
                {
                    if (property.PropertyType == typeof(DateTimeOffset) || property.PropertyType == typeof(DateTimeOffset?))
                    {
                        modelBuilder.Entity(entityType.Name).Property(property.Name).HasConversion(converter);
                    }
                }
            }
        }
    }
}
