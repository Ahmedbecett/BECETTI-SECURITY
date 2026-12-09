using System;
using Becetti.Security.Api.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Becetti.Security.Api.Migrations;

[DbContext(typeof(AppDbContext))]
[Migration("20261208000000_AddOrganizations")]
public sealed partial class AddOrganizations : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "Organizations",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                CreatedByUserId = table.Column<Guid>(type: "uuid", nullable: false),
                ParentOrganizationId = table.Column<Guid>(type: "uuid", nullable: true),
                CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                BrandName = table.Column<string>(type: "text", nullable: true),
                LogoUrl = table.Column<string>(type: "text", nullable: true),
                PrimaryColor = table.Column<string>(type: "text", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Organizations", x => x.Id);
                table.ForeignKey(
                    name: "FK_Organizations_Organizations_ParentOrganizationId",
                    column: x => x.ParentOrganizationId,
                    principalTable: "Organizations",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
                table.ForeignKey(
                    name: "FK_Organizations_Users_CreatedByUserId",
                    column: x => x.CreatedByUserId,
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
            });

        migrationBuilder.CreateTable(
            name: "OrganizationMemberships",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                UserId = table.Column<Guid>(type: "uuid", nullable: false),
                // character varying(16) from the start, exactly as the model declares it. The
                // column used to be created as "text" and narrowed later, which left the
                // CK_OrganizationMemberships_Role expression parsed against text (its literals
                // stay typed text after the ALTER), so the schema produced by the migrations
                // differed from the schema the model produces.
                Role = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                AddedByUserId = table.Column<Guid>(type: "uuid", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_OrganizationMemberships", x => x.Id);
                table.CheckConstraint("CK_OrganizationMemberships_Role", "\"Role\" IN ('Owner', 'Admin', 'Analyst', 'Viewer')");
                table.ForeignKey(
                    name: "FK_OrganizationMemberships_Organizations_OrganizationId",
                    column: x => x.OrganizationId,
                    principalTable: "Organizations",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_OrganizationMemberships_Users_AddedByUserId",
                    column: x => x.AddedByUserId,
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
                table.ForeignKey(
                    name: "FK_OrganizationMemberships_Users_UserId",
                    column: x => x.UserId,
                    principalTable: "Users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        // Backfill every existing user into a personal tenant. Using the existing user UUID
        // keeps the migration deterministic and avoids requiring database UUID extensions.
        migrationBuilder.Sql("""
            INSERT INTO "Organizations" ("Id", "Name", "CreatedByUserId", "CreatedAt")
            SELECT "Id", 'My organization', "Id", "CreatedAt" FROM "Users";
            """);
        migrationBuilder.Sql("""
            INSERT INTO "OrganizationMemberships" ("Id", "OrganizationId", "UserId", "Role", "CreatedAt", "AddedByUserId")
            SELECT "Id", "Id", "Id", 'Owner', "CreatedAt", "Id" FROM "Users";
            """);

        migrationBuilder.AddColumn<Guid>(
            name: "OrganizationId", table: "Devices", type: "uuid", nullable: true);
        // Every raw statement must end with its own semicolon: EF writes MigrationBuilder.Sql
        // text verbatim into `dotnet ef migrations script` output, and a missing terminator makes
        // the statement run into the next one (psql: "syntax error at or near ALTER").
        migrationBuilder.Sql("UPDATE \"Devices\" SET \"OrganizationId\" = \"UserId\";");
        migrationBuilder.AlterColumn<Guid>(
            name: "OrganizationId", table: "Devices", type: "uuid", nullable: false,
            oldClrType: typeof(Guid), oldType: "uuid", oldNullable: true);

        migrationBuilder.DropIndex(name: "IX_Devices_UserId_DeviceId", table: "Devices");
        migrationBuilder.CreateIndex("IX_Devices_OrganizationId_DeviceId", "Devices", new[] { "OrganizationId", "DeviceId" }, unique: true);
        migrationBuilder.CreateIndex("IX_Devices_UserId", "Devices", "UserId");
        migrationBuilder.CreateIndex("IX_OrganizationMemberships_OrganizationId_UserId", "OrganizationMemberships", new[] { "OrganizationId", "UserId" }, unique: true);
        migrationBuilder.CreateIndex("IX_OrganizationMemberships_AddedByUserId", "OrganizationMemberships", "AddedByUserId");
        migrationBuilder.CreateIndex("IX_OrganizationMemberships_UserId", "OrganizationMemberships", "UserId");
        migrationBuilder.CreateIndex("IX_Organizations_CreatedByUserId", "Organizations", "CreatedByUserId");
        migrationBuilder.CreateIndex("IX_Organizations_ParentOrganizationId", "Organizations", "ParentOrganizationId");

        // MigrationBuilder.AddForeignKey's fifth positional parameter is `schema`, not
        // `principalColumn` (the principal column is an optional named parameter since the
        // overload became (name, table, column, principalTable, schema, onDelete,
        // principalColumn, principalSchema)). Passing "Id" positionally therefore produced
        //   ALTER TABLE "Id"."Devices" ... REFERENCES "Organizations" ON DELETE CASCADE
        // which fails on real PostgreSQL with `3F000: schema "Id" does not exist`, and it
        // also dropped the principal column from the REFERENCES clause. Always pass the
        // principal column by name.
        migrationBuilder.AddForeignKey("FK_Devices_Organizations_OrganizationId", "Devices", "OrganizationId", "Organizations", principalColumn: "Id", onDelete: ReferentialAction.Cascade);
        migrationBuilder.AddColumn<Guid>(name: "OrganizationId", table: "AuditLogs", type: "uuid", nullable: true);
        migrationBuilder.CreateIndex("IX_AuditLogs_OrganizationId_Timestamp", "AuditLogs", new[] { "OrganizationId", "Timestamp" });
        migrationBuilder.AddForeignKey("FK_AuditLogs_Organizations_OrganizationId", "AuditLogs", "OrganizationId", "Organizations", principalColumn: "Id", onDelete: ReferentialAction.SetNull);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey("FK_AuditLogs_Organizations_OrganizationId", "AuditLogs");
        migrationBuilder.DropIndex("IX_AuditLogs_OrganizationId_Timestamp", "AuditLogs");
        migrationBuilder.DropColumn("OrganizationId", "AuditLogs");
        migrationBuilder.DropForeignKey("FK_Devices_Organizations_OrganizationId", "Devices");
        migrationBuilder.DropIndex("IX_Devices_OrganizationId_DeviceId", "Devices");
        migrationBuilder.DropIndex("IX_Devices_UserId", "Devices");
        migrationBuilder.DropColumn("OrganizationId", "Devices");
        migrationBuilder.DropTable("OrganizationMemberships");
        migrationBuilder.DropTable("Organizations");
        migrationBuilder.CreateIndex("IX_Devices_UserId_DeviceId", "Devices", new[] { "UserId", "DeviceId" }, unique: true);
    }
}
