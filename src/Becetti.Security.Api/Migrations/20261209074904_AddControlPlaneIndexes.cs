using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Becetti.Security.Api.Migrations
{
    /// <inheritdoc />
    public partial class AddControlPlaneIndexes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_PatchResults_RingId_DeviceRecordId",
                table: "PatchResults");

            migrationBuilder.AddColumn<string>(
                name: "MfaRecoveryCodesCipher",
                table: "Users",
                type: "character varying(2048)",
                maxLength: 2048,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "GroupId",
                table: "PatchRings",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Version",
                table: "PatchResults",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "GroupId",
                table: "EnrollmentTokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_TelemetryEvents_Sha256",
                table: "TelemetryEvents",
                column: "Sha256");

            migrationBuilder.CreateIndex(
                name: "IX_PatchRings_GroupId",
                table: "PatchRings",
                column: "GroupId");

            migrationBuilder.CreateIndex(
                name: "IX_PatchResults_RingId_DeviceRecordId_PackageId",
                table: "PatchResults",
                columns: new[] { "RingId", "DeviceRecordId", "PackageId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_EnrollmentTokens_GroupId",
                table: "EnrollmentTokens",
                column: "GroupId");

            migrationBuilder.AddForeignKey(
                name: "FK_EnrollmentTokens_DeviceGroups_GroupId",
                table: "EnrollmentTokens",
                column: "GroupId",
                principalTable: "DeviceGroups",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);

            migrationBuilder.AddForeignKey(
                name: "FK_PatchRings_DeviceGroups_GroupId",
                table: "PatchRings",
                column: "GroupId",
                principalTable: "DeviceGroups",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_EnrollmentTokens_DeviceGroups_GroupId",
                table: "EnrollmentTokens");

            migrationBuilder.DropForeignKey(
                name: "FK_PatchRings_DeviceGroups_GroupId",
                table: "PatchRings");

            migrationBuilder.DropIndex(
                name: "IX_TelemetryEvents_Sha256",
                table: "TelemetryEvents");

            migrationBuilder.DropIndex(
                name: "IX_PatchRings_GroupId",
                table: "PatchRings");

            migrationBuilder.DropIndex(
                name: "IX_PatchResults_RingId_DeviceRecordId_PackageId",
                table: "PatchResults");

            migrationBuilder.DropIndex(
                name: "IX_EnrollmentTokens_GroupId",
                table: "EnrollmentTokens");

            migrationBuilder.DropColumn(
                name: "MfaRecoveryCodesCipher",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "GroupId",
                table: "PatchRings");

            migrationBuilder.DropColumn(
                name: "Version",
                table: "PatchResults");

            migrationBuilder.DropColumn(
                name: "GroupId",
                table: "EnrollmentTokens");

            migrationBuilder.CreateIndex(
                name: "IX_PatchResults_RingId_DeviceRecordId",
                table: "PatchResults",
                columns: new[] { "RingId", "DeviceRecordId" });
        }
    }
}
