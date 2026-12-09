using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Becetti.Security.Api.Migrations
{
    /// <inheritdoc />
    public partial class AddDeviceHeartbeatStatus : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "StatusJson",
                table: "Devices",
                type: "character varying(4000)",
                maxLength: 4000,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "StatusReportedAt",
                table: "Devices",
                type: "timestamp with time zone",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "StatusJson",
                table: "Devices");

            migrationBuilder.DropColumn(
                name: "StatusReportedAt",
                table: "Devices");
        }
    }
}
