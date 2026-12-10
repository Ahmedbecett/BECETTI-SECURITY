using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

public sealed class CloudServiceTests
{
    private static CloudService CreateCloud(string apiUrl)
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-test-" + Guid.NewGuid());
        var settings = new SettingsService(dir);
        settings.Current.ApiBaseUrl = apiUrl;
        var tokens = new TokenStore(dir);
        return new CloudService(new HttpClient(), settings, tokens);
    }

    [Fact]
    public async Task Health_NotConfigured_ReturnsNotConfigured()
    {
        var cloud = CreateCloud(string.Empty);
        Assert.False(cloud.IsConfigured);

        var result = await cloud.GetHealthAsync();
        Assert.False(result.Success);
        Assert.Equal("NOT_CONFIGURED", result.ErrorCode);
    }

    [Fact]
    public async Task Reputation_InvalidHash_RejectedWithoutNetwork()
    {
        var cloud = CreateCloud("https://api.example.test");
        var result = await cloud.CheckReputationAsync("not-a-hash");
        Assert.False(result.Success);
        Assert.Equal("INVALID_HASH", result.ErrorCode);
    }

    [Fact]
    public async Task Health_UnreachableHost_ReturnsOfflineFailure()
    {
        // Port 9 (discard) on loopback is closed: connection refused, fast failure.
        var cloud = CreateCloud("http://127.0.0.1:9");
        var result = await cloud.GetHealthAsync();
        Assert.False(result.Success);
        Assert.Equal("OFFLINE", result.ErrorCode);
    }

    [Fact]
    public async Task Devices_NotConfigured_ReturnsNotConfigured()
    {
        var cloud = CreateCloud(string.Empty);

        var heartbeat = await cloud.SendDeviceHeartbeatAsync("Test-PC", "Windows", "1.0.0");
        Assert.False(heartbeat.Success);
        Assert.Equal("NOT_CONFIGURED", heartbeat.ErrorCode);

        var list = await cloud.GetDevicesAsync();
        Assert.False(list.Success);
        Assert.Equal("NOT_CONFIGURED", list.ErrorCode);

        var remove = await cloud.RemoveDeviceAsync("some-device-id");
        Assert.False(remove.Success);
        Assert.Equal("NOT_CONFIGURED", remove.ErrorCode);
    }

    [Fact]
    public async Task Devices_ConfiguredButNotSignedIn_ReturnsNotAuthenticated()
    {
        var cloud = CreateCloud("https://api.example.test");

        var heartbeat = await cloud.SendDeviceHeartbeatAsync("Test-PC", "Windows", "1.0.0");
        Assert.False(heartbeat.Success);
        Assert.Equal("NOT_AUTHENTICATED", heartbeat.ErrorCode);

        var list = await cloud.GetDevicesAsync();
        Assert.False(list.Success);
        Assert.Equal("NOT_AUTHENTICATED", list.ErrorCode);

        var remove = await cloud.RemoveDeviceAsync("some-device-id");
        Assert.False(remove.Success);
        Assert.Equal("NOT_AUTHENTICATED", remove.ErrorCode);
    }
}

/// <summary>
/// Workspace switching on the client side.
///
/// The client half of the contract matters because the server rotates the session
/// on switch: if the desktop app keeps the old tokens, the user is silently left
/// holding a session for the previous customer.
/// </summary>
public sealed class WorkspaceClientTests
{
    private static CloudService CreateCloud(string apiUrl)
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-ws-" + Guid.NewGuid());
        Directory.CreateDirectory(dir);
        var settings = new SettingsService(dir);
        settings.Current.ApiBaseUrl = apiUrl;
        return new CloudService(new HttpClient(), settings, new TokenStore(dir));
    }

    [Fact]
    public async Task Getting_workspaces_requires_a_configured_api()
    {
        var cloud = CreateCloud(string.Empty);
        var result = await cloud.GetWorkspacesAsync();

        Assert.False(result.Success);
        Assert.Equal("NOT_CONFIGURED", result.ErrorCode);
    }

    [Fact]
    public async Task Getting_workspaces_requires_being_signed_in()
    {
        var cloud = CreateCloud("https://soc.example.test");
        var result = await cloud.GetWorkspacesAsync();

        Assert.False(result.Success);
        Assert.Equal("NOT_AUTHENTICATED", result.ErrorCode);
    }

    [Fact]
    public async Task Switching_without_a_session_is_refused_before_anything_else()
    {
        // On a fresh instance AccessToken is null, so the authentication check is
        // the first gate and reports "Not signed in." — asserting on the
        // tenant-id message here would encode a validation order the code does
        // not have. What matters is that it fails cleanly without a request.
        var cloud = CreateCloud("https://soc.example.test");
        var result = await cloud.SwitchWorkspaceAsync(string.Empty);

        Assert.False(result.Success);
        Assert.Equal("NOT_AUTHENTICATED", result.ErrorCode);
    }

    [Fact]
    public async Task An_unreachable_platform_fails_cleanly_rather_than_throwing()
    {
        // No server is listening on this port. A dashboard must survive that.
        var cloud = CreateCloud("http://127.0.0.1:1");
        var result = await cloud.GetWorkspacesAsync();

        Assert.False(result.Success);
        Assert.False(string.IsNullOrWhiteSpace(result.Message));
    }

    [Fact]
    public void A_workspace_display_name_shows_the_provider_when_reaching_through_one()
    {
        // Distinguishing "Acme Finance" from "Acme Finance via MSSP HQ" is not
        // cosmetic: the user's rights differ, and in one of the two they are a
        // guest who cannot change anything.
        var direct = new WorkspaceSummary { Name = "Acme Finance", Role = "owner" };
        Assert.Equal("Acme Finance", direct.DisplayName);

        var viaPartner = new WorkspaceSummary { Name = "Acme Finance", Role = "responder", ViaPartner = true, PartnerName = "MSSP HQ" };
        Assert.Equal("Acme Finance — via MSSP HQ", viaPartner.DisplayName);

        // A partner link without a name must not render a dangling suffix.
        var bespoke = new WorkspaceSummary { Name = "Acme Finance", ViaPartner = true };
        Assert.Equal("Acme Finance", bespoke.DisplayName);
    }
}
