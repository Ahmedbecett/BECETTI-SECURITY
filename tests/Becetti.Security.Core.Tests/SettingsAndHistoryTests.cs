using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

public sealed class SettingsAndHistoryTests
{
    [Fact]
    public async Task Settings_RoundTrip()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-test-" + Guid.NewGuid());
        try
        {
            var first = new SettingsService(dir);
            await first.LoadAsync();
            first.Current.ApiBaseUrl = "https://api.example.test";
            first.Current.Language = "ar";
            first.Current.TelemetryOptIn = true;
            first.Current.EnableAnimations = false;
            first.Current.EnableSounds = false;
            await first.SaveAsync();

            var second = new SettingsService(dir);
            await second.LoadAsync();
            Assert.Equal("https://api.example.test", second.Current.ApiBaseUrl);
            Assert.Equal("ar", second.Current.Language);
            Assert.True(second.Current.TelemetryOptIn);
            Assert.False(second.Current.EnableAnimations);
            Assert.False(second.Current.EnableSounds);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task UserSecretStore_UsesDpapiAndNeverWritesPlaintextSettings()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-secret-test-" + Guid.NewGuid());
        try
        {
            var settings = new SettingsService(dir);
            var secrets = new DpapiUserSecretStore(settings);
            Assert.Equal(OperatingSystem.IsWindows(), secrets.ProtectionActive);

            if (!OperatingSystem.IsWindows())
            {
                Assert.Null(await secrets.GetSecretAsync("virustotal"));
                await Assert.ThrowsAsync<PlatformNotSupportedException>(() =>
                    secrets.SaveSecretAsync("virustotal", "secret-test-value"));
                Directory.CreateDirectory(dir);
                await File.WriteAllBytesAsync(Path.Combine(dir, "secrets.dat"), new byte[] { 1, 2, 3 });
                await Assert.ThrowsAsync<PlatformNotSupportedException>(() => secrets.GetSecretAsync("virustotal"));
                return;
            }

            const string apiKey = "VIRUSTOTAL-TEST-KEY-NEVER-STORE-PLAINTEXT";
            await secrets.SaveSecretAsync("virustotal", apiKey);
            var encrypted = await File.ReadAllBytesAsync(Path.Combine(dir, "secrets.dat"));
            Assert.DoesNotContain(apiKey, System.Text.Encoding.UTF8.GetString(encrypted));
            await settings.SaveAsync();
            var settingsJson = await File.ReadAllTextAsync(Path.Combine(dir, "settings.json"));
            Assert.DoesNotContain(apiKey, settingsJson);

            var reloaded = new DpapiUserSecretStore(settings);
            Assert.Equal(apiKey, await reloaded.GetSecretAsync("virustotal"));
            await reloaded.DeleteSecretAsync("virustotal");
            Assert.Null(await secrets.GetSecretAsync("virustotal"));
            Assert.False(File.Exists(Path.Combine(dir, "secrets.dat")));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Settings_Defaults_AnimationsAndSoundsOn()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-test-" + Guid.NewGuid());
        try
        {
            var settings = new SettingsService(dir);
            await settings.LoadAsync();
            Assert.True(settings.Current.EnableAnimations);
            Assert.True(settings.Current.EnableSounds);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Settings_FirstRun_LanguageFollowsSavedPreferenceOnReload()
    {
        // Once a language has been explicitly saved, reloading must respect it exactly
        // (not re-derive it from the OS) regardless of what the test host's culture is.
        var dir = Path.Combine(Path.GetTempPath(), "becetti-test-" + Guid.NewGuid());
        try
        {
            var first = new SettingsService(dir);
            await first.LoadAsync();
            first.Current.Language = "ar";
            await first.SaveAsync();

            var second = new SettingsService(dir);
            await second.LoadAsync();
            Assert.Equal("ar", second.Current.Language);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task EventLog_RecordAndRead_NewestFirst()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-test-" + Guid.NewGuid());
        try
        {
            var log = new EventLogService(dir);
            await log.RecordAsync("scan.completed", "Quick scan done", true);
            await log.RecordAsync("scan.failed", "Full scan failed", false, "exit 1");

            var events = await log.ReadRecentAsync(10);
            Assert.Equal(2, events.Count);
            Assert.Equal("scan.failed", events[0].Type);
            Assert.Equal("scan.completed", events[1].Type);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task EventLog_Empty_ReturnsEmpty()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-test-" + Guid.NewGuid());
        var log = new EventLogService(dir);
        Assert.Empty(await log.ReadRecentAsync());
    }
}
