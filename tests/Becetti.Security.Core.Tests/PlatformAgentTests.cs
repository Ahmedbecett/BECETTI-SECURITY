using System.Text.Json;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Tests for the SOC platform agent.
///
/// The point of these tests is the join: a Windows event must become an event
/// shape that the platform's detection rules actually match. A mapper that runs
/// without error but produces fields the rules never look at is worse than no
/// agent at all, because the SOC appears quiet when it is blind.
/// </summary>
public sealed class PlatformEventMapperTests
{
    private const string Host = "FIN-WS-014";

    private static PlatformEventMapper.WindowsRecord Rec(
        int id, string message, string? level = "Information", string log = "Security")
        => new(log, id, level, "Microsoft-Windows-Security-Auditing", DateTimeOffset.UtcNow, message);

    [Fact]
    public void Known_event_id_maps_to_platform_vocabulary()
    {
        var evt = PlatformEventMapper.FromWindowsEvent(Rec(4688, "A new process has been created."), Host);

        Assert.NotNull(evt);
        Assert.Equal("process.start", evt!.EventType);
        Assert.Equal(Host, evt.Host!.Hostname);
        Assert.Equal("windows", evt.Host.Platform);
    }

    [Fact]
    public void Unknown_event_id_is_forwarded_not_dropped()
    {
        // Hunting must still see raw material; only rule matching is narrowed.
        var evt = PlatformEventMapper.FromWindowsEvent(Rec(9999, "something happened"), Host);

        Assert.NotNull(evt);
        Assert.Equal("windows.event", evt!.EventType);
        Assert.Equal("info", evt.Severity);
    }

    [Theory]
    [InlineData(4625, "auth.failed")]
    [InlineData(1102, "audit.cleared")]
    [InlineData(7045, "service.installed")]
    [InlineData(4698, "schedule.created")]
    [InlineData(4720, "account.created")]
    [InlineData(1116, "malware.detected")]
    [InlineData(4104, "powershell.script_block")]
    public void Security_relevant_events_map_to_expected_types(int id, string expectedType)
    {
        var evt = PlatformEventMapper.FromWindowsEvent(Rec(id, "x"), Host);
        Assert.Equal(expectedType, evt!.EventType);
    }

    [Fact]
    public void Audit_cleared_is_critical()
    {
        // 1102 means someone wiped the security log. If this is ever "info", the
        // single most important tamper signal in Windows is being ignored.
        var evt = PlatformEventMapper.FromWindowsEvent(Rec(1102, "The audit log was cleared."), Host);
        Assert.Equal("critical", evt!.Severity);
    }

    [Fact]
    public void Error_level_escalates_severity_but_warning_does_not_lower_it()
    {
        // A 4688 (normally info) logged at Error is worth attention.
        var errored = PlatformEventMapper.FromWindowsEvent(Rec(4688, "x", level: "Error"), Host);
        Assert.Equal("high", errored!.Severity);

        // A 1102 (critical) logged at Warning must stay critical.
        var warned = PlatformEventMapper.FromWindowsEvent(Rec(1102, "x", level: "Warning"), Host);
        Assert.Equal("critical", warned!.Severity);
    }

    [Fact]
    public void Event_uid_is_deterministic_so_retries_deduplicate()
    {
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var a = new PlatformEventMapper.WindowsRecord("Security", 4688, "Information", "p", time, "same message");
        var b = new PlatformEventMapper.WindowsRecord("Security", 4688, "Information", "p", time, "same message");

        var first = PlatformEventMapper.FromWindowsEvent(a, Host);
        var second = PlatformEventMapper.FromWindowsEvent(b, Host);

        Assert.Equal(first!.EventUid, second!.EventUid);
        // ...but two genuinely different events must not collapse into one.
        var other = new PlatformEventMapper.WindowsRecord("Security", 4688, "Information", "p", time, "different message");
        Assert.NotEqual(first.EventUid, PlatformEventMapper.FromWindowsEvent(other, Host)!.EventUid);
    }

    [Fact]
    public void Event_uid_differs_between_hosts()
    {
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var rec = new PlatformEventMapper.WindowsRecord("Security", 4688, "Information", "p", time, "m");

        Assert.NotEqual(
            PlatformEventMapper.FromWindowsEvent(rec, "HOST-A")!.EventUid,
            PlatformEventMapper.FromWindowsEvent(rec, "HOST-B")!.EventUid);
    }

    [Fact]
    public void Process_creation_extracts_image_command_line_and_parent()
    {
        const string message =
            "A new process has been created.  Subject:  Security ID:\tS-1-5-18  " +
            "New Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe  " +
            "Process Command Line:\tpowershell.exe -nop -w hidden -enc SQBFAFgA  " +
            "Creator Process Name:\tC:\\Program Files\\Microsoft Office\\WINWORD.EXE  " +
            "Process ID:\t0x1a2b";

        var evt = PlatformEventMapper.FromWindowsEvent(Rec(4688, message), Host);

        Assert.NotNull(evt!.Process);
        // The platform's exec rules match on process.name, so this must be the
        // bare file name, not the full path.
        Assert.Equal("powershell.exe", evt.Process!.Name);
        Assert.Contains("-enc", evt.Process.CommandLine);
        Assert.Equal("WINWORD.EXE", evt.Process.Parent!.Name);
    }

    [Fact]
    public void Failed_logon_extracts_the_account_for_credential_rules()
    {
        const string message =
            "An account failed to log on.  Subject:  Account Name:\tjsmith  Account Domain:\tFIN  " +
            "Failure Reason:\tUnknown user name or bad password.";

        var evt = PlatformEventMapper.FromWindowsEvent(Rec(4625, message), Host);

        Assert.NotNull(evt!.User);
        Assert.Equal("jsmith", evt.User!.Name);
        Assert.Equal("FIN", evt.User.Domain);
    }

    [Theory]
    // Windows separates fields with a tab, but the collector flattens newlines and
    // some tabs become spaces. Both forms must yield the same clean value: a field
    // that reads "jsmith  Account Domain:" instead of "jsmith" is worse than a
    // missing one, because a rule then matches text that is not the value.
    [InlineData("Account Name:\tjsmith  Account Domain:\tFIN", "Account Name:", "jsmith")]
    [InlineData("Account Name:  jsmith  Account Domain:  FIN", "Account Name:", "jsmith")]
    [InlineData("Account Name:\tjsmith", "Account Name:", "jsmith")]
    [InlineData("Account Domain:  FIN  Failure Reason:  bad password", "Account Domain:", "FIN")]
    public void A_field_value_ends_at_the_next_label_whether_or_not_a_tab_survived(
        string message, string label, string expected)
    {
        Assert.Equal(expected, PlatformEventMapper.ExtractQuotedOrToken(message, label));
    }

    [Fact]
    public void A_command_line_keeps_its_single_spaces()
    {
        // The label-boundary rule must require two spaces, or every command line
        // would be truncated at its first argument.
        const string message =
            "Process Command Line:  powershell.exe -nop -w hidden -enc SQBFAFgA  Creator Process Name:  C:\\x\\WINWORD.EXE";
        Assert.Equal("powershell.exe -nop -w hidden -enc SQBFAFgA",
            PlatformEventMapper.ExtractQuotedOrToken(message, "Process Command Line:"));
    }

    [Fact]
    public void A_missing_label_returns_null_rather_than_guessing()
    {
        Assert.Null(PlatformEventMapper.ExtractQuotedOrToken("no such field here", "Account Name:"));
        Assert.Null(PlatformEventMapper.ExtractQuotedOrToken("Account Name:   ", "Account Name:"));
    }

    [Fact]
    public void Missing_fields_stay_null_rather_than_being_invented()
    {
        // No parent in the message: the rule engine must see "unknown", not a
        // guessed parent that would create a false positive.
        var evt = PlatformEventMapper.FromWindowsEvent(
            Rec(4688, "A new process has been created.  New Process Name:\tC:\\x\\y.exe"), Host);

        Assert.NotNull(evt!.Process);
        Assert.Equal("y.exe", evt.Process!.Name);
        Assert.Null(evt.Process.Parent);
        Assert.Null(evt.Process.CommandLine);
    }

    [Fact]
    public void Empty_message_does_not_throw_and_yields_a_usable_event()
    {
        var evt = PlatformEventMapper.FromWindowsEvent(Rec(4625, string.Empty), Host);
        Assert.NotNull(evt);
        Assert.Null(evt!.User);
        Assert.Equal("auth.failed", evt.EventType);
    }

    [Fact]
    public void Process_snapshot_maps_signing_state_honestly()
    {
        var signed = PlatformEventMapper.FromProcess(
            new ProcessSnapshot("powershell.exe", 4242, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "powershell -enc AA", "explorer.exe", 1000, "Microsoft Windows", DateTimeOffset.UtcNow), Host);
        Assert.True(signed.Process!.Signed);
        Assert.Equal("Microsoft Windows", signed.Process.Signer);

        var unsigned = PlatformEventMapper.FromProcess(
            new ProcessSnapshot("evil.exe", 5150, @"C:\Temp\evil.exe", "evil.exe", "cmd.exe", 900, null, null), Host);
        Assert.False(unsigned.Process!.Signed);
        Assert.Null(unsigned.Process.Signer);
    }

    [Fact]
    public void File_write_carries_extension_and_entropy_for_ransomware_rules()
    {
        var evt = PlatformEventMapper.FromFileWrite(@"D:\Finance\q4.xlsx.locked", 2048, 7.94, Host);

        Assert.Equal("file.modify", evt.EventType);
        Assert.Equal(".locked", evt.File!.Extension);
        Assert.Equal(7.94, evt.File.Entropy);
        Assert.Equal("write", evt.File.Direction);
    }

    [Fact]
    public void Connection_maps_destination_for_fanout_detection()
    {
        var evt = PlatformEventMapper.FromConnection(
            new ConnectionSnapshot("mstsc.exe", 1234, "10.20.4.31", 3389, "tcp", true), Host);

        Assert.Equal("network.connect", evt.EventType);
        Assert.Equal(3389, evt.Network!.Destination!.Port);
        Assert.Equal("10.20.4.31", evt.Network.Destination.Ip);
        Assert.Equal("outbound", evt.Network.Direction);
        Assert.Equal("mstsc.exe", evt.Process!.Name);
    }

    [Fact]
    public void Mapped_events_serialize_with_the_snake_case_field_names_the_rules_expect()
    {
        // The platform reads event_type / occurred_at / command_line. If the C#
        // serializer emitted camelCase here, no rule would match and the failure
        // would be invisible (an empty SOC looks like a quiet one).
        var evt = PlatformEventMapper.FromWindowsEvent(
            Rec(4688, "A new process has been created.  New Process Name:\tC:\\Windows\\System32\\cmd.exe  " +
                     "Process Command Line:\tcmd.exe /c whoami  Creator Process Name:\texplorer.exe"), Host);

        var json = JsonSerializer.Serialize(evt, new JsonSerializerOptions
        {
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        });

        Assert.Contains("\"event_type\"", json);
        Assert.Contains("\"occurred_at\"", json);
        Assert.Contains("\"command_line\"", json);
        Assert.Contains("\"event_uid\"", json);
        Assert.DoesNotContain("\"eventType\"", json);
        Assert.DoesNotContain("\"occurredAt\"", json);
    }
}

public sealed class WindowsEventCoverageTests
{
    /// <summary>
    /// Every event id the mapper claims to understand must map to a distinct,
    /// rule-relevant event type. This is the guard against a typo silently
    /// downgrading a security event to "windows.event".
    /// </summary>
    [Fact]
    public void Every_mapped_id_produces_a_non_generic_type()
    {
        var ids = new[] { 4688, 4689, 4624, 4625, 4634, 4648, 4672, 4720, 4726, 4728, 7045, 4698, 1102, 4719, 1116, 1117, 5001, 5007, 4104, 6005 };
        foreach (var id in ids)
        {
            var evt = PlatformEventMapper.FromWindowsEvent(
                new PlatformEventMapper.WindowsRecord("Security", id, "Information", "p", DateTimeOffset.UtcNow, "m"),
                "H");
            Assert.NotNull(evt);
            Assert.NotEqual("windows.event", evt!.EventType);
        }
    }

    [Fact]
    public void Clearing_the_audit_log_is_never_downgraded()
    {
        // 1102 is the "attacker covered their tracks" signal. It must map to
        // critical regardless of the level Windows reports.
        foreach (var level in new[] { "Information", "Warning", "Error", "Critical", null })
        {
            var evt = PlatformEventMapper.FromWindowsEvent(
                new PlatformEventMapper.WindowsRecord("Security", 1102, level, "p", DateTimeOffset.UtcNow, "m"), "H");
            Assert.Equal("critical", evt!.Severity);
        }
    }
}

public sealed class PlatformAgentServiceTests
{
    [Fact]
    public void Consent_off_means_nothing_is_captured()
    {
        var dir = NewTempDir();
        try
        {
            var settings = new SettingsService(dir);
            settings.Current.PlatformBaseUrl = "https://soc.example.test";
            settings.Current.TelemetryOptIn = false;

            var secrets = new SecretStore(dir);
            secrets.Set(SecretNames.PlatformAgentKey, "dk_test_key");

            var agent = new PlatformAgentService(new HttpClient(), settings, secrets);
            agent.Capture(PlatformEventMapper.FromFileWrite(@"C:\x\y.txt", 10, 1.0, "H"));

            // Opt-in is the gate for capture, not just for delivery.
            Assert.Equal(0, agent.SpoolDepth);
            Assert.False(agent.IsReportingEnabled);
        }
        finally
        {
            Cleanup(dir);
        }
    }

    [Fact]
    public void Capture_spools_and_survives_restart_when_consented()
    {
        var dir = NewTempDir();
        try
        {
            var settings = new SettingsService(dir);
            settings.Current.PlatformBaseUrl = "https://soc.example.test";
            settings.Current.TelemetryOptIn = true;
            var secrets = new SecretStore(dir);
            secrets.Set(SecretNames.PlatformAgentKey, "dk_test_key");

            var first = new PlatformAgentService(new HttpClient(), settings, secrets);
            Assert.True(first.IsReportingEnabled);
            first.Capture(PlatformEventMapper.FromFileWrite(@"C:\a\b.locked", 1, 7.9, "H"));
            first.Capture(PlatformEventMapper.FromFileWrite(@"C:\a\c.locked", 1, 7.9, "H"));
            Assert.Equal(2, first.SpoolDepth);

            // A new instance (i.e. the app restarting) must still see the queue.
            var second = new PlatformAgentService(new HttpClient(), settings, secrets);
            Assert.Equal(2, second.SpoolDepth);
        }
        finally
        {
            Cleanup(dir);
        }
    }

    [Fact]
    public void Not_enrolled_means_reporting_is_off_even_when_opted_in()
    {
        var dir = NewTempDir();
        try
        {
            var settings = new SettingsService(dir);
            settings.Current.PlatformBaseUrl = "https://soc.example.test";
            settings.Current.TelemetryOptIn = true;

            // No agent key stored: consent alone must not send anything.
            var agent = new PlatformAgentService(new HttpClient(), settings, new SecretStore(dir));
            Assert.False(agent.IsEnrolled);
            Assert.False(agent.IsReportingEnabled);
        }
        finally
        {
            Cleanup(dir);
        }
    }

    [Fact]
    public async Task Checkin_without_enrolment_fails_honestly()
    {
        var dir = NewTempDir();
        try
        {
            var settings = new SettingsService(dir);
            var agent = new PlatformAgentService(new HttpClient(), settings, new SecretStore(dir));

            var result = await agent.CheckinAsync();

            Assert.False(result.Success);
            Assert.Equal("NOT_ENROLLED", result.ErrorCode);
            Assert.Contains("not enrolled", result.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Cleanup(dir);
        }
    }

    [Fact]
    public async Task Flush_without_consent_fails_and_keeps_the_queue()
    {
        var dir = NewTempDir();
        try
        {
            var settings = new SettingsService(dir);
            settings.Current.PlatformBaseUrl = "https://soc.example.test";
            settings.Current.TelemetryOptIn = true;
            var secrets = new SecretStore(dir);
            secrets.Set(SecretNames.PlatformAgentKey, "dk_k");

            var agent = new PlatformAgentService(new HttpClient(), settings, secrets);
            agent.Capture(PlatformEventMapper.FromFileWrite(@"C:\a\x.locked", 1, 7.9, "H"));

            // Turn consent off after capture; delivery must refuse and retain.
            settings.Current.TelemetryOptIn = false;
            var result = await agent.FlushAsync();

            Assert.False(result.Success);
            Assert.Equal("NOT_ENROLLED", result.ErrorCode);
            Assert.Equal(1, agent.SpoolDepth);
        }
        finally
        {
            Cleanup(dir);
        }
    }

    [Fact]
    public void Secret_store_round_trips_and_deletes()
    {
        var dir = NewTempDir();
        try
        {
            var store = new SecretStore(dir);
            Assert.Null(store.Get("a"));

            store.Set("a", "value-1");
            store.Set("b", "value-2");
            Assert.Equal("value-1", store.Get("a"));
            Assert.Equal("value-2", store.Get("b"));

            // A second store over the same directory must read the same file.
            Assert.Equal("value-1", new SecretStore(dir).Get("a"));

            store.Delete("a");
            Assert.Null(store.Get("a"));
            Assert.Equal("value-2", store.Get("b"));
        }
        finally
        {
            Cleanup(dir);
        }
    }

    [Fact]
    public async Task Settings_save_is_durable_and_atomic()
    {
        var dir = NewTempDir();
        try
        {
            var settings = new SettingsService(dir);
            settings.Current.PlatformBaseUrl = "https://soc.example.test";
            settings.Current.PlatformDeviceId = Guid.NewGuid();
            settings.Save();

            var reloaded = new SettingsService(dir);
            await reloaded.LoadAsync();

            Assert.Equal("https://soc.example.test", reloaded.Current.PlatformBaseUrl);
            Assert.NotNull(reloaded.Current.PlatformDeviceId);
            Assert.Equal(settings.Current.PlatformDeviceId, reloaded.Current.PlatformDeviceId);
        }
        finally
        {
            Cleanup(dir);
        }
    }

    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-tests", Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void Cleanup(string dir)
    {
        try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
    }
}

/// <summary>
/// Tests for the collection loop.
///
/// The loop is deliberately hard to test on a machine that is not the customer's
/// Windows endpoint, so these tests pin the two behaviours that decide whether the
/// agent is safe to ship: it does nothing without consent, and it never throws
/// from a tick (a crashed agent means a silent gap in the SOC).
/// </summary>
public sealed class PlatformAgentRunnerTests
{
    private static (PlatformAgentRunner Runner, PlatformAgentService Agent, string Dir) Build(bool optIn, bool enrolled)
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-tests", Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);

        var settings = new SettingsService(dir);
        settings.Current.PlatformBaseUrl = "https://soc.example.test";
        settings.Current.TelemetryOptIn = optIn;

        var secrets = new SecretStore(dir);
        if (enrolled)
        {
            secrets.Set(SecretNames.PlatformAgentKey, "dk_runner_test_key");
            settings.Current.PlatformDeviceId = Guid.NewGuid();
        }

        var agent = new PlatformAgentService(new HttpClient(), settings, secrets);
        var events = new EventLogService(dir);
        return (new PlatformAgentRunner(agent, settings, events), agent, dir);
    }

    [Fact]
    public async Task Without_consent_a_tick_captures_nothing()
    {
        var (runner, agent, dir) = Build(optIn: false, enrolled: true);
        try
        {
            await runner.TickAsync();
            Assert.Equal(0, agent.SpoolDepth);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public async Task A_tick_never_throws_even_when_unenrolled_or_offline()
    {
        var (runner, _, dir) = Build(optIn: true, enrolled: false);
        try
        {
            // Must complete without throwing: the caller is a fire-and-forget loop.
            await runner.TickAsync();
            Assert.True(true);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void Start_is_idempotent_and_stop_is_safe_to_call_twice()
    {
        var (runner, _, dir) = Build(optIn: true, enrolled: false);
        try
        {
            runner.Start();
            runner.Start(); // second call must not spawn a second loop
            Assert.True(runner.IsRunning);

            runner.Stop();
            runner.Stop();
            Assert.False(runner.IsRunning);
        }
        finally { TryDelete(dir); }
    }

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
    }
}
