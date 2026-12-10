using System.Diagnostics;
using System.Runtime.InteropServices;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Enroll;

/// <summary>
/// Enrolls this machine into a BECETTI SECURITY tenant without starting the desktop app.
/// The silent installer runs it as SYSTEM: the credential is written to the machine-wide agent
/// session store, so every user who signs in reports as the same device.
///
/// Exit codes: 0 enrolled, 1 the server refused the enrollment, 2 an unexpected failure,
/// 64 the command line is wrong.
/// </summary>
internal static class Program
{
    private const int Success = 0;
    private const int EnrollmentFailed = 1;
    private const int Unexpected = 2;
    private const int Usage = 64;

    private static async Task<int> Main(string[] args)
    {
        if (args.Length != 3 || !string.Equals(args[0], "enroll", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Usage: Becetti.Security.Enroll enroll <server-url> <enrollment-token>");
            return Usage;
        }

        var directory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "BecettiSecurity");

        try
        {
            Directory.CreateDirectory(directory);
            var deviceId = await ReadOrCreateDeviceIdAsync(directory);
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var client = new ControlPlaneClient(http, new DpapiAgentSessionStore(directory));

            var result = await client.EnrollAsync(new AgentEnrollment
            {
                BaseUrl = args[1],
                EnrollmentToken = args[2],
                DeviceId = deviceId,
                DeviceName = Environment.MachineName,
                Platform = RuntimeInformation.OSDescription,
                AppVersion = typeof(Program).Assembly.GetName().Version?.ToString(4) ?? "1.3.0.0"
            });

            var outcome = result.Success
                ? $"ENROLLED organization={result.Value!.OrganizationName} device={result.Value.DeviceRecordId}"
                : $"FAILED {result.ErrorCode}: {result.Message}";
            await File.AppendAllTextAsync(
                Path.Combine(directory, "enroll.log"),
                $"{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ssZ} {outcome}{Environment.NewLine}");
            Console.WriteLine(outcome);

            if (result.Success)
                LetSignedInUsersUpdateTheCredential(directory);
            return result.Success ? Success : EnrollmentFailed;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("FAILED " + ex.Message);
            return Unexpected;
        }
    }

    /// <summary>One device identifier per machine, kept next to the credential so that re-enrolling is the same device.</summary>
    private static async Task<string> ReadOrCreateDeviceIdAsync(string directory)
    {
        var path = Path.Combine(directory, "device-id.txt");
        if (File.Exists(path))
        {
            var existing = (await File.ReadAllTextAsync(path)).Trim();
            if (existing.Length > 0)
                return existing;
        }

        var deviceId = Guid.NewGuid().ToString("N");
        await File.WriteAllTextAsync(path, deviceId);
        return deviceId;
    }

    /// <summary>
    /// The agent runs as the signed-in user, so that user must be able to replace or forget the
    /// credential this installer wrote as SYSTEM. Every local user can already read (and, with
    /// DPAPI machine scope, decrypt) the file; this adds the right to change it. Best effort: a
    /// failure here does not undo a successful enrollment.
    /// </summary>
    private static void LetSignedInUsersUpdateTheCredential(string directory)
    {
        try
        {
            var start = new ProcessStartInfo("icacls.exe", $"\"{directory}\" /grant *S-1-5-32-545:(OI)(CI)M /T /C /Q")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var process = Process.Start(start);
            process?.WaitForExit(10000);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            // The credential is in place; only its ACL could not be widened.
        }
    }
}
