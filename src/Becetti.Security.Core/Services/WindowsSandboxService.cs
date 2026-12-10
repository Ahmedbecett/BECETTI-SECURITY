using System.Diagnostics;
using System.Text;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IWindowsSandboxService
{
    bool IsSupportedPlatform();
    Task<OperationResult<bool>> IsSandboxAvailableAsync(CancellationToken ct = default);
    Task<OperationResult<SandboxLaunchResult>> LaunchSampleAsync(SandboxLaunchRequest request, CancellationToken ct = default);
}

/// <summary>
/// Windows Sandbox Detonator: generates a real .wsb configuration and launches
/// Windows Sandbox to open a suspicious file/URL target in an isolated disposable VM.
/// No simulation: checks for WindowsSandbox.exe / feature presence and launches the real host.
/// </summary>
public sealed class WindowsSandboxService : IWindowsSandboxService
{
    public bool IsSupportedPlatform() => OperatingSystem.IsWindows();

    public async Task<OperationResult<bool>> IsSandboxAvailableAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult<bool>.Ok(false, "Windows Sandbox is only available on Windows.");

        return await Task.Run(() =>
        {
            try
            {
                var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                var exe = Path.Combine(sys, "WindowsSandbox.exe");
                if (File.Exists(exe))
                    return OperationResult<bool>.Ok(true, "Windows Sandbox is installed (WindowsSandbox.exe found).");

                // Also check the optional feature state via DISM/PowerShell is expensive; keep it fast.
                var where = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsSandbox.exe");
                if (File.Exists(where))
                    return OperationResult<bool>.Ok(true, "Windows Sandbox is installed.");

                return OperationResult<bool>.Ok(false,
                    "Windows Sandbox is not available. Enable 'Windows Sandbox' in Windows Features (requires Windows 10/11 Pro/Enterprise/Education and virtualization). ",
                    "SANDBOX_NOT_INSTALLED");
            }
            catch (Exception ex)
            {
                return OperationResult<bool>.Fail($"Could not check Windows Sandbox availability: {ex.Message}", "SANDBOX_CHECK_FAILED");
            }
        }, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<SandboxLaunchResult>> LaunchSampleAsync(SandboxLaunchRequest request, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult<SandboxLaunchResult>.Fail("Windows Sandbox requires Windows.", "UNSUPPORTED_OS");

        if (string.IsNullOrWhiteSpace(request.SamplePath))
            return OperationResult<SandboxLaunchResult>.Fail("Select a file or folder to open in Windows Sandbox.", "INVALID_INPUT");

        var samplePath = Path.GetFullPath(request.SamplePath.Trim());
        var isFile = File.Exists(samplePath);
        var isDir = Directory.Exists(samplePath);
        if (!isFile && !isDir)
            return OperationResult<SandboxLaunchResult>.Fail("The selected file/folder does not exist.", "NOT_FOUND");

        var availability = await IsSandboxAvailableAsync(ct).ConfigureAwait(false);
        if (!availability.Success || !availability.Value)
        {
            return OperationResult<SandboxLaunchResult>.Fail(
                availability.Message ?? "Windows Sandbox is not available.",
                availability.ErrorCode ?? "SANDBOX_NOT_AVAILABLE");
        }

        try
        {
            var workDir = Path.Combine(Path.GetTempPath(), "BECETTI-Sandbox");
            Directory.CreateDirectory(workDir);

            string hostFolder;
            string sandboxMappedPath;
            string logonCommand;

            if (isFile)
            {
                hostFolder = Path.GetDirectoryName(samplePath)!;
                var fileName = Path.GetFileName(samplePath);
                sandboxMappedPath = $@"C:\Users\WDAGUtilityAccount\Desktop\Sample\{fileName}";
                // Copy the sample into a dedicated staging folder to avoid exposing the whole parent folder by default.
                var stage = Path.Combine(workDir, "staged-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
                Directory.CreateDirectory(stage);
                File.Copy(samplePath, Path.Combine(stage, fileName), overwrite: true);
                hostFolder = stage;
                sandboxMappedPath = $@"C:\Users\WDAGUtilityAccount\Desktop\Sample\{fileName}";
                logonCommand = string.IsNullOrWhiteSpace(request.LogonCommand)
                    ? $"explorer.exe C:\\Users\\WDAGUtilityAccount\\Desktop\\Sample"
                    : request.LogonCommand!;
            }
            else
            {
                hostFolder = samplePath;
                sandboxMappedPath = @"C:\Users\WDAGUtilityAccount\Desktop\Sample";
                logonCommand = string.IsNullOrWhiteSpace(request.LogonCommand)
                    ? "explorer.exe C:\\Users\\WDAGUtilityAccount\\Desktop\\Sample"
                    : request.LogonCommand!;
            }

            var readOnly = request.MappedFolderReadOnly ? "true" : "false";
            var networking = request.NetworkingEnabled ? "Default" : "Disable";
            var escapedLogon = SecurityElementEscape(logonCommand);
            var escapedHost = SecurityElementEscape(hostFolder);

            var wsb = $@"<Configuration>
  <Networking>{networking}</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{escapedHost}</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Sample</SandboxFolder>
      <ReadOnly>{readOnly}</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{escapedLogon}</Command>
  </LogonCommand>
</Configuration>";

            var wsbPath = Path.Combine(workDir, $"becetti-sandbox-{DateTime.Now:yyyyMMdd-HHmmss}.wsb");
            await File.WriteAllTextAsync(wsbPath, wsb, new UTF8Encoding(false), ct).ConfigureAwait(false);

            var psi = new ProcessStartInfo
            {
                FileName = wsbPath,
                UseShellExecute = true
            };

            Process.Start(psi);

            var result = new SandboxLaunchResult
            {
                SamplePath = samplePath,
                WsbPath = wsbPath,
                SandboxFolder = hostFolder,
                NetworkingEnabled = request.NetworkingEnabled,
                ReadOnly = request.MappedFolderReadOnly,
                Status = "Windows Sandbox launched. The sample is available inside the sandbox desktop folder."
            };

            return OperationResult<SandboxLaunchResult>.Ok(result, result.Status);
        }
        catch (Exception ex)
        {
            return OperationResult<SandboxLaunchResult>.Fail($"Failed to launch Windows Sandbox: {ex.Message}", "SANDBOX_LAUNCH_FAILED");
        }
    }

    private static string SecurityElementEscape(string value)
    {
        return value
            .Replace("&", "&amp;")
            .Replace("<", "&lt;")
            .Replace(">", "&gt;")
            .Replace("\"", "&quot;")
            .Replace("'", "&apos;");
    }
}
