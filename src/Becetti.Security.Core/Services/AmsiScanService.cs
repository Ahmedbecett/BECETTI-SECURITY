using System.Runtime.InteropServices;
using System.Text;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IAmsiScanService
{
    bool IsSupportedPlatform();
    Task<OperationResult<AmsiScanResult>> ScanTextAsync(string content, string contentName = "script", CancellationToken ct = default);
    Task<OperationResult<AmsiScanResult>> ScanFileAsync(string filePath, CancellationToken ct = default);
}

/// <summary>
/// AMSI (Antimalware Scan Interface) consumer-side script scanner.
/// Uses real Windows AMSI APIs (amsi.dll: AmsiInitialize/AmsiScanString/AmsiScanBuffer)
/// to scan scripts/text before execution. When YARA is available, it also runs YARA
/// rules against the content for a second opinion.
/// </summary>
public sealed class AmsiScanService : IAmsiScanService
{
    private readonly IYaraEngineService? _yara;

    public AmsiScanService(IYaraEngineService? yara = null)
    {
        _yara = yara;
    }

    public bool IsSupportedPlatform() => OperatingSystem.IsWindows();

    public async Task<OperationResult<AmsiScanResult>> ScanTextAsync(string content, string contentName = "script", CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult<AmsiScanResult>.Fail("AMSI scanning requires Windows.", "UNSUPPORTED_OS");

        if (string.IsNullOrWhiteSpace(content))
            return OperationResult<AmsiScanResult>.Fail("Provide script/text content to scan.", "INVALID_INPUT");

        return await Task.Run(async () =>
        {
            try
            {
                var findings = new List<string>();
                var (available, shouldBlock, raw, resultName) = ScanWithAmsi(content, contentName, findings);

                var yaraMatches = new List<string>();
                if (_yara is not null)
                {
                    try
                    {
                        var temp = Path.Combine(Path.GetTempPath(), "becetti-amsi-scan-" + Guid.NewGuid().ToString("N") + ".ps1");
                        await File.WriteAllTextAsync(temp, content, Encoding.UTF8, ct).ConfigureAwait(false);
                        try
                        {
                            var scan = await _yara.ScanAsync(temp, progress: null, ct: ct).ConfigureAwait(false);
                            if (scan.Success && scan.Value is not null)
                            {
                                foreach (var m in scan.Value.Matches)
                                    yaraMatches.Add(m.RuleName);
                                if (yaraMatches.Count > 0)
                                    findings.Add($"YARA matched {yaraMatches.Count} rule(s): {string.Join(", ", yaraMatches.Take(10))}");
                            }
                        }
                        finally
                        {
                            try { File.Delete(temp); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AmsiScanService", ex); }
                        }
                    }
                    catch (Exception ex)
                    {
                        findings.Add($"YARA secondary scan unavailable: {ex.Message}");
                    }
                }

                // Heuristic hints (real static checks, not simulated detections)
                AddHeuristicFindings(content, findings);

                var score = CalculateRiskScore(shouldBlock, yaraMatches.Count, findings);
                var verdict = shouldBlock || yaraMatches.Count > 0
                    ? "Malicious/Suspicious"
                    : score >= 40 ? "Suspicious"
                    : "No known threat detected";

                var result = new AmsiScanResult
                {
                    Target = contentName,
                    ContentType = "Text",
                    AmsiAvailable = available,
                    ShouldBlock = shouldBlock || yaraMatches.Count > 0,
                    RiskScore = score,
                    Verdict = verdict,
                    AmsiResultRaw = raw,
                    AmsiResultName = resultName,
                    Findings = findings,
                    MatchedYaraRules = yaraMatches
                };

                var msg = available
                    ? $"AMSI scan completed: {verdict} (AMSI={resultName}, YARA={yaraMatches.Count} matches)."
                    : $"AMSI not available on this system; heuristic/YARA scan completed: {verdict}.";

                return OperationResult<AmsiScanResult>.Ok(result, msg);
            }
            catch (Exception ex)
            {
                return OperationResult<AmsiScanResult>.Fail($"AMSI scan failed: {ex.Message}", "AMSI_SCAN_FAILED");
            }
        }, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<AmsiScanResult>> ScanFileAsync(string filePath, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult<AmsiScanResult>.Fail("AMSI scanning requires Windows.", "UNSUPPORTED_OS");

        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return OperationResult<AmsiScanResult>.Fail("File not found.", "NOT_FOUND");

        string content;
        try
        {
            // Limit to reasonable script size
            var fi = new FileInfo(filePath);
            if (fi.Length > 2 * 1024 * 1024)
                return OperationResult<AmsiScanResult>.Fail("File is too large for inline AMSI script scan (max 2 MB).", "FILE_TOO_LARGE");
            content = await File.ReadAllTextAsync(filePath, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return OperationResult<AmsiScanResult>.Fail($"Could not read file: {ex.Message}", "READ_FAILED");
        }

        var result = await ScanTextAsync(content, Path.GetFileName(filePath), ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            return OperationResult<AmsiScanResult>.Ok(new AmsiScanResult
            {
                ScannedAt = result.Value.ScannedAt,
                Target = filePath,
                ContentType = "File",
                AmsiAvailable = result.Value.AmsiAvailable,
                ShouldBlock = result.Value.ShouldBlock,
                RiskScore = result.Value.RiskScore,
                Verdict = result.Value.Verdict,
                AmsiResultRaw = result.Value.AmsiResultRaw,
                AmsiResultName = result.Value.AmsiResultName,
                Findings = result.Value.Findings,
                MatchedYaraRules = result.Value.MatchedYaraRules
            }, result.Message);
        }

        return result;
    }

    private static (bool available, bool shouldBlock, uint raw, string name) ScanWithAmsi(string content, string name, List<string> findings)
    {
        IntPtr context = IntPtr.Zero;
        IntPtr session = IntPtr.Zero;
        try
        {
            var hr = AmsiInitialize("BECETTI-SECURITY", out context);
            if (hr != 0 || context == IntPtr.Zero)
            {
                findings.Add($"AMSI initialization failed (HRESULT 0x{hr:X8}). AMSI may be disabled or unavailable.");
                return (false, false, 0, "NotAvailable");
            }

            AmsiOpenSession(context, out session);

            uint result = 0;
            hr = AmsiScanString(context, content, name, session, out result);
            if (hr != 0)
            {
                findings.Add($"AmsiScanString returned HRESULT 0x{hr:X8}.");
                return (true, false, result, "Error");
            }

            bool block = AmsiResultIsMalware(result);
            var resultName = DescribeAmsiResult(result);
            if (block)
                findings.Add($"AMSI flagged content as malicious (result={resultName}, raw={result}).");

            return (true, block, result, resultName);
        }
        catch (DllNotFoundException)
        {
            findings.Add("amsi.dll not found (AMSI not supported on this system).");
            return (false, false, 0, "NotSupported");
        }
        catch (EntryPointNotFoundException)
        {
            findings.Add("AMSI entry points not found.");
            return (false, false, 0, "NotSupported");
        }
        catch (Exception ex)
        {
            findings.Add($"AMSI call failed: {ex.Message}");
            return (false, false, 0, "Error");
        }
        finally
        {
            try { if (session != IntPtr.Zero) AmsiCloseSession(context, session); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AmsiScanService", ex); }
            try { if (context != IntPtr.Zero) AmsiUninitialize(context); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("AmsiScanService", ex); }
        }
    }

    private static bool AmsiResultIsMalware(uint result) => result >= 32768;

    private static string DescribeAmsiResult(uint result) => result switch
    {
        0 => "AMSI_RESULT_CLEAN",
        1 => "AMSI_RESULT_NOT_DETECTED",
        32768 => "AMSI_RESULT_DETECTED (malware)",
        _ when result > 32768 => $"AMSI_RESULT_DETECTED ({result})",
        _ => $"AMSI_RESULT_{result}"
    };

    private static void AddHeuristicFindings(string content, List<string> findings)
    {
        var lower = content.ToLowerInvariant();
        void Flag(string needle, string label)
        {
            if (lower.Contains(needle)) findings.Add(label);
        }

        Flag("-enc ", "Contains PowerShell encoded-command style argument (-enc).");
        Flag("encodedcommand", "Contains EncodedCommand.");
        Flag("frombase64string", "Contains Base64 decoding (FromBase64String).");
        Flag("invoke-expression", "Contains Invoke-Expression (IEX) execution.");
        Flag("iex(", "Contains IEX(...) execution.");
        Flag("downloadstring", "Contains DownloadString (remote payload fetch).");
        Flag("downloadfile", "Contains DownloadFile (remote payload download).");
        Flag("invoke-webrequest", "Contains Invoke-WebRequest.");
        Flag("bitstransfer", "Contains BITS transfer command.");
        Flag("add-mppreference", "Contains Defender exclusion modification (Add-MpPreference).");
        Flag("set-mppreference", "Contains Defender settings modification (Set-MpPreference).");
        Flag("amsiutils", "Contains AMSI tampering indicator (amsiUtils).");
        Flag("virtualalloc", "Contains VirtualAlloc (memory injection indicator).");
        Flag("createremotethread", "Contains CreateRemoteThread (process injection indicator).");
        Flag("mimikatz", "Contains credential-dumping keyword (mimikatz).");
        Flag("lsass", "Contains LSASS reference (potential credential access).");
        Flag("rundll32", "Contains rundll32 execution.");
        Flag("reg add", "Contains registry modification (reg add).");
        Flag("schtasks /create", "Contains scheduled task creation.");
    }

    private static int CalculateRiskScore(bool amsiBlocked, int yaraMatches, List<string> findings)
    {
        int score = 0;
        if (amsiBlocked) score += 70;
        score += Math.Min(30, yaraMatches * 15);
        // heuristic findings are small additive signals
        score += Math.Min(30, Math.Max(0, (findings.Count - yaraMatches) * 3));
        return Math.Clamp(score, 0, 100);
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern uint AmsiInitialize(string appName, out IntPtr amsiContext);

    [DllImport("amsi.dll")]
    private static extern uint AmsiOpenSession(IntPtr amsiContext, out IntPtr session);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern uint AmsiScanString(IntPtr amsiContext, string @string, string contentName, IntPtr session, out uint result);

    [DllImport("amsi.dll")]
    private static extern void AmsiCloseSession(IntPtr amsiContext, IntPtr session);

    [DllImport("amsi.dll")]
    private static extern void AmsiUninitialize(IntPtr amsiContext);
}
