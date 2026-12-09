using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public static class AgentScriptSafetyScanner
{
    private static readonly Regex CmdletPattern = new("^[A-Za-z]+-[A-Za-z][A-Za-z0-9]*$", RegexOptions.Compiled);

    /// <summary>Cmdlets no script may call, whatever the tenant allow-list says.</summary>
    public static readonly string[] DefaultDenyList =
    {
        "Invoke-Expression", "Invoke-Command", "Invoke-WebRequest", "Invoke-RestMethod", "Invoke-Item",
        "Invoke-History", "Start-Process", "New-Object", "Add-Type", "Set-ExecutionPolicy", "Enter-PSSession",
        "New-PSSession", "Import-Module", "Install-Module", "Save-Module", "Start-Job", "Register-ScheduledTask",
        "Set-MpPreference", "Disable-WindowsOptionalFeature", "Enable-WindowsOptionalFeature", "Stop-Computer",
        "Restart-Computer", "Set-Alias", "New-Alias", "Remove-Alias", "Import-Alias", "Export-Alias", "New-Module"
    };

    private static readonly HashSet<string> Keywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "if", "else", "elseif", "foreach", "for", "while", "do", "switch", "try", "catch", "finally", "throw",
        "return", "exit", "break", "continue", "param", "begin", "process", "end", "in", "trap", "data",
        "dynamicparam", "filter", "until", "default"
    };

    private static readonly HashSet<string> AutomaticVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        "$_", "$PSItem", "$null", "$true", "$false", "$args", "$input", "$this", "$matches", "$foreach", "$switch"
    };

    private static readonly HashSet<string> OperatorWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "-eq", "-ne", "-like", "-notlike", "-match", "-notmatch", "-gt", "-ge", "-lt", "-le", "-and", "-or",
        "-not", "-contains", "-notcontains", "-in", "-notin", "-is", "-isnot", "-as", "-replace", "-split",
        "-join", "-f", "-band", "-bor", "-bxor", "-bnot", "-shl", "-shr"
    };

    /// <summary>Returns null when the script is acceptable, otherwise the reason it is not.</summary>
    public static string? Review(string body, IReadOnlyCollection<string> allowedCommands, IReadOnlyCollection<string> denyList)
    {
        if (string.IsNullOrWhiteSpace(body))
            return "The script body is empty.";

        var allowed = new HashSet<string>(allowedCommands, StringComparer.OrdinalIgnoreCase);
        var denied = new HashSet<string>(denyList, StringComparer.OrdinalIgnoreCase);

        foreach (var raw in body.Replace("\r\n", "\n").Split('\n'))
        {
            var line = StripComment(raw);
            if (line.Trim().Length == 0)
                continue;

            if (line.Contains('`'))
                return "Backtick escapes are not allowed.";
            if (line.Contains("$("))
                return "Sub-expressions ($(...)) are not allowed.";
            if (line.Contains("@'") || line.Contains("@\""))
                return "Here-strings are not allowed.";
            if (line.Contains('&'))
                return "The call operator (&) is not allowed: only cmdlets on the allow-list may be called.";

            foreach (var token in Tokens(line))
            {
                if (token.IsVariable)
                {
                    if (!token.Acceptable)
                        return $"'{token.Text}' cannot be used as a command; a script may only call cmdlets on its allow-list.";
                    continue;
                }

                if (token.Acceptable || Keywords.Contains(token.Text))
                    continue; // a literal number or a language keyword
                if (!CmdletPattern.IsMatch(token.Text))
                    return $"'{token.Text}' is not a PowerShell cmdlet name.";
                if (denied.Contains(token.Text))
                    return $"'{token.Text}' is on the server deny-list and can never be used by a script.";
                if (!allowed.Contains(token.Text))
                    return $"'{token.Text}' is not in this script's allowed commands.";
            }
        }

        return null;
    }

    private readonly record struct ScriptToken(string Text, bool IsVariable, bool Acceptable);

    private static readonly Regex NumberPattern = new("^-?[0-9]+(\\.[0-9]+)?(\\.\\.-?[0-9]+)?$", RegexOptions.Compiled);

    /// <summary>Every token that stands where a command may begin.</summary>
    private static IEnumerable<ScriptToken> Tokens(string line)
    {
        var token = new StringBuilder();
        var inSingle = false;
        var inDouble = false;
        var commandPosition = true;

        // The first token after "(" or after "=" is an expression: a variable there is read, not run.
        var expressionStart = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];

            if (inSingle)
            {
                if (c == '\'') inSingle = false;
                continue;
            }

            if (inDouble)
            {
                if (c == '"') inDouble = false;
                continue;
            }

            switch (c)
            {
                case '\'':
                case '"':
                    token.Clear();
                    commandPosition = false;
                    expressionStart = false;
                    if (c == '\'') inSingle = true; else inDouble = true;
                    continue;

                case ' ':
                case '\t':
                case '\r':
                    if (commandPosition && token.Length > 0)
                    {
                        yield return Emit(token, line, i, expressionStart);
                        commandPosition = false;
                        expressionStart = false;
                    }

                    token.Clear();
                    continue;

                case '|':
                case ';':
                case '{':
                case '}':
                    if (commandPosition && token.Length > 0 && !(c is '{' or '}' && token.ToString() == "@"))
                        yield return Emit(token, line, i, expressionStart);
                    token.Clear();
                    commandPosition = true;
                    expressionStart = false;
                    continue;

                case '(':
                    if (token.ToString() == "@")
                    {
                        token.Clear();
                    }
                    else
                    {
                        if (commandPosition && token.Length > 0)
                            yield return Emit(token, line, i, expressionStart);
                        token.Clear();
                    }

                    commandPosition = true;
                    expressionStart = true;
                    continue;

                case ')':
                case ',':
                    if (commandPosition && token.Length > 0)
                        yield return Emit(token, line, i, expressionStart);
                    token.Clear();
                    commandPosition = false;
                    expressionStart = false;
                    continue;

                case '=':
                    // The right-hand side of an assignment may be a command.
                    token.Clear();
                    commandPosition = true;
                    expressionStart = true;
                    continue;

                default:
                    token.Append(c);
                    continue;
            }
        }

        if (commandPosition && token.Length > 0)
            yield return Emit(token, line, line.Length, expressionStart);
    }

    private static ScriptToken Emit(StringBuilder token, string line, int nextIndex, bool expressionStart)
    {
        var text = token.ToString();
        if (!text.StartsWith('$'))
            return new ScriptToken(text, false, NumberPattern.IsMatch(text));

        if (expressionStart)
            return new ScriptToken(text, true, true);

        // A variable in command position is executed as a command when it holds a string, so it is
        // only acceptable as an automatic pipeline variable, as a member/index access, as an
        // increment, or when it is followed by an operator (an expression).
        var nameLength = 1;
        while (nameLength < text.Length && (char.IsLetterOrDigit(text[nameLength]) || text[nameLength] == '_'))
            nameLength++;
        var name = text[..nameLength];
        var rest = text[nameLength..];
        if (rest.StartsWith("++", StringComparison.Ordinal) || rest.StartsWith("--", StringComparison.Ordinal))
            return new ScriptToken(text, true, true);
        if (rest.Length > 0 && rest[0] is '.' or '[' or ':')
            return new ScriptToken(text, true, true);
        if (AutomaticVariables.Contains(name))
            return new ScriptToken(text, true, true);

        var j = nextIndex;
        while (j < line.Length && (line[j] == ' ' || line[j] == '\t'))
            j++;
        if (j >= line.Length)
            return new ScriptToken(text, true, false);

        var next = line[j];
        if (next == '-' || next == '+')
        {
            if (j + 1 < line.Length && line[j + 1] == next)
                return new ScriptToken(text, true, true); // ++ / --
            if (next == '+')
                return new ScriptToken(text, true, true);
            var wordEnd = j + 1;
            while (wordEnd < line.Length && char.IsLetter(line[wordEnd]))
                wordEnd++;
            var word = line[j..wordEnd];
            return new ScriptToken(text, true, OperatorWords.Contains(word) || word == "-");
        }

        var acceptable = next is '=' or ',' or ')' or '*' or '/' or '%';
        return new ScriptToken(text, true, acceptable);
    }

    private static string StripComment(string line)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '\'' && !inDouble) inSingle = !inSingle;
            else if (c == '"' && !inSingle) inDouble = !inDouble;
            else if (c == '#' && !inSingle && !inDouble)
                return line[..i];
        }

        return line;
    }
}

/// <summary>Runs an approved script on the endpoint: a temporary file, a timeout, bounded output.</summary>
public sealed class AgentScriptRunner
{
    public async Task<AgentActionOutcome> RunAsync(AgentScript script, CancellationToken ct)
    {
        var review = AgentScriptSafetyScanner.Review(script.Body, script.AllowedCommands, AgentScriptSafetyScanner.DefaultDenyList);
        if (review is not null)
            return AgentActionOutcome.Fail("The script did not pass the endpoint safety review: " + review);

        var maxOutput = Math.Clamp(script.MaxOutputChars, 500, 8000);
        var path = Path.Combine(Path.GetTempPath(), $"becetti-script-{Guid.NewGuid():N}.ps1");
        try
        {
            // UTF-8 with a byte-order mark: Windows PowerShell 5.1 reads it without guessing.
            await File.WriteAllTextAsync(path, script.Body, new UTF8Encoding(true), ct).ConfigureAwait(false);

            var startInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{path}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using var process = Process.Start(startInfo);
            if (process is null)
                return AgentActionOutcome.Fail("powershell.exe could not be started.");

            var stdoutTask = process.StandardOutput.ReadToEndAsync(ct);
            var stderrTask = process.StandardError.ReadToEndAsync(ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(script.TimeoutSeconds, 10, 900)));

            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                try { process.Kill(entireProcessTree: true); } catch { /* already gone */ }
                return new AgentActionOutcome(
                    false,
                    new
                    {
                        scriptId = script.Id,
                        version = script.Version,
                        timedOut = true,
                        stdout = Clip(stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty, maxOutput),
                        stderr = Clip(stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty, maxOutput)
                    },
                    $"The script did not finish within {script.TimeoutSeconds} seconds and was stopped.");
            }

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            var result = new
            {
                scriptId = script.Id,
                version = script.Version,
                exitCode = process.ExitCode,
                timedOut = false,
                stdout = Clip(stdout, maxOutput),
                stderr = Clip(stderr, maxOutput)
            };
            return process.ExitCode == 0
                ? AgentActionOutcome.Ok(result)
                : new AgentActionOutcome(false, result, $"The script exited with code {process.ExitCode}.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return AgentActionOutcome.Fail("The script could not be run: " + ex.Message);
        }
        finally
        {
            try { File.Delete(path); } catch { /* the temp file is best-effort */ }
        }
    }

    private static string Clip(string value, int max) => value.Length <= max ? value : value[..max];
}

/// <summary>Software inventory from the endpoint's package manager (winget metadata only).</summary>
public interface IAgentInventoryCollector
{
    Task<AgentInventoryReport> CollectAsync(CancellationToken ct = default);
}

public sealed class WindowsAgentInventoryCollector : IAgentInventoryCollector
{
    private readonly ISoftwareUpdateAuditorService _updates;

    public WindowsAgentInventoryCollector(ISoftwareUpdateAuditorService updates)
    {
        _updates = updates;
    }

    public async Task<AgentInventoryReport> CollectAsync(CancellationToken ct = default)
    {
        var audit = await _updates.CheckOutdatedAsync(ct).ConfigureAwait(false);
        if (!audit.Success || audit.Value is null)
            return new AgentInventoryReport { PackageManagerAvailable = false };

        return new AgentInventoryReport
        {
            PackageManagerAvailable = audit.Value.WingetAvailable,
            Packages = audit.Value.Packages
                .Select(p => new AgentInventoryPackage
                {
                    Id = p.PackageId,
                    Name = p.Name,
                    InstalledVersion = p.InstalledVersion,
                    AvailableVersion = p.AvailableVersion
                })
                .ToList()
        };
    }
}

// ------------------------------- data loss prevention -------------------------------

/// <summary>The DLP part of the central policy as it currently applies on this endpoint.</summary>
public sealed class DlpPolicyState
{
    private readonly object _gate = new();
    private HashSet<string> _detectors = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _exceptions = new(StringComparer.OrdinalIgnoreCase);

    public bool ClipboardInspectionEnabled { get; private set; }

    /// <summary>Audit | Block.</summary>
    public string ClipboardAction { get; private set; } = "Audit";

    public string? NoticeText { get; private set; }

    public IReadOnlyCollection<string> Detectors
    {
        get { lock (_gate) return _detectors.ToArray(); }
    }

    public IReadOnlyCollection<string> ExceptionProcesses
    {
        get { lock (_gate) return _exceptions.ToArray(); }
    }

    /// <summary>Applies only the fields the policy manages (non-null); the rest keep their value.</summary>
    public void Apply(AgentPolicySettings policy)
    {
        lock (_gate)
        {
            if (policy.DlpClipboardInspection is bool enabled)
                ClipboardInspectionEnabled = enabled;
            if (policy.DlpClipboardAction is { Length: > 0 } action)
                ClipboardAction = string.Equals(action, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Audit";
            if (policy.DlpDetectors is not null)
                _detectors = new HashSet<string>(policy.DlpDetectors.Where(d => !string.IsNullOrWhiteSpace(d)), StringComparer.OrdinalIgnoreCase);
            if (policy.DlpNoticeText is not null)
                NoticeText = policy.DlpNoticeText.Length <= 500 ? policy.DlpNoticeText : policy.DlpNoticeText[..500];
            if (policy.DlpExceptionProcesses is not null)
                _exceptions = new HashSet<string>(policy.DlpExceptionProcesses.Where(p => !string.IsNullOrWhiteSpace(p)), StringComparer.OrdinalIgnoreCase);
        }
    }
}

/// <summary>Content detectors for the clipboard channel. They recognise patterns; they never store the text.</summary>
public static class DlpDetectors
{
    private const int MaxLength = 1_000_000;
    private static readonly Regex CardPattern = new(@"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])", RegexOptions.Compiled);
    // Print format: two letters, two digits, then groups of four (a final group of 1-4), with or
    // without single spaces. A word that follows the IBAN is not absorbed, so the mod-97 check is
    // run on the IBAN alone.
    private static readonly Regex IbanPattern =
        new(@"(?<![A-Z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Z0-9])", RegexOptions.Compiled);
    private static readonly Regex[] SecretPatterns =
    {
        new(@"AKIA[0-9A-Z]{16}", RegexOptions.Compiled),
        new(@"gh[pousr]_[A-Za-z0-9]{36,}", RegexOptions.Compiled),
        new(@"xox[baprs]-[A-Za-z0-9-]{10,}", RegexOptions.Compiled),
        new(@"sk_live_[A-Za-z0-9]{16,}", RegexOptions.Compiled),
        new(@"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", RegexOptions.Compiled)
    };

    /// <summary>Names of the enabled detectors that match the text, in a stable order.</summary>
    public static IReadOnlyList<string> Detect(string? text, IEnumerable<string> enabled)
    {
        var found = new List<string>();
        if (string.IsNullOrEmpty(text) || text.Length > MaxLength)
            return found;

        var wanted = new HashSet<string>(enabled, StringComparer.OrdinalIgnoreCase);
        if (wanted.Contains("CreditCard") && CardPattern.Matches(text).Any(m => PassesLuhn(Digits(m.Value))))
            found.Add("CreditCard");
        if (wanted.Contains("Iban") && IbanPattern.Matches(text).Any(m => PassesIbanChecksum(m.Value)))
            found.Add("Iban");
        if (wanted.Contains("Secret") && SecretPatterns.Any(p => p.IsMatch(text)))
            found.Add("Secret");
        return found;
    }

    private static string Digits(string value) => new(value.Where(char.IsDigit).ToArray());

    public static bool PassesLuhn(string digits)
    {
        if (digits.Length is < 13 or > 19 || !digits.All(char.IsDigit))
            return false;

        var sum = 0;
        var alternate = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var n = digits[i] - '0';
            if (alternate)
            {
                n *= 2;
                if (n > 9) n -= 9;
            }

            sum += n;
            alternate = !alternate;
        }

        return sum % 10 == 0;
    }

    /// <summary>ISO 13616 mod-97 check.</summary>
    public static bool PassesIbanChecksum(string iban)
    {
        var clean = iban.Replace(" ", string.Empty).ToUpperInvariant();
        if (clean.Length is < 15 or > 34 || !char.IsLetter(clean[0]) || !char.IsLetter(clean[1]) ||
            !char.IsDigit(clean[2]) || !char.IsDigit(clean[3]))
            return false;

        var rearranged = clean[4..] + clean[..4];
        var remainder = 0;
        foreach (var c in rearranged)
        {
            var value = char.IsDigit(c) ? c - '0' : char.ToUpperInvariant(c) - 'A' + 10;
            remainder = value switch
            {
                < 10 => (remainder * 10 + value) % 97,
                _ => (remainder * 100 + value) % 97
            };
        }

        return remainder == 1;
    }
}

public sealed class DlpClipboardDecision
{
    public static readonly DlpClipboardDecision None = new();

    public bool Sensitive { get; init; }
    public IReadOnlyList<string> Detectors { get; init; } = Array.Empty<string>();

    /// <summary>Audit | Block.</summary>
    public string Action { get; init; } = "Audit";

    public string? Notice { get; init; }
}

/// <summary>
/// Applies the tenant's DLP policy to clipboard content. This is the only DLP channel enforced on
/// the endpoint in this release: removable media, cloud uploads and browser/AI sites are not
/// inspected or blocked, and nothing here claims otherwise.
/// </summary>
public sealed class DlpClipboardInspector
{
    private readonly DlpPolicyState _policy;

    public DlpClipboardInspector(DlpPolicyState policy)
    {
        _policy = policy;
    }

    public DlpClipboardDecision Inspect(string? text, string? foregroundProcess)
    {
        if (!_policy.ClipboardInspectionEnabled || string.IsNullOrEmpty(text))
            return DlpClipboardDecision.None;
        if (!string.IsNullOrWhiteSpace(foregroundProcess) && _policy.ExceptionProcesses.Contains(foregroundProcess))
            return DlpClipboardDecision.None;

        var detectors = DlpDetectors.Detect(text, _policy.Detectors);
        if (detectors.Count == 0)
            return DlpClipboardDecision.None;

        return new DlpClipboardDecision
        {
            Sensitive = true,
            Detectors = detectors,
            Action = _policy.ClipboardAction,
            Notice = _policy.NoticeText
        };
    }
}

// ------------------------------- Signed plugins -------------------------------

/// <summary>What applying the tenant's plugin list changed on this endpoint.</summary>
public sealed class AgentPluginApplication
{
    public int Imported { get; init; }
    public int Removed { get; init; }
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Imports the plugin versions the tenant enabled. Nothing reaches the YARA engine unless its
/// content hash and the server's signature over the plugin payload both verify against the key
/// the endpoint enrolled with; the native compiler then validates the rules before they are
/// activated. A version that is no longer enabled is removed again.
/// </summary>
public interface IAgentPluginService
{
    Task<AgentPluginApplication> ApplyAsync(
        IReadOnlyList<AgentPlugin> plugins, string publicKeySpkiBase64, CancellationToken ct = default);
}

public sealed class AgentPluginService : IAgentPluginService
{
    public const string PayloadVersion = "BECETTI-PLUGIN-V1";

    private sealed record AppliedPlugin(int Version, string Sha256, string RuleId);

    private readonly IYaraEngineService _yara;
    private readonly ISettingsService _settings;

    public AgentPluginService(IYaraEngineService yara, ISettingsService settings)
    {
        _yara = yara;
        _settings = settings;
    }

    /// <summary>The exact string the server signed; rebuilt from what the endpoint received.</summary>
    public static string CanonicalPayload(AgentPlugin plugin) => string.Join(
        "\n",
        PayloadVersion,
        plugin.PluginId.ToString("D"),
        plugin.Version.ToString(System.Globalization.CultureInfo.InvariantCulture),
        plugin.Sha256,
        plugin.SizeBytes.ToString(System.Globalization.CultureInfo.InvariantCulture));

    public static bool IsAuthentic(AgentPlugin plugin, string publicKeySpkiBase64, out string reason)
    {
        reason = string.Empty;
        if (!string.Equals(plugin.Category, "Yara", StringComparison.OrdinalIgnoreCase))
        {
            reason = "the category is not supported on this endpoint";
            return false;
        }

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(plugin.Content ?? string.Empty))).ToLowerInvariant();
        if (!string.Equals(hash, plugin.Sha256, StringComparison.OrdinalIgnoreCase) ||
            Encoding.UTF8.GetByteCount(plugin.Content ?? string.Empty) != plugin.SizeBytes)
        {
            reason = "the content does not match the signed hash";
            return false;
        }

        if (string.IsNullOrWhiteSpace(plugin.Signature) || string.IsNullOrWhiteSpace(publicKeySpkiBase64))
        {
            reason = "the plugin is not signed";
            return false;
        }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpkiBase64), out _);
            if (!string.Equals(plugin.KeyId, CommandSignatureVerifier.KeyIdFor(publicKeySpkiBase64), StringComparison.OrdinalIgnoreCase))
            {
                reason = "the plugin was signed with an unknown key";
                return false;
            }

            var valid = ecdsa.VerifyData(
                Encoding.UTF8.GetBytes(CanonicalPayload(plugin)),
                Convert.FromBase64String(plugin.Signature),
                HashAlgorithmName.SHA256);
            if (!valid)
                reason = "the signature is not valid";
            return valid;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            reason = "the signature could not be checked: " + ex.Message;
            return false;
        }
    }

    public async Task<AgentPluginApplication> ApplyAsync(
        IReadOnlyList<AgentPlugin> plugins, string publicKeySpkiBase64, CancellationToken ct = default)
    {
        var state = await LoadStateAsync(ct).ConfigureAwait(false);
        var notes = new List<string>();
        var imported = 0;
        var removed = 0;
        var seen = new HashSet<Guid>();

        foreach (var plugin in plugins)
        {
            seen.Add(plugin.PluginId);
            if (!IsAuthentic(plugin, publicKeySpkiBase64, out var reason))
            {
                notes.Add($"{plugin.Name} v{plugin.Version} was refused: {reason}.");
                continue;
            }

            state.TryGetValue(plugin.PluginId, out var applied);
            if (applied is not null && applied.Version == plugin.Version && applied.Sha256 == plugin.Sha256)
                continue; // already loaded

            // A newer version replaces the rule file of the older one.
            if (applied is not null)
            {
                await _yara.RemoveRuleFileAsync(applied.RuleId, ct).ConfigureAwait(false);
                state.Remove(plugin.PluginId);
            }

            var path = Path.Combine(Path.GetTempPath(), $"becetti-plugin-{plugin.PluginId:N}-v{plugin.Version}.yar");
            try
            {
                await File.WriteAllTextAsync(path, plugin.Content, new UTF8Encoding(false), ct).ConfigureAwait(false);
                var result = await _yara.ImportRuleFileAsync(path, ct).ConfigureAwait(false);
                if (!result.Success || result.Value is null)
                {
                    notes.Add($"{plugin.Name} v{plugin.Version} was rejected by the YARA compiler: {result.Message}");
                    continue;
                }

                state[plugin.PluginId] = new AppliedPlugin(plugin.Version, plugin.Sha256, result.Value.Id);
                imported++;
            }
            finally
            {
                try { File.Delete(path); } catch { /* the temp file is best-effort */ }
            }
        }

        // Versions that are no longer enabled are removed from the engine.
        foreach (var pluginId in state.Keys.ToList())
        {
            if (seen.Contains(pluginId))
                continue;

            var applied = state[pluginId];
            var removal = await _yara.RemoveRuleFileAsync(applied.RuleId, ct).ConfigureAwait(false);
            state.Remove(pluginId);
            if (removal.Success)
                removed++;
            else
                notes.Add($"A plugin that is no longer enabled could not be removed: {removal.Message}");
        }

        await SaveStateAsync(state, ct).ConfigureAwait(false);
        return new AgentPluginApplication { Imported = imported, Removed = removed, Notes = notes };
    }

    private string StatePath => Path.Combine(_settings.DataDirectory, "agent-plugins.json");

    private async Task<Dictionary<Guid, AppliedPlugin>> LoadStateAsync(CancellationToken ct)
    {
        try
        {
            if (!File.Exists(StatePath))
                return new Dictionary<Guid, AppliedPlugin>();

            var json = await File.ReadAllTextAsync(StatePath, ct).ConfigureAwait(false);
            var stored = JsonSerializer.Deserialize<Dictionary<string, AppliedPlugin>>(json);
            return stored is null
                ? new Dictionary<Guid, AppliedPlugin>()
                : stored.Where(pair => Guid.TryParse(pair.Key, out _))
                    .ToDictionary(pair => Guid.Parse(pair.Key), pair => pair.Value);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new Dictionary<Guid, AppliedPlugin>();
        }
    }

    private async Task SaveStateAsync(Dictionary<Guid, AppliedPlugin> state, CancellationToken ct)
    {
        try
        {
            Directory.CreateDirectory(_settings.DataDirectory);
            var stored = state.ToDictionary(pair => pair.Key.ToString("D"), pair => pair.Value);
            await File.WriteAllTextAsync(StatePath, JsonSerializer.Serialize(stored), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Without the state file the next cycle simply imports again; nothing is lost.
        }
    }
}

// ------------------------------- Branding -------------------------------

/// <summary>
/// The branding of the endpoint's organization as last received. Values are validated here, so
/// the UI only ever sees a printable brand name and a six-digit hex color.
/// </summary>
public sealed class AgentBrandingState
{
    private static readonly Regex ColorPattern = new("^#[0-9A-Fa-f]{6}$", RegexOptions.Compiled);
    private readonly object _gate = new();
    private AgentBranding? _current;

    public AgentBranding? Current
    {
        get { lock (_gate) return _current; }
    }

    public event Action<AgentBranding>? Changed;

    public void Update(AgentBranding? branding)
    {
        AgentBranding? next = null;
        if (branding is not null)
        {
            var name = branding.BrandName?.Trim();
            if (name is { Length: > 128 })
                name = name[..128];
            if (name is not null && name.Any(char.IsControl))
                name = null;

            next = new AgentBranding
            {
                BrandName = string.IsNullOrWhiteSpace(name) ? null : name,
                PrimaryColor = branding.PrimaryColor is { } color && ColorPattern.IsMatch(color) ? color.ToUpperInvariant() : null,
                HasLogo = branding.HasLogo,
                LogoUrl = branding.LogoUrl,
                SupportEmail = branding.SupportEmail,
                SupportUrl = branding.SupportUrl
            };
        }

        lock (_gate)
        {
            var previous = _current;
            if (previous is null && next is null)
                return;
            if (previous is not null && next is not null &&
                previous.BrandName == next.BrandName && previous.PrimaryColor == next.PrimaryColor &&
                previous.HasLogo == next.HasLogo && previous.SupportEmail == next.SupportEmail &&
                previous.SupportUrl == next.SupportUrl)
                return;

            _current = next;
        }

        if (next is not null)
            Changed?.Invoke(next);
    }
}
