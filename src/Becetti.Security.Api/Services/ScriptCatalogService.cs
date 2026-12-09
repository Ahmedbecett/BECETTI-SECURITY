using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Static safety review of a PowerShell script. Only PowerShell cmdlets may be called, every one
/// of them must be on the script's own allow-list, and a server-wide deny-list can never be
/// overridden by a tenant. Anything the scanner cannot understand is rejected, so a script that
/// passes is one whose every command is known. The endpoint repeats the same review before it
/// runs anything (the identical algorithm lives in Becetti.Security.Core).
/// </summary>
public static class ScriptSafetyScanner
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

    public static IReadOnlyList<string> ReadDenyList(IConfiguration? configuration)
    {
        var configured = configuration?["Scripts:DenyList"];
        if (string.IsNullOrWhiteSpace(configured))
            return DefaultDenyList;
        return configured.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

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

public sealed class ScriptRunResult
{
    public int StatusCode { get; init; }
    public string? Error { get; init; }
    public RunScriptResponse? Response { get; init; }
}

/// <summary>
/// Reviewed scripts: a draft is written by one administrator, approved by a second one for one
/// exact body (pinned by SHA-256), and delivered through a signed command. Editing, disabling or
/// the emergency switch all end that approval.
/// </summary>
public sealed class ScriptCatalogService
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = false };
    private static readonly Regex NamePattern = new("^[A-Za-z][A-Za-z0-9 ._-]{1,127}$", RegexOptions.Compiled);

    private readonly AppDbContext _db;
    private readonly RemoteCommandService _commands;
    private readonly IConfiguration _configuration;

    public ScriptCatalogService(AppDbContext db, RemoteCommandService commands, IConfiguration configuration)
    {
        _db = db;
        _commands = commands;
        _configuration = configuration;
    }

    public static string Hash(string body) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body))).ToLowerInvariant();

    public static List<string> ReadAllowedCommands(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json, Json) ?? new List<string>();
        }
        catch (JsonException)
        {
            return new List<string>();
        }
    }

    public static string SerializeAllowedCommands(IEnumerable<string> commands) =>
        JsonSerializer.Serialize(commands.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), Json);

    /// <summary>Validates name, allow-list shape and the script body. Returns null when acceptable.</summary>
    public string? Validate(UpsertScriptRequest request)
    {
        if (!NamePattern.IsMatch(request.Name.Trim()))
            return "The name may only contain letters, digits, spaces, '.', '_' and '-'.";
        if (string.IsNullOrWhiteSpace(request.Body))
            return "The script body is empty.";

        var allowed = request.AllowedCommands
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Select(c => c.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (allowed.Count is < 1 or > 64)
            return "List between 1 and 64 allowed commands.";
        if (allowed.Any(c => !Regex.IsMatch(c, "^[A-Za-z]+-[A-Za-z][A-Za-z0-9]*$")))
            return "Allowed commands must be PowerShell cmdlet names such as Get-Process.";

        return ScriptSafetyScanner.Review(request.Body.Replace("\r\n", "\n"), allowed, ScriptSafetyScanner.ReadDenyList(_configuration));
    }

    public async Task<ScriptRunResult> RunAsync(
        TenantContext tenant, ManagedScript script, RunScriptRequest request, CancellationToken ct)
    {
        if (!request.Confirm)
            return new ScriptRunResult
            {
                StatusCode = StatusCodes.Status400BadRequest,
                Error = "Running a script on endpoints is a fleet action; set confirm=true."
            };
        if (script.Status != "Approved")
            return new ScriptRunResult
            {
                StatusCode = StatusCodes.Status409Conflict,
                Error = $"The script is {script.Status}; only an Approved script can be run."
            };

        var allowed = ReadAllowedCommands(script.AllowedCommandsJson);
        var deviceIds = request.DeviceRecordIds.Distinct().ToList();
        var devices = await _db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == tenant.OrganizationId && deviceIds.Contains(d.Id))
            .ToListAsync(ct);
        if (devices.Count != deviceIds.Count)
            return new ScriptRunResult
            {
                StatusCode = StatusCodes.Status404NotFound,
                Error = "One or more devices do not belong to this organization."
            };

        var response = new RunScriptResponse { ScriptId = script.Id, Version = script.Version, Sha256 = script.Sha256 };
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        foreach (var device in devices)
        {
            if (!device.Enrolled)
            {
                response.Notes.Add($"{device.DeviceName}: skipped (not enrolled).");
                continue;
            }

            var parameters = JsonSerializer.Serialize(new
            {
                scriptId = script.Id,
                version = script.Version,
                sha256 = script.Sha256,
                timeoutSeconds = script.TimeoutSeconds,
                maxOutputChars = script.MaxOutputChars,
                allowedCommands = allowed
            }, Json);

            var created = await _commands.CreateAsync(
                tenant, device, "RunScript", parameters,
                $"script:{script.Id:N}:v{script.Version}:{device.Id:N}:{nonce}",
                confirmed: true, request.TtlSeconds, ct);
            if (created.Command is null)
            {
                response.Notes.Add($"{device.DeviceName}: {created.Error}");
                continue;
            }

            response.CommandIds.Add(created.Command.Id);
        }

        if (response.CommandIds.Count == 0)
            response.Notes.Add("No command was issued.");
        return new ScriptRunResult { StatusCode = StatusCodes.Status200OK, Response = response };
    }

    public static ScriptResponse ToResponse(ManagedScript script) => new()
    {
        Id = script.Id,
        Name = script.Name,
        Description = script.Description,
        Version = script.Version,
        Body = script.Body,
        Sha256 = script.Sha256,
        Status = script.Status,
        TimeoutSeconds = script.TimeoutSeconds,
        MaxOutputChars = script.MaxOutputChars,
        AllowedCommands = ReadAllowedCommands(script.AllowedCommandsJson),
        CreatedByUserId = script.CreatedByUserId,
        ApprovedByUserId = script.ApprovedByUserId,
        ApprovedAt = script.ApprovedAt,
        CreatedAt = script.CreatedAt,
        UpdatedAt = script.UpdatedAt
    };
}
