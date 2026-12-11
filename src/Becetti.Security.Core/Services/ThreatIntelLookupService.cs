using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IThreatIntelLookupService
{
    Task<OperationResult<ThreatIntelLookupReport>> LookupHashAsync(string hash, CancellationToken ct = default);
    Task<OperationResult<ThreatIntelLookupReport>> LookupFileAsync(string filePath, CancellationToken ct = default);
    Task<OperationResult<ThreatIntelLookupReport>> LookupIpAsync(string ip, CancellationToken ct = default);
    Task<OperationResult<ThreatIntelLookupReport>> LookupUrlAsync(string url, CancellationToken ct = default);
    string? GetVirusTotalApiKey();
    Task SaveVirusTotalApiKeyAsync(string? apiKey, CancellationToken ct = default);
}

public sealed class ThreatIntelLookupService : IThreatIntelLookupService
{
    private readonly HttpClient _http;
    private readonly ISettingsService _settings;
    private readonly IControlPlaneClient _plane;

    public ThreatIntelLookupService(HttpClient http, ISettingsService settings, IControlPlaneClient plane)
    {
        _http = http;
        _settings = settings;
        _plane = plane;
    }

    public string? GetVirusTotalApiKey()
    {
        var key = _settings.Current.VirusTotalApiKey;
        return string.IsNullOrWhiteSpace(key) ? null : key.Trim();
    }

    public async Task SaveVirusTotalApiKeyAsync(string? apiKey, CancellationToken ct = default)
    {
        _settings.Current.VirusTotalApiKey = (apiKey ?? string.Empty).Trim();
        await _settings.SaveAsync(ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<ThreatIntelLookupReport>> LookupFileAsync(string filePath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return OperationResult<ThreatIntelLookupReport>.Fail("File not found.");

        try
        {
            await using var stream = File.OpenRead(filePath);
            var hashBytes = await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false);
            var hash = Convert.ToHexString(hashBytes).ToLowerInvariant();
            var report = await LookupHashCoreAsync(hash, ct).ConfigureAwait(false);
            return OperationResult<ThreatIntelLookupReport>.Ok(report, $"Lookup completed for file hash {hash}.");
        }
        catch (Exception ex)
        {
            return OperationResult<ThreatIntelLookupReport>.Fail($"File lookup failed: {ex.Message}");
        }
    }

    public async Task<OperationResult<ThreatIntelLookupReport>> LookupHashAsync(string hash, CancellationToken ct = default)
    {
        hash = (hash ?? string.Empty).Trim().ToLowerInvariant();
        if (hash.Length is not (32 or 40 or 64) || !hash.All(Uri.IsHexDigit))
            return OperationResult<ThreatIntelLookupReport>.Fail("Enter a valid MD5, SHA-1, or SHA-256 hash.");

        try
        {
            var report = await LookupHashCoreAsync(hash, ct).ConfigureAwait(false);
            return OperationResult<ThreatIntelLookupReport>.Ok(report, "Lookup completed.");
        }
        catch (Exception ex)
        {
            return OperationResult<ThreatIntelLookupReport>.Fail($"Lookup failed: {ex.Message}");
        }
    }

    public async Task<OperationResult<ThreatIntelLookupReport>> LookupIpAsync(string ip, CancellationToken ct = default)
    {
        ip = (ip ?? string.Empty).Trim();
        if (!IPAddress.TryParse(ip, out _))
            return OperationResult<ThreatIntelLookupReport>.Fail("Enter a valid IP address.");

        VirusTotalLookupResult? vt = null;
        string? error = null;
        var key = GetVirusTotalApiKey();
        if (key is null)
        {
            error = "VirusTotal API key is not configured. Add it in Settings to enable VT lookups.";
        }
        else
        {
            try { vt = await LookupVirusTotalAsync($"ip_addresses/{Uri.EscapeDataString(ip)}", ip, "ip", key, ct).ConfigureAwait(false); }
            catch (Exception ex) { error = $"VirusTotal: {ex.Message}"; }
        }

        // MalwareBazaar does not do IP lookups; we return VT-only.
        var report = new ThreatIntelLookupReport { Query = ip, VirusTotal = vt, ErrorMessage = error };
        return OperationResult<ThreatIntelLookupReport>.Ok(report, vt?.Found == true ? "VirusTotal IP lookup completed." : (error ?? "No VirusTotal result."));
    }

    public async Task<OperationResult<ThreatIntelLookupReport>> LookupUrlAsync(string url, CancellationToken ct = default)
    {
        url = (url ?? string.Empty).Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return OperationResult<ThreatIntelLookupReport>.Fail("Enter a valid http/https URL.");

        VirusTotalLookupResult? vt = null;
        string? error = null;
        var key = GetVirusTotalApiKey();
        if (key is null)
        {
            error = "VirusTotal API key is not configured. Add it in Settings to enable VT lookups.";
        }
        else
        {
            try
            {
                var urlId = Base64UrlEncode(Encoding.UTF8.GetBytes(url));
                vt = await LookupVirusTotalAsync($"urls/{urlId}", url, "url", key, ct).ConfigureAwait(false);
            }
            catch (Exception ex) { error = $"VirusTotal: {ex.Message}"; }
        }

        var report = new ThreatIntelLookupReport { Query = url, VirusTotal = vt, ErrorMessage = error };
        return OperationResult<ThreatIntelLookupReport>.Ok(report, vt?.Found == true ? "VirusTotal URL lookup completed." : (error ?? "No VirusTotal result."));
    }

    private async Task<ThreatIntelLookupReport> LookupHashCoreAsync(string hash, CancellationToken ct)
    {
        VirusTotalLookupResult? vt = null;
        MalwareBazaarLookupResult? mb = null;
        var errors = new List<string>();

        // Preferred path: the BECETTI secure intermediary. The MalwareBazaar
        // Auth-Key and the VirusTotal key live on the server — never inside
        // this Windows app (threat-intel key handling policy).
        AgentHashReputation? proxy = null;
        if (_plane.IsEnrolled)
        {
            var proxied = await _plane.HashReputationAsync(hash, ct).ConfigureAwait(false);
            if (proxied.Success && proxied.Value is not null)
                proxy = proxied.Value;
            else
                errors.Add($"SOC intermediary: {proxied.Message}");
        }

        // VirusTotal: local key keeps working (existing behaviour); otherwise
        // the intermediary's key, otherwise the honest not-configured state.
        var key = GetVirusTotalApiKey();
        if (key is not null)
        {
            try { vt = await LookupVirusTotalAsync($"files/{Uri.EscapeDataString(hash)}", hash, "hash", key, ct).ConfigureAwait(false); }
            catch (Exception ex) { errors.Add($"VirusTotal: {ex.Message}"); }
        }
        else if (proxy?.VirusTotal is { } pv)
        {
            vt = FromProxyProvider(pv, hash, "VirusTotal (via SOC intermediary)");
        }
        else if (!_plane.IsEnrolled)
        {
            errors.Add("VirusTotal: API key not configured (set it in Settings, or connect this device to the BECETTI SOC).");
        }

        // MalwareBazaar: the Auth-Key is server-side only, so the intermediary
        // is the working path; a direct keyless call now reports no_api_key.
        if (proxy?.MalwareBazaar is { } pm)
        {
            mb = FromProxyMb(pm, hash);
        }
        else if (!_plane.IsEnrolled)
        {
            try
            {
                mb = await LookupMalwareBazaarAsync(hash, ct).ConfigureAwait(false);
                if (mb is { Found: false } && mb.RawSummary.Contains("no_api_key", StringComparison.OrdinalIgnoreCase))
                    errors.Add("MalwareBazaar now requires an Auth-Key: connect this device to the BECETTI SOC (Settings → SOC connection). The key stays on the server, never in this app.");
            }
            catch (Exception ex) { errors.Add($"MalwareBazaar: {ex.Message}"); }
        }

        return new ThreatIntelLookupReport
        {
            Query = hash,
            VirusTotal = vt,
            MalwareBazaar = mb,
            ErrorMessage = errors.Count == 0 ? null : string.Join(" | ", errors)
        };
    }

    private static MalwareBazaarLookupResult FromProxyMb(AgentHashReputationProvider p, string hash)
    {
        if (string.Equals(p.State, "known", StringComparison.OrdinalIgnoreCase))
        {
            var summary = $"MalwareBazaar (via SOC intermediary): {p.Signature ?? "known sample"}" +
                          (string.IsNullOrWhiteSpace(p.Tags) ? "" : $" · tags: {p.Tags}");
            return new MalwareBazaarLookupResult
            {
                Sha256 = hash,
                Found = true,
                Signature = p.Signature,
                FileType = p.FileType,
                FileName = p.FileName,
                FirstSeen = p.FirstSeen,
                Tags = p.Tags,
                RawSummary = summary
            };
        }
        return new MalwareBazaarLookupResult
        {
            Sha256 = hash,
            Found = false,
            RawSummary = p.Detail ?? $"MalwareBazaar: {p.State}."
        };
    }

    private static VirusTotalLookupResult FromProxyProvider(AgentHashReputationProvider p, string hash, string source)
    {
        var known = string.Equals(p.State, "known", StringComparison.OrdinalIgnoreCase) ||
                    (!string.Equals(p.State, "error", StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(p.State, "not-configured", StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(p.State, "invalid-hash", StringComparison.OrdinalIgnoreCase));
        return new VirusTotalLookupResult
        {
            Query = hash,
            QueryType = "hash",
            Found = known,
            Verdict = p.State,
            ThreatLabel = p.Signature,
            RawSummary = p.Detail ?? $"{source}: {p.State}."
        };
    }

    private async Task<VirusTotalLookupResult> LookupVirusTotalAsync(string path, string query, string queryType, string apiKey, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/{path}");
        req.Headers.Add("x-apikey", apiKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

        if (resp.StatusCode == HttpStatusCode.NotFound)
        {
            return new VirusTotalLookupResult
            {
                Query = query,
                QueryType = queryType,
                Found = false,
                Verdict = "Not found in VirusTotal",
                RawSummary = "VirusTotal has no record for this indicator."
            };
        }

        if (resp.StatusCode == (HttpStatusCode)429)
            throw new InvalidOperationException("Rate limited (429). Check your VT API quota and try again.");
        if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            throw new InvalidOperationException("VirusTotal API key was rejected (unauthorized/forbidden).");
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}: {TrimForMessage(body)}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        if (!root.TryGetProperty("data", out var data))
            throw new InvalidOperationException("Unexpected VirusTotal response (missing data).");

        var attrs = data.TryGetProperty("attributes", out var a) ? a : default;
        int malicious = 0, suspicious = 0, harmless = 0, undetected = 0;
        if (attrs.ValueKind == JsonValueKind.Object && attrs.TryGetProperty("last_analysis_stats", out var stats))
        {
            malicious = GetInt(stats, "malicious");
            suspicious = GetInt(stats, "suspicious");
            harmless = GetInt(stats, "harmless");
            undetected = GetInt(stats, "undetected");
        }

        string? threatLabel = null;
        var names = new List<string>();
        if (attrs.ValueKind == JsonValueKind.Object && attrs.TryGetProperty("popular_threat_classification", out var ptc))
        {
            if (ptc.TryGetProperty("suggested_threat_label", out var stl) && stl.ValueKind == JsonValueKind.String)
                threatLabel = stl.GetString();
            if (ptc.TryGetProperty("popular_threat_category", out var cats) && cats.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in cats.EnumerateArray())
                {
                    if (c.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.String)
                    {
                        var s = v.GetString();
                        if (!string.IsNullOrWhiteSpace(s)) names.Add(s);
                    }
                }
            }
            if (ptc.TryGetProperty("popular_threat_name", out var namesArr) && namesArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in namesArr.EnumerateArray())
                {
                    if (c.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.String)
                    {
                        var s = v.GetString();
                        if (!string.IsNullOrWhiteSpace(s)) names.Add(s);
                    }
                }
            }
        }

        names = names.Distinct(StringComparer.OrdinalIgnoreCase).Take(8).ToList();

        string? permalink = null;
        if (data.TryGetProperty("links", out var links) && links.TryGetProperty("self", out var self) && self.ValueKind == JsonValueKind.String)
        {
            // self is API link; GUI link is better for user
            var id = data.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.String ? idEl.GetString() : null;
            permalink = queryType switch
            {
                "hash" when !string.IsNullOrWhiteSpace(id) => $"https://www.virustotal.com/gui/file/{id}",
                "ip" => $"https://www.virustotal.com/gui/ip-address/{Uri.EscapeDataString(query)}",
                "url" when !string.IsNullOrWhiteSpace(id) => $"https://www.virustotal.com/gui/url/{id}",
                _ => self.GetString()
            };
        }

        var total = malicious + suspicious + harmless + undetected;
        var verdict = malicious > 0 ? "Malicious" : suspicious > 0 ? "Suspicious" : total > 0 ? "Clean / No detections" : "Unknown";
        var summary = total > 0
            ? $"{malicious}/{total} security vendors flagged this as malicious ({suspicious} suspicious, {harmless} harmless, {undetected} undetected)."
            : "No analysis stats returned.";

        return new VirusTotalLookupResult
        {
            Query = query,
            QueryType = queryType,
            Found = true,
            Malicious = malicious,
            Suspicious = suspicious,
            Harmless = harmless,
            Undetected = undetected,
            Verdict = verdict,
            ThreatLabel = threatLabel,
            DetectionNames = names,
            Permalink = permalink,
            RawSummary = summary
        };
    }

    private async Task<MalwareBazaarLookupResult> LookupMalwareBazaarAsync(string hash, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["query"] = "get_info",
                ["hash"] = hash
            })
        };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}: {TrimForMessage(body)}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var status = root.TryGetProperty("query_status", out var qs) && qs.ValueKind == JsonValueKind.String ? qs.GetString() : null;
        if (!string.Equals(status, "ok", StringComparison.OrdinalIgnoreCase))
        {
            return new MalwareBazaarLookupResult
            {
                Sha256 = hash,
                Found = false,
                RawSummary = status == "hash_not_found" ? "Hash not found in MalwareBazaar." : $"MalwareBazaar: {status ?? "unknown response"}."
            };
        }

        if (!root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array)
            return new MalwareBazaarLookupResult { Sha256 = hash, Found = false, RawSummary = "MalwareBazaar returned no data." };

        var first = data.EnumerateArray().FirstOrDefault();
        if (first.ValueKind != JsonValueKind.Object)
            return new MalwareBazaarLookupResult { Sha256 = hash, Found = false, RawSummary = "MalwareBazaar returned no data." };

        string? sig = GetString(first, "signature");
        string? fileType = GetString(first, "file_type");
        string? fileName = GetString(first, "file_name");
        string? firstSeen = GetString(first, "first_seen");
        string? reporter = GetString(first, "reporter");
        string? tags = null;
        if (first.TryGetProperty("tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
            tags = string.Join(", ", tagsEl.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrWhiteSpace(x)).Take(10));

        return new MalwareBazaarLookupResult
        {
            Sha256 = GetString(first, "sha256_hash") ?? hash,
            Found = true,
            Signature = sig,
            FileType = fileType,
            FileName = fileName,
            FirstSeen = firstSeen,
            Reporter = reporter,
            Tags = tags,
            RawSummary = $"MalwareBazaar match: signature={sig ?? "n/a"}, type={fileType ?? "n/a"}, first_seen={firstSeen ?? "n/a"}."
        };
    }

    private static int GetInt(JsonElement el, string name)
    {
        if (el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n;
        return 0;
    }

    private static string? GetString(JsonElement el, string name)
    {
        if (el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String) return v.GetString();
        return null;
    }

    private static string TrimForMessage(string? body)
    {
        if (string.IsNullOrWhiteSpace(body)) return "(empty)";
        body = body.Replace('\n', ' ').Replace('\r', ' ');
        return body.Length <= 200 ? body : body[..200] + "...";
    }

    private static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
