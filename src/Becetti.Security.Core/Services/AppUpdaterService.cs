using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IAppUpdaterService
{
    string GetCurrentVersion();
    Task<OperationResult<AppReleaseInfo>> CheckLatestGitHubReleaseAsync(CancellationToken ct = default);

    /// <summary>
    /// True when this process runs from an MSIX package (Store install or
    /// side-loaded), false for the unpackaged standalone build. Public because
    /// the app layer must not offer Store-policy-restricted actions (direct
    /// installer download) from a packaged build.
    /// </summary>
    bool IsRunningPackaged();

    /// <summary>
    /// 1.0.2.0 supply-chain hardening: downloads the MSIX from an OFFICIAL
    /// github.com release URL, downloads the ".msix.sha256" sidecar CI
    /// published next to it, and verifies the file's SHA-256 against that
    /// digest before returning the local path. On any mismatch the file is
    /// deleted and the call fails with HASH_MISMATCH — a tampered or truncated
    /// download is never handed to Windows.
    /// </summary>
    Task<OperationResult<string>> DownloadAndVerifyMsixAsync(string msixUrl, string sha256Url, CancellationToken ct = default);
}

/// <summary>
/// Real In-App Auto-Updater backed by official GitHub Releases API
/// (Ahmedbecett/BECETTI-SECURITY): inspects latest published MSIX release tag,
/// compares semantic/build version against the installed app, and extracts
/// changelog + direct signed MSIX download URL. Zero simulation.
/// </summary>
public sealed class AppUpdaterService : IAppUpdaterService
{
    // Ask for the newest releases in one page (max page size GitHub allows) and then pick
    // the NUMERICALLY highest MSIX version ourselves. Do not trust the JSON order: every
    // CI build is created with the same release timestamp and is published with
    // --latest=false, so /releases/latest stays pinned to an old build and GitHub's list
    // ordering is not by version. Taking the first entry made the updater compare against
    // 1.0.0.63 while 1.0.0.97 was already published, i.e. it reported "up to date" to a
    // user running an older build - or worse, offered a downgrade.
    private const string ReleasesApiUrl = "https://api.github.com/repos/Ahmedbecett/BECETTI-SECURITY/releases?per_page=100";
    private static readonly Regex MsixVersionRegex = new("BECETTI-SECURITY_(\\d+\\.\\d+\\.\\d+\\.\\d+)_x64\\.msix", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly HttpClient _http;

    public AppUpdaterService(HttpClient http)
    {
        _http = http;
        // Every call carries its own, purpose-built timeout (12s for the release
        // query, minutes for the verified download), so the default 100s
        // HttpClient timeout must not cut a large MSIX download in half.
        try { _http.Timeout = Timeout.InfiniteTimeSpan; } catch { /* already-started client */ }
    }

    /// <summary>
    /// True when the process is running from an MSIX package (i.e. it was
    /// installed from the Microsoft Store or side-loaded), false for the
    /// unpackaged developer build. Used to keep Store policy compliance in one
    /// place: Store policy 10.2.5 requires that products available on the Store
    /// are installed and updated only through the Store, so a packaged build
    /// must never offer a direct GitHub MSIX download as an update path.
    /// </summary>
    public bool IsRunningPackaged() => IsPackagedBuild();

    public static bool IsPackagedBuild()
    {
        try
        {
            // GetCurrentPackageFullName throws when the process has no package
            // identity. Any failure means "not packaged" - never let this throw.
            uint length = 0;
            var result = GetCurrentPackageFullName(ref length, null);
            return result != APPMODEL_ERROR_NO_PACKAGE;
        }
        catch (DllNotFoundException) { return false; }
        catch (EntryPointNotFoundException) { return false; }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int GetCurrentPackageFullName(ref uint packageFullNameLength, System.Text.StringBuilder? packageFullName);

    private const int APPMODEL_ERROR_NO_PACKAGE = 15700;

    public string GetCurrentVersion()
    {
        var entry = Assembly.GetEntryAssembly();
        var useEntry = entry?.GetName().Name?.StartsWith("Becetti.Security", StringComparison.OrdinalIgnoreCase) == true;
        var v = (useEntry ? entry!.GetName().Version : null)
                ?? typeof(AppUpdaterService).Assembly.GetName().Version;
        return v is null ? "1.0.0.0" : $"{v.Major}.{v.Minor}.{v.Build}.{Math.Max(0, v.Revision)}";
    }

    public async Task<OperationResult<AppReleaseInfo>> CheckLatestGitHubReleaseAsync(CancellationToken ct = default)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, ReleasesApiUrl);
            req.Headers.TryAddWithoutValidation("User-Agent", "BECETTI-SECURITY-Updater/1.0");
            req.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(12));

            using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return OperationResult<AppReleaseInfo>.Fail($"GitHub Releases API returned HTTP {(int)resp.StatusCode}.", "GITHUB_HTTP_ERROR");

            var body = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            var currentVer = GetCurrentVersion();
            var info = ParseLatestReleaseJson(body, currentVer);
            if (info is null)
                return OperationResult<AppReleaseInfo>.Fail("No published Windows x64 MSIX release found yet.", "NO_RELEASES");

            var msg = info.IsUpdateAvailable
                ? $"Update available: v{info.LatestVersion} ({info.LatestTag}) — current v{info.CurrentVersion}."
                : $"You are running the latest release (v{info.LatestVersion} · {info.LatestTag}).";

            return OperationResult<AppReleaseInfo>.Ok(info, msg);
        }
        catch (Exception ex)
        {
            return OperationResult<AppReleaseInfo>.Fail($"Update check failed: {ex.Message}", "UPDATE_CHECK_ERROR");
        }
    }

    internal static AppReleaseInfo? ParseLatestReleaseJson(string releasesJson, string currentVersion)
    {
        using var doc = JsonDocument.Parse(releasesJson);
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
            return null;

        // Pick the release/asset whose MSIX file name carries the highest version, so an
        // out-of-order JSON page can never make an older build look newest.
        string bestTag = string.Empty, bestHtmlUrl = string.Empty, bestNotes = string.Empty;
        string bestMsixUrl = string.Empty, bestMsixName = string.Empty, bestVersion = string.Empty;
        string bestMsixShaUrl = string.Empty;
        DateTimeOffset? bestPublished = null;

        foreach (var rel in doc.RootElement.EnumerateArray())
        {
            if (rel.TryGetProperty("draft", out var draftEl) && draftEl.ValueKind == JsonValueKind.True)
                continue;

            var tag = rel.TryGetProperty("tag_name", out var tEl) ? tEl.GetString() ?? "" : "";
            var htmlUrl = rel.TryGetProperty("html_url", out var hEl) ? hEl.GetString() ?? "" : "";
            var notes = rel.TryGetProperty("body", out var bEl) ? bEl.GetString() ?? "" : "";
            DateTimeOffset? pub = rel.TryGetProperty("published_at", out var pEl) && DateTimeOffset.TryParse(pEl.GetString(), out var parsedDate)
                ? parsedDate
                : null;

            if (!rel.TryGetProperty("assets", out var assetsEl) || assetsEl.ValueKind != JsonValueKind.Array)
                continue;

            foreach (var asset in assetsEl.EnumerateArray())
            {
                var name = asset.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                if (!name.EndsWith(".msix", StringComparison.OrdinalIgnoreCase))
                    continue;

                var url = asset.TryGetProperty("browser_download_url", out var uEl) ? uEl.GetString() ?? "" : "";
                if (string.IsNullOrWhiteSpace(url))
                    continue;

                var m = MsixVersionRegex.Match(name);
                var version = m.Success ? m.Groups[1].Value : ExtractVersionFromTag(tag);

                // File names that do not encode a version (legacy 1.0.0.0 test builds) still
                // compete, but on their tag-derived version, and never beat an equal one.
                if (string.IsNullOrEmpty(bestVersion) || CompareVersions(version, bestVersion) > 0)
                {
                    bestVersion = version;
                    bestMsixName = name;
                    bestMsixUrl = url;
                    bestTag = tag;
                    bestHtmlUrl = htmlUrl;
                    bestNotes = notes;
                    bestPublished = pub;

                    // 1.0.2.0: also pick up the "<msix>.sha256" sidecar CI publishes
                    // in the SAME release so the client can verify the download.
                    bestMsixShaUrl = string.Empty;
                    foreach (var side in assetsEl.EnumerateArray())
                    {
                        var sideName = side.TryGetProperty("name", out var se) ? se.GetString() ?? string.Empty : string.Empty;
                        if (!sideName.Equals(name + ".sha256", StringComparison.OrdinalIgnoreCase))
                            continue;
                        var sideUrl = side.TryGetProperty("browser_download_url", out var sue) ? sue.GetString() ?? string.Empty : string.Empty;
                        if (!string.IsNullOrWhiteSpace(sideUrl))
                        {
                            bestMsixShaUrl = sideUrl;
                            break;
                        }
                    }
                }
                break; // only one .msix per release matters
            }
        }

        if (string.IsNullOrWhiteSpace(bestMsixUrl))
            return null;

        return new AppReleaseInfo
        {
            CurrentVersion = currentVersion,
            LatestTag = bestTag,
            LatestVersion = bestVersion,
            IsUpdateAvailable = CompareVersions(bestVersion, currentVersion) > 0,
            PublishedAt = bestPublished,
            ReleaseNotes = string.IsNullOrWhiteSpace(bestNotes) ? $"Signed Windows x64 MSIX release ({bestTag})." : bestNotes.Trim(),
            ReleasePageUrl = bestHtmlUrl,
            // Microsoft Store policy 10.2.5: products available in the Store are
            // installed and updated only through the Store. A packaged (Store or
            // side-loaded MSIX) build therefore gets no direct GitHub download
            // link from this code path; the UI points at the Store instead. An
            // unpackaged developer build keeps the GitHub MSIX link.
            MsixDownloadUrl = IsPackagedBuild() ? string.Empty : bestMsixUrl,
            MsixFileName = IsPackagedBuild() ? string.Empty : bestMsixName,
            // Same gate as the download URL: a packaged build never receives a
            // verifiable-download URL either (it must update via the Store).
            MsixSha256Url = IsPackagedBuild() ? string.Empty : bestMsixShaUrl
        };
    }

    // ---------- Verified download (1.0.2.0 supply-chain hardening) ----------

    /// <summary>
    /// Parses a sha256sum-style sidecar ("&lt;64 hex&gt;  &lt;filename&gt;" per line,
    /// possibly with comments) and returns the lowercase hex digest, or null.
    /// </summary>
    internal static string? ParseSha256Sidecar(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
                continue;

            var token = line.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[0];
            if (token.Length == 64 && token.All(Uri.IsHexDigit))
                return token.ToLowerInvariant();
        }
        return null;
    }

    /// <summary>
    /// Only https://github.com/.../release assets are ever downloaded for an
    /// update — a non-official or non-HTTPS URL fails closed.
    /// </summary>
    private static bool TryParseOfficialReleaseUrl(
        [NotNullWhen(true)] string? url,
        [NotNullWhen(true)] out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(url) ||
            !Uri.TryCreate(url, UriKind.Absolute, out var parsed) ||
            !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(parsed.Host, "github.com", StringComparison.OrdinalIgnoreCase) ||
            !parsed.AbsolutePath.Contains("/releases/download/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        uri = parsed;
        return true;
    }

    /// <inheritdoc />
    public async Task<OperationResult<string>> DownloadAndVerifyMsixAsync(string msixUrl, string sha256Url, CancellationToken ct = default)
    {
        if (!TryParseOfficialReleaseUrl(msixUrl, out var msixUri) ||
            !TryParseOfficialReleaseUrl(sha256Url, out var shaUri))
        {
            return OperationResult<string>.Fail(
                "The update URL is not an official https://github.com release asset — refusing to download.",
                "UNTRUSTED_URL");
        }

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMinutes(20));

            // 1. Fetch the digest CI published next to the package.
            string sidecar;
            using (var sideReq = new HttpRequestMessage(HttpMethod.Get, shaUri))
            {
                sideReq.Headers.TryAddWithoutValidation("User-Agent", "BECETTI-SECURITY-Updater/1.0");
                using var sideResp = await _http.SendAsync(sideReq, cts.Token).ConfigureAwait(false);
                if (!sideResp.IsSuccessStatusCode)
                {
                    return OperationResult<string>.Fail(
                        $"The published SHA-256 sidecar could not be downloaded (HTTP {(int)sideResp.StatusCode}) — refusing an unverified update.",
                        "SHA256_SIDECAR_MISSING");
                }
                sidecar = await sideResp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            }

            var expected = ParseSha256Sidecar(sidecar);
            if (expected is null)
            {
                return OperationResult<string>.Fail(
                    "The published SHA-256 sidecar did not contain a 64-character hex digest — refusing an unverified update.",
                    "SHA256_SIDECAR_INVALID");
            }

            // 2. Stream the MSIX to disk while hashing it incrementally.
            var fileName = Path.GetFileName(msixUri.LocalPath);
            if (string.IsNullOrWhiteSpace(fileName) || !fileName.EndsWith(".msix", StringComparison.OrdinalIgnoreCase))
                fileName = "BECETTI-SECURITY-update.msix";

            var dir = Path.Combine(Path.GetTempPath(), "BecettiSecurity", "updates");
            Directory.CreateDirectory(dir);
            var destPath = Path.Combine(dir, fileName);

            long totalBytes;
            string actual;
            using (var req = new HttpRequestMessage(HttpMethod.Get, msixUri))
            {
                req.Headers.TryAddWithoutValidation("User-Agent", "BECETTI-SECURITY-Updater/1.0");
                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    return OperationResult<string>.Fail(
                        $"The update package download failed (HTTP {(int)resp.StatusCode}).",
                        "DOWNLOAD_HTTP_ERROR");
                }

                await using var source = await resp.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
                await using var target = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

                var buffer = new byte[81920];
                totalBytes = 0;
                int read;
                while ((read = await source.ReadAsync(buffer.AsMemory(), cts.Token).ConfigureAwait(false)) > 0)
                {
                    await target.WriteAsync(buffer.AsMemory(0, read), cts.Token).ConfigureAwait(false);
                    sha.AppendData(buffer, 0, read);
                    totalBytes += read;
                }
                await target.FlushAsync(cts.Token).ConfigureAwait(false);
                actual = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
            }

            if (totalBytes == 0)
            {
                try { File.Delete(destPath); } catch { /* best effort */ }
                return OperationResult<string>.Fail("The downloaded update package was empty.", "DOWNLOAD_EMPTY");
            }

            // 3. Verify — mismatch deletes the file and fails closed.
            if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(destPath); } catch { /* best effort */ }
                return OperationResult<string>.Fail(
                    $"SHA-256 MISMATCH — the downloaded file is NOT the published artifact (expected {expected}, got {actual}). The file was deleted; do not install it.",
                    "HASH_MISMATCH");
            }

            return OperationResult<string>.Ok(
                destPath,
                $"SHA-256 verified ({actual}) — {fileName}, {totalBytes / (1024.0 * 1024.0):F1} MB.");
        }
        catch (OperationCanceledException)
        {
            return OperationResult<string>.Fail(
                ct.IsCancellationRequested ? "The update download was cancelled." : "The update download timed out.",
                ct.IsCancellationRequested ? "CANCELLED" : "TIMEOUT");
        }
        catch (Exception ex)
        {
            return OperationResult<string>.Fail($"The update download failed: {ex.Message}", "DOWNLOAD_ERROR");
        }
    }

    internal static int CompareVersions(string a, string b)
    {
        if (Version.TryParse(NormalizeVersion(a), out var va) && Version.TryParse(NormalizeVersion(b), out var vb))
            return va.CompareTo(vb);
        return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeVersion(string v)
    {
        var clean = (v ?? "0.0.0.0").TrimStart('v', 'V').Split('-')[0];
        var parts = clean.Split('.');
        return parts.Length switch
        {
            1 => $"{parts[0]}.0.0.0",
            2 => $"{parts[0]}.{parts[1]}.0.0",
            3 => $"{parts[0]}.{parts[1]}.{parts[2]}.0",
            _ => clean
        };
    }

    private static string ExtractVersionFromTag(string tag)
    {
        var m = Regex.Match(tag ?? string.Empty, "(\\d+\\.\\d+(?:\\.\\d+)?(?:\\.\\d+)?)");
        return m.Success ? m.Groups[1].Value : "1.0.0.0";
    }
}
