using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Becetti.Security.App.Services;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// SOC dashboard grid data (reference design cards A–F).
///
/// Every number here is computed from real streams only:
///   * real-time YARA guard events (files scanned / threats blocked),
///   * threat-intel lookup history (real verdicts),
///   * outbound radar snapshots (real TCP connections + ipwho.is GeoIP),
///   * LAN discovery (real ICMP/ARP sweep of the local subnet).
/// Streams with no historical source (e.g. per-period network byte counters)
/// are reported as N/A with the reason — never invented.
/// </summary>
public sealed partial class DashboardViewModel
{
    // ─────────────────────────────────────────────── A. Traffic Overview ────
    public ObservableCollection<TrafficBucket> TrafficBuckets { get; } = new();

    /// <summary>Accumulated radar snapshots (real scans performed while the page is open).</summary>
    private readonly List<(DateTimeOffset At, int Connections, int FeedMatches)> _connectionSnapshots = new();

    private void RebuildTrafficBuckets()
    {
        TrafficBuckets.Clear();
        var now = DateTimeOffset.Now;
        int count;
        Func<int, DateTimeOffset> startOf;
        Func<int, DateTimeOffset> endOf;
        Func<int, string> label;

        switch (ChartRangeIndex)
        {
            case 1: // Daily — last 14 days
                count = 14;
                startOf = i => now.AddDays(-i).Date;
                endOf = i => now.AddDays(-i).Date.AddDays(1);
                label = i => now.AddDays(-i).ToString("dd MMM");
                break;
            case 2: // Weekly — last 8 weeks
                count = 8;
                startOf = i => now.AddDays(-7 * i).Date;
                endOf = i => now.AddDays(-7 * i).Date.AddDays(7);
                label = i => $"W-{i}";
                break;
            case 3: // Monthly — last 12 months
                count = 12;
                startOf = i => new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, now.Offset).AddMonths(-i);
                endOf = i => new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, now.Offset).AddMonths(-i + 1);
                label = i => now.AddMonths(-i).ToString("MMM yy");
                break;
            case 4: // Yearly — last 5 years
                count = 5;
                startOf = i => new DateTimeOffset(now.Year, 1, 1, 0, 0, 0, now.Offset).AddYears(-i);
                endOf = i => new DateTimeOffset(now.Year, 1, 1, 0, 0, 0, now.Offset).AddYears(-i + 1);
                label = i => (now.Year - i).ToString();
                break;
            default: // Hourly — last 24 hours
                count = 24;
                startOf = i => now.AddHours(-i);
                endOf = i => now.AddHours(-i + 1);
                label = i => now.AddHours(-i).ToString("HH:00");
                break;
        }

        for (int i = count - 1; i >= 0; i--)
        {
            var from = startOf(i);
            var to = endOf(i);
            int scanned = 0, blocked = 0, detections = 0, suspicious = 0, connections = 0;

            foreach (var e in _recentGuardEvents)
            {
                if (e.Timestamp >= from && e.Timestamp < to)
                {
                    scanned++;
                    if (e.ThreatDetected) { blocked++; detections++; }
                }
            }
            foreach (var r in _recentLookups)
            {
                if (r.Timestamp >= from && r.Timestamp < to)
                {
                    scanned++;
                    switch (r.Verdict)
                    {
                        case ThreatIntelVerdict.Malicious: blocked++; detections++; break;
                        case ThreatIntelVerdict.Suspicious: suspicious++; break;
                    }
                }
            }
            foreach (var snap in _connectionSnapshots)
            {
                if (snap.At >= from && snap.At < to)
                {
                    connections += snap.Connections;
                    detections += snap.FeedMatches;
                }
            }

            TrafficBuckets.Add(new TrafficBucket
            {
                Label = label(i),
                Scanned = scanned,
                Blocked = blocked,
                Detections = detections,
                Suspicious = suspicious,
                Connections = connections
            });
        }
    }

    // ──────────────────────────────────────────────────── B. Threat Types ────
    // SeveritySlices (the donut) is rebuilt by RebuildSeveritySlices in
    // DashboardViewModel.Bento.cs — the SOC grid extends it to five levels.

    // ──────────────────────────────────────────────────── C. Focused View ────
    private int _quarantinedCount;
    public int QuarantinedCount { get => _quarantinedCount; set => SetProperty(ref _quarantinedCount, value); }

    private string _focusedIncidentsText = "N/A";
    private string _focusedShareText = "N/A";
    private string _focusedDeltaText = "N/A";
    private string _focusedTrendText = "—";
    private string _focusedOpenText = "N/A";
    private string _focusedResolvedText = "N/A";
    private string _focusedMethodNote = "Definitions: open = detections not auto-quarantined; resolved = auto-quarantined; delta = current vs previous equal-length window (same real streams).";

    public string FocusedIncidentsText { get => _focusedIncidentsText; set => SetProperty(ref _focusedIncidentsText, value); }
    public string FocusedShareText { get => _focusedShareText; set => SetProperty(ref _focusedShareText, value); }
    public string FocusedDeltaText { get => _focusedDeltaText; set => SetProperty(ref _focusedDeltaText, value); }
    public string FocusedTrendText { get => _focusedTrendText; set => SetProperty(ref _focusedTrendText, value); }
    public string FocusedOpenText { get => _focusedOpenText; set => SetProperty(ref _focusedOpenText, value); }
    public string FocusedResolvedText { get => _focusedResolvedText; set => SetProperty(ref _focusedResolvedText, value); }
    public string FocusedMethodNote { get => _focusedMethodNote; set => SetProperty(ref _focusedMethodNote, value); }

    private void RebuildFocusedView()
    {
        int total = 0, resolved = 0, previous = 0;
        var now = DateTimeOffset.UtcNow;

        // Current window = since the oldest record we hold (bounded to 30 days),
        // previous window = the equally long span before it.
        var stamps = _recentGuardEvents.Select(e => (e.Timestamp, e.ThreatDetected, e.AutoQuarantined))
            .Concat(_recentLookups.Select(r => (r.Timestamp,
                r.Verdict is ThreatIntelVerdict.Malicious or ThreatIntelVerdict.Suspicious,
                false)))
            .ToList();
        if (stamps.Count == 0)
        {
            FocusedIncidentsText = "0";
            FocusedShareText = "0%";
            FocusedDeltaText = "N/A — no prior window";
            FocusedTrendText = "—";
            FocusedOpenText = "0";
            FocusedResolvedText = "0";
            return;
        }

        var newest = stamps.Max(s => s.Timestamp);
        var oldest = stamps.Min(s => s.Timestamp);
        var window = newest - oldest;
        if (window <= TimeSpan.Zero) window = TimeSpan.FromHours(1);
        var mid = newest - window;

        foreach (var s in stamps)
        {
            if (s.Timestamp > mid && s.Timestamp <= newest)
            {
                if (s.Item2) total++;
                if (s.Item3) resolved++;
            }
            else if (s.Timestamp <= mid && s.Timestamp > mid - window)
            {
                if (s.Item2) previous++;
            }
        }

        int open = Math.Max(0, total - resolved);
        FocusedIncidentsText = total.ToString();
        FocusedShareText = stamps.Count == 0 ? "0%" : $"{Math.Round(100.0 * total / stamps.Count, 1)}%";
        FocusedDeltaText = previous == 0
            ? (total == 0 ? "0 vs 0" : $"+{total} vs 0")
            : $"{(total - previous >= 0 ? "+" : "")}{total - previous} vs {previous}";
        FocusedTrendText = total > previous ? "▲ rising" : total < previous ? "▼ falling" : "► stable";
        FocusedOpenText = open.ToString();
        FocusedResolvedText = resolved.ToString();
    }

    // ─────────────────────────────────────────────────── E. Top Countries ────
    public ObservableCollection<TopCountryRow> TopCountries { get; } = new();
    private readonly Dictionary<string, int> _previousCountryConnections = new(StringComparer.OrdinalIgnoreCase);

    private void RebuildTopCountries()
    {
        TopCountries.Clear();
        if (_radarReport is not { } rep) return;

        int totalConns = Math.Max(1, rep.TotalExternalConnections);
        foreach (var group in rep.Connections
                     .GroupBy(c => c.Country, StringComparer.OrdinalIgnoreCase)
                     .OrderByDescending(g => g.Count())
                     .Take(8))
        {
            int conns = group.Count();
            int events = group.Count(c => c.IsThreatFeedMatch);
            var any = group.First();
            string trend = "—";
            if (_previousCountryConnections.TryGetValue(group.Key, out var prev))
            {
                trend = conns > prev ? "▲" : conns < prev ? "▼" : "►";
            }
            var row = new TopCountryRow
            {
                Flag = WorldGeoData.FlagEmoji(any.CountryCode.Length == 2 ? any.CountryCode
                    : WorldGeoData.Countries.FirstOrDefault(s => s.Name.StartsWith(group.Key, StringComparison.OrdinalIgnoreCase))?.Iso2 ?? ""),
                Country = group.Key,
                Connections = conns,
                Events = events,
                PercentText = $"{Math.Round(100.0 * conns / totalConns, 1)}%",
                BarWidth = Math.Max(4, Math.Round(220.0 * conns / totalConns)),
                SeverityText = events > 0 ? "Critical" : conns >= 50 ? "Medium" : "Low",
                Trend = trend
            };
            TopCountries.Add(row);
            _previousCountryConnections[group.Key] = conns;
        }
    }

    // ────────────────────────────────────────────────── F. Active Devices ────
    public ObservableCollection<ActiveDeviceRow> ActiveDevices { get; } = new();
    public ObservableCollection<ActiveDeviceRow> FilteredActiveDevices { get; } = new();

    private string _deviceSearchText = string.Empty;
    private string _deviceStatusFilter = "All";
    private int _devicePage;
    public const int DevicePageSize = 10;

    public string DeviceSearchText
    {
        get => _deviceSearchText;
        set { SetProperty(ref _deviceSearchText, value); _devicePage = 0; ApplyDeviceFilter(); }
    }

    public string DeviceStatusFilter
    {
        get => _deviceStatusFilter;
        set { SetProperty(ref _deviceStatusFilter, value); _devicePage = 0; ApplyDeviceFilter(); }
    }

    public string DevicePageLabel => $"Page {_devicePage + 1} / {Math.Max(1, (int)Math.Ceiling(FilteredActiveDevices.Count / (double)DevicePageSize))} · {FilteredActiveDevices.Count} device(s)";

    public void NextDevicePage()
    {
        if ((_devicePage + 1) * DevicePageSize < FilteredActiveDevices.Count) { _devicePage++; ApplyDeviceFilter(); }
    }

    public void PrevDevicePage()
    {
        if (_devicePage > 0) { _devicePage--; ApplyDeviceFilter(); }
    }

    private readonly Dictionary<string, DateTimeOffset> _deviceFirstSeen = new(StringComparer.OrdinalIgnoreCase);

    private async Task RebuildActiveDevicesAsync()
    {
        ActiveDevices.Clear();

        // This host — real local identity.
        var sys = App.Services.GetRequiredService<ISystemInfoService>();
        string hostName = Environment.MachineName;
        string localIp = "N/A (see Network Monitor)";
        try
        {
            var info = await sys.GetDeviceInfoAsync();
            if (info.Success && info.Value is not null && !string.IsNullOrWhiteSpace(info.Value.DeviceName))
                hostName = info.Value.DeviceName;
        }
        catch { /* keep Environment.MachineName */ }
        try
        {
            var addrs = System.Net.Dns.GetHostAddresses(System.Net.Dns.GetHostName());
            var v4 = addrs.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
            if (v4 is not null) localIp = v4.ToString();
        }
        catch { /* honest N/A above */ }

        var now = DateTimeOffset.UtcNow;
        if (!_deviceFirstSeen.ContainsKey(hostName)) _deviceFirstSeen[hostName] = now;

        int hostAlerts = _radarReport?.Connections.Count(c => c.IsThreatFeedMatch) ?? 0;
        ActiveDevices.Add(new ActiveDeviceRow
        {
            AssetName = hostName,
            DeviceType = "This device",
            IpAddress = localIp,
            SeverityText = hostAlerts > 0 ? "Critical" : "Informational",
            SecurityStatus = hostAlerts > 0 ? "Threat-feed match on a live connection" : "Monitored · no active alerts",
            LastActiveText = now.ToString("yyyy-MM-dd HH:mm:ss"),
            FirstDetectedText = _deviceFirstSeen[hostName].ToString("yyyy-MM-dd HH:mm:ss"),
            TimeDetectedUtcText = now.ToString("yyyy-MM-dd HH:mm:ss"),
            Alerts = hostAlerts,
            AssociatedAssets = "Primary workstation",
            ActionLabel = "Details"
        });

        // LAN devices — real ICMP/ARP discovery (may be empty offline: honest).
        try
        {
            var lan = App.Services.GetRequiredService<ILanDiscoveryService>();
            var report = await lan.ScanLocalNetworkAndPortsAsync(activePingSweep: true);
            if (report.Success && report.Value is { } lanReport)
            {
                foreach (var d in lanReport.Devices.Take(40))
                {
                    if (!_deviceFirstSeen.TryGetValue(d.IpAddress, out var first))
                    {
                        first = lanReport.AuditedAt;
                        _deviceFirstSeen[d.IpAddress] = first;
                    }
                    ActiveDevices.Add(new ActiveDeviceRow
                    {
                        AssetName = string.IsNullOrWhiteSpace(d.Hostname) ? d.IpAddress : d.Hostname,
                        DeviceType = d.Vendor,
                        IpAddress = d.IpAddress,
                        SeverityText = "Informational",
                        SecurityStatus = d.RespondedToPing ? "Online (ICMP)" : "Seen in ARP cache",
                        LastActiveText = lanReport.AuditedAt.ToString("yyyy-MM-dd HH:mm:ss"),
                        FirstDetectedText = first.ToString("yyyy-MM-dd HH:mm:ss"),
                        TimeDetectedUtcText = lanReport.AuditedAt.ToString("yyyy-MM-dd HH:mm:ss"),
                        Alerts = 0,
                        AssociatedAssets = d.MacAddress,
                        ActionLabel = "Details"
                    });
                }
            }
        }
        catch
        {
            // Offline / restricted networks: the table shows this host only — honest.
        }

        ApplyDeviceFilter();
    }

    private void ApplyDeviceFilter()
    {
        IEnumerable<ActiveDeviceRow> q = ActiveDevices;
        if (!string.IsNullOrWhiteSpace(_deviceSearchText))
        {
            var term = _deviceSearchText.Trim();
            q = q.Where(d => d.AssetName.Contains(term, StringComparison.OrdinalIgnoreCase)
                          || d.IpAddress.Contains(term, StringComparison.OrdinalIgnoreCase)
                          || d.DeviceType.Contains(term, StringComparison.OrdinalIgnoreCase)
                          || d.SecurityStatus.Contains(term, StringComparison.OrdinalIgnoreCase));
        }
        if (!string.Equals(_deviceStatusFilter, "All", StringComparison.OrdinalIgnoreCase))
            q = q.Where(d => d.SeverityText.Equals(_deviceStatusFilter, StringComparison.OrdinalIgnoreCase));

        var sorted = q.OrderBy(d => d.AssetName, StringComparer.OrdinalIgnoreCase).ToList();
        var page = sorted.Skip(_devicePage * DevicePageSize).Take(DevicePageSize).ToList();

        FilteredActiveDevices.Clear();
        foreach (var row in page) FilteredActiveDevices.Add(row);
        OnPropertyChanged(nameof(DevicePageLabel));
    }
}

/// <summary>One period of the traffic overview chart (real streams only).</summary>
public sealed class TrafficBucket
{
    public string Label { get; init; } = string.Empty;
    public int Scanned { get; init; }
    public int Blocked { get; init; }
    public int Detections { get; init; }
    public int Suspicious { get; init; }
    public int Connections { get; init; }
}

/// <summary>One row of the Top Countries card.</summary>
public sealed class TopCountryRow
{
    public string Flag { get; init; } = string.Empty;
    public string Country { get; init; } = string.Empty;
    public int Connections { get; init; }
    public int Events { get; init; }
    public string PercentText { get; init; } = string.Empty;
    public double BarWidth { get; init; }
    public string SeverityText { get; init; } = "Informational";
    public string Trend { get; init; } = "—";
}

/// <summary>One row of the Active Devices table (real host + LAN discovery).</summary>
public sealed class ActiveDeviceRow
{
    public string AssetName { get; init; } = string.Empty;
    public string DeviceType { get; init; } = string.Empty;
    public string IpAddress { get; init; } = string.Empty;
    public string SeverityText { get; init; } = "Informational";
    public string SecurityStatus { get; init; } = string.Empty;
    public string LastActiveText { get; init; } = string.Empty;
    public string FirstDetectedText { get; init; } = string.Empty;
    public string TimeDetectedUtcText { get; init; } = string.Empty;
    public int Alerts { get; init; }
    public string AssociatedAssets { get; init; } = string.Empty;
    public string ActionLabel { get; init; } = "Details";
}
