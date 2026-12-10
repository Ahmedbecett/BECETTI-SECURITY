using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Autonomous &amp; Self-Healing defense hub: micro-snapshot rollback,
/// behavioural biometrics, TPM-bound identity, incident-response packs and
/// the decentralised threat mesh — five cards, one page. Dynamic status text
/// follows the app's existing English-status convention; static chrome is
/// localised through the resw catalogs.
/// </summary>
public sealed class AutonomousDefenseViewModel : ViewModelBase
{
    private readonly ISelfHealingService _selfHeal;
    private readonly IBehavioralBiometricsService _behavior;
    private readonly ITpmBindingService _tpm;
    private readonly IIncidentResponseService _dfir;
    private readonly IThreatGossipService _mesh;
    private readonly ISettingsService _settings;

    private bool _selfHealEnabled;
    private bool _biometricsEnabled;
    private bool _behavioralLockEnabled;
    private bool _meshEnabled;
    private string _selfHealStatus = "Not checked yet.";
    private string _biometricsStatus = "Not checked yet.";
    private string _tpmStatus = "Not checked yet.";
    private string _dfirStatus = "No pack collected yet.";
    private string _meshStatus = "Mesh is off.";
    private string _similarityText = "—";
    private string _incidentCaseId = "INC-" + DateTime.Now.ToString("yyyyMMdd");
    private string? _lastPackDirectory;
    private long _lastTypingTick;

    private readonly Microsoft.UI.Dispatching.DispatcherQueue? _uiQueue =
        Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();

    public AutonomousDefenseViewModel(
        ISelfHealingService selfHeal,
        IBehavioralBiometricsService behavior,
        ITpmBindingService tpm,
        IIncidentResponseService dfir,
        IThreatGossipService mesh,
        ISettingsService settings)
    {
        _selfHeal = selfHeal;
        _behavior = behavior;
        _tpm = tpm;
        _dfir = dfir;
        _mesh = mesh;
        _settings = settings;

        TakeSnapshotCommand = new RelayCommand(TakeSnapshotAsync, () => !IsBusy);
        VerifySnapshotCommand = new RelayCommand(VerifySnapshotAsync, () => !IsBusy);
        RestoreSnapshotCommand = new RelayCommand(RestoreSnapshotAsync, () => !IsBusy);
        EnrollBehaviorCommand = new RelayCommand(EnrollBehaviorAsync, () => !IsBusy);
        TpmProbeCommand = new RelayCommand(ProbeTpmAsync, () => !IsBusy);
        TpmRoundtripCommand = new RelayCommand(TpmRoundtripAsync, () => !IsBusy);
        CollectIncidentCommand = new RelayCommand(CollectIncidentAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(IncidentCaseId));
        VerifyIncidentCommand = new RelayCommand(VerifyIncidentAsync, () => !IsBusy && !string.IsNullOrEmpty(_lastPackDirectory));
        MeshToggleCommand = new RelayCommand(ToggleMeshAsync, () => !IsBusy);

        _selfHealEnabled = settings.Current.SelfHealEnabled;
        _biometricsEnabled = settings.Current.BehavioralBiometricsEnabled;
        _behavioralLockEnabled = settings.Current.BehavioralLockOnAnomaly;
        _meshEnabled = settings.Current.ThreatMeshEnabled;

        _mesh.IoCReceived += (_, ioc) =>
            _uiQueue?.TryEnqueue(() =>
            {
                MeshIoCs.Insert(0, ioc);
                MeshStatus = $"Received {MeshIoCs.Count} IoC(s) from peer {ioc.SourcePeer}.";
            });
    }

    // ---------------- commands ----------------
    public RelayCommand TakeSnapshotCommand { get; }
    public RelayCommand VerifySnapshotCommand { get; }
    public RelayCommand RestoreSnapshotCommand { get; }
    public RelayCommand EnrollBehaviorCommand { get; }
    public RelayCommand TpmProbeCommand { get; }
    public RelayCommand TpmRoundtripCommand { get; }
    public RelayCommand CollectIncidentCommand { get; }
    public RelayCommand VerifyIncidentCommand { get; }
    public RelayCommand MeshToggleCommand { get; }

    // ---------------- self-healing ----------------
    public bool SelfHealEnabled
    {
        get => _selfHealEnabled;
        set
        {
            if (SetProperty(ref _selfHealEnabled, value))
            {
                _settings.Current.SelfHealEnabled = value;
                _ = _settings.SaveAsync();
            }
        }
    }

    public string SelfHealStatus { get => _selfHealStatus; private set => SetProperty(ref _selfHealStatus, value); }

    // ---------------- biometrics ----------------
    public bool BiometricsEnabled
    {
        get => _biometricsEnabled;
        set
        {
            if (SetProperty(ref _biometricsEnabled, value))
            {
                _settings.Current.BehavioralBiometricsEnabled = value;
                _ = _settings.SaveAsync();
            }
        }
    }

    public bool BehavioralLockEnabled
    {
        get => _behavioralLockEnabled;
        set
        {
            if (SetProperty(ref _behavioralLockEnabled, value))
            {
                _settings.Current.BehavioralLockOnAnomaly = value;
                _ = _settings.SaveAsync();
            }
        }
    }

    public string BiometricsStatus { get => _biometricsStatus; private set => SetProperty(ref _biometricsStatus, value); }
    public string SimilarityText { get => _similarityText; private set => SetProperty(ref _similarityText, value); }

    // ---------------- TPM ----------------
    public string TpmStatus { get => _tpmStatus; private set => SetProperty(ref _tpmStatus, value); }

    // ---------------- DFIR ----------------
    public string IncidentCaseId { get => _incidentCaseId; set => SetProperty(ref _incidentCaseId, value); }
    public string DfirStatus { get => _dfirStatus; private set => SetProperty(ref _dfirStatus, value); }

    // ---------------- mesh ----------------
    public bool MeshEnabled
    {
        get => _meshEnabled;
        set => SetProperty(ref _meshEnabled, value);
    }

    public string MeshStatus { get => _meshStatus; private set => SetProperty(ref _meshStatus, value); }
    public ObservableCollection<MeshIoC> MeshIoCs { get; } = new();

    // ---------------- lifecycle ----------------
    public async Task LoadAsync()
    {
        if (IsBusy)
            return;
        IsBusy = true;
        ClearMessages();
        try
        {
            var snaps = await _selfHeal.GetSnapshotsAsync();
            SelfHealStatus = snaps.Count == 0
                ? "No micro-snapshot yet — take one now."
                : $"Latest snapshot {snaps[0].Id} ({snaps[0].Entries.Count} items) — {snaps.Count} kept.";

            BiometricsStatus = _behavior.HasBaseline
                ? DescribeBaseline()
                : "No behavioural baseline enrolled yet — type in the sample box, then enroll.";

            var tpm = await _tpm.GetStatusAsync();
            TpmStatus = tpm.Summary;

            foreach (var ioc in _mesh.Received)
                MeshIoCs.Add(ioc);
            MeshStatus = _mesh.IsRunning
                ? $"Running as peer {_mesh.LocalPeerId} — {MeshIoCs.Count} IoC(s) stored."
                : MeshEnabled ? "Start the mesh from the toggle." : "Mesh is off.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    // ---------------- self-healing actions ----------------
    private async Task TakeSnapshotAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var result = await _selfHeal.TakeSnapshotAsync("manual");
            SelfHealStatus = result.Success
                ? $"Snapshot {result.Value!.Id} taken ({result.Value.Entries.Count} items)."
                : result.Message;
        }
        finally { IsBusy = false; }
    }

    private async Task VerifySnapshotAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var result = await _selfHeal.VerifyLatestAsync();
            SelfHealStatus = result.Success ? result.Message : result.Message;
        }
        finally { IsBusy = false; }
    }

    private async Task RestoreSnapshotAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var result = await _selfHeal.RestoreLatestAsync();
            SelfHealStatus = result.Success ? result.Message : result.Message;
        }
        finally { IsBusy = false; }
    }

    // ---------------- biometrics actions ----------------
    /// <summary>Called by the sample TextBox KeyDown — records inter-key rhythm.</summary>
    public void RecordTypingKey()
    {
        var now = Environment.TickCount64;
        if (_lastTypingTick != 0)
            _behavior.RecordTypingInterval((int)(now - _lastTypingTick));
        _lastTypingTick = now;

        var similarity = _behavior.EvaluateCurrent();
        SimilarityText = similarity < 0 ? "—" : similarity.ToString();
    }

    private async Task EnrollBehaviorAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var result = _behavior.EnrollFromBuffers();
            if (!result.Success)
            {
                BiometricsStatus = result.Message;
                return;
            }

            await _behavior.SaveAsync();
            BiometricsEnabled = true;
            BiometricsStatus = DescribeBaseline();
        }
        finally { IsBusy = false; }
    }

    private string DescribeBaseline()
    {
        var b = _behavior.Baseline;
        if (b is null)
            return "No behavioural baseline enrolled yet.";
        var parts = new List<string>();
        if (b.Keystrokes is not null)
            parts.Add($"typing μ={b.Keystrokes.Mean:0}ms (n={b.Keystrokes.SampleCount})");
        if (b.Mouse is not null)
            parts.Add($"mouse μ={b.Mouse.Mean:0}px/s (n={b.Mouse.SampleCount})");
        return parts.Count == 0 ? "Baseline empty." : "Baseline: " + string.Join(", ", parts) + ".";
    }

    // ---------------- TPM actions ----------------
    private async Task ProbeTpmAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var status = await _tpm.GetStatusAsync();
            TpmStatus = status.Summary;
        }
        finally { IsBusy = false; }
    }

    private async Task TpmRoundtripAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var secret = System.Text.Encoding.UTF8.GetBytes("becetti-device-token-" + Guid.NewGuid().ToString("N"));
            var sealedResult = await _tpm.SealAsync(secret);
            if (!sealedResult.Success)
            {
                TpmStatus = sealedResult.Message;
                return;
            }

            var unsealed = await _tpm.UnsealAsync(sealedResult.Value!);
            var bound = sealedResult.Value!;
            TpmStatus = unsealed.Success && unsealed.Value is { } roundtrip && bound.SequenceEqual(roundtrip)
                ? $"Seal/unseal round-trip OK ({bound.Length} bytes bound to this motherboard)."
                : unsealed.Message;
        }
        finally { IsBusy = false; }
    }

    // ---------------- DFIR actions ----------------
    private async Task CollectIncidentAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            var result = await _dfir.CollectAsync(IncidentCaseId);
            if (!result.Success || result.Value is null)
            {
                DfirStatus = result.Message;
                return;
            }

            _lastPackDirectory = result.Value.PackDirectory;
            DfirStatus = $"{result.Value.Manifest.Items.Count} evidence files sealed → {result.Value.PackDirectory}";
            OnPropertyChanged(nameof(VerifyIncidentCommand));
            VerifyIncidentCommand.RaiseCanExecuteChanged();
        }
        finally { IsBusy = false; }
    }

    private async Task VerifyIncidentAsync()
    {
        if (IsBusy || _lastPackDirectory is null) return;
        IsBusy = true;
        try
        {
            var result = await _dfir.VerifyPackAsync(_lastPackDirectory);
            DfirStatus = result.Success
                ? (result.Value!.Intact
                    ? $"Verified: chain intact. Root {result.Value.RootDigest[..16]}…"
                    : $"TAMPER DETECTED: {string.Join("; ", result.Value.Problems)}")
                : result.Message;
        }
        finally { IsBusy = false; }
    }

    // ---------------- mesh actions ----------------
    private async Task ToggleMeshAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            if (MeshEnabled && !_mesh.IsRunning)
            {
                var started = _mesh.Start();
                MeshStatus = started.Success
                    ? $"Running as peer {_mesh.LocalPeerId} — listening on UDP {ThreatGossipService.Port}."
                    : started.Message;
                if (!started.Success)
                    MeshEnabled = false;
            }
            else if (!MeshEnabled && _mesh.IsRunning)
            {
                _mesh.Stop();
                MeshStatus = "Mesh stopped.";
            }
            else
            {
                MeshStatus = _mesh.IsRunning ? $"Running as peer {_mesh.LocalPeerId}." : "Mesh is off.";
            }

            _settings.Current.ThreatMeshEnabled = MeshEnabled;
            await _settings.SaveAsync();
        }
        finally { IsBusy = false; }
    }
}
