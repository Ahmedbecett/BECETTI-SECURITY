using System.Collections.ObjectModel;
using System.Linq;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Cloud Security page: API connection test, sign-in, file-reputation
/// checks, and the multi-device dashboard (every real device that has
/// checked in under the signed-in account). Only the file's SHA-256 hash is
/// sent for reputation checks — never the file itself.
/// </summary>
public sealed class CloudViewModel : ViewModelBase
{
    private static readonly string AppVersion = typeof(CloudViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.3.0";

    private readonly ICloudService _cloud;
    private readonly ISettingsService _settings;
    private readonly IEventLogService _events;

    private string _apiUrl = string.Empty;
    private string _email = string.Empty;
    private string _password = string.Empty;
    private string _connectionText = "Not configured";
    private string _accountText = "Not signed in";
    private string _reputationFilePath = string.Empty;
    private string _reputationText = "No reputation check run yet.";
    private bool _isSignedIn;
    private string _devicesStatusText = "Sign in to see devices on this account.";

    public CloudViewModel(ICloudService cloud, ISettingsService settings, IEventLogService events)
    {
        _cloud = cloud;
        _settings = settings;
        _events = events;
        ApiUrl = settings.Current.ApiBaseUrl;
        TestConnectionCommand = new RelayCommand(TestConnectionAsync);
        SaveApiUrlCommand = new RelayCommand(SaveApiUrlAsync);
        LoginCommand = new RelayCommand(LoginAsync);
        RegisterCommand = new RelayCommand(RegisterAsync);
        LogoutCommand = new RelayCommand(LogoutAsync);
        CheckReputationCommand = new RelayCommand(CheckReputationAsync);
        RefreshAccountCommand = new RelayCommand(RefreshAccountAsync);
        RefreshDevicesCommand = new RelayCommand(RefreshDevicesAsync, () => !IsBusy);
        RefreshWorkspacesCommand = new RelayCommand(RefreshWorkspacesAsync, () => !IsBusy);
        SwitchWorkspaceCommand = new RelayCommand(SwitchSelectedWorkspaceAsync,
            () => !IsBusy && SelectedWorkspace is { IsCurrent: false });
    }

    public RelayCommand TestConnectionCommand { get; }
    public RelayCommand SaveApiUrlCommand { get; }
    public RelayCommand LoginCommand { get; }
    public RelayCommand RegisterCommand { get; }
    public RelayCommand LogoutCommand { get; }
    public RelayCommand CheckReputationCommand { get; }
    public RelayCommand RefreshAccountCommand { get; }
    public RelayCommand RefreshDevicesCommand { get; }

    /// <summary>Reload the list of workspaces this account can reach.</summary>
    public RelayCommand RefreshWorkspacesCommand { get; }

    /// <summary>Switch to <see cref="SelectedWorkspace"/>.</summary>
    public RelayCommand SwitchWorkspaceCommand { get; }

    public ObservableCollection<DeviceSummary> Devices { get; } = new();

    /// <summary>
    /// Workspaces this account can work in. A consultant or MSSP analyst sees more
    /// than one here; a single-company customer sees exactly one and the UI can
    /// hide the switcher entirely.
    /// </summary>
    public ObservableCollection<WorkspaceSummary> Workspaces { get; } = new();

    public bool HasMultipleWorkspaces => Workspaces.Count > 1;

    private WorkspaceSummary? _selectedWorkspace;

    /// <summary>The workspace currently highlighted in the switcher.</summary>
    public WorkspaceSummary? SelectedWorkspace
    {
        get => _selectedWorkspace;
        set
        {
            if (SetProperty(ref _selectedWorkspace, value))
                SwitchWorkspaceCommand.RaiseCanExecuteChanged();
        }
    }

    public bool HasDevices => Devices.Count > 0;
    public string DevicesStatusText { get => _devicesStatusText; set => SetProperty(ref _devicesStatusText, value); }

    public string ApiUrl { get => _apiUrl; set => SetProperty(ref _apiUrl, value); }
    public string Email { get => _email; set => SetProperty(ref _email, value); }
    public string Password { get => _password; set => SetProperty(ref _password, value); }
    public string ConnectionText { get => _connectionText; set => SetProperty(ref _connectionText, value); }
    public string AccountText { get => _accountText; set => SetProperty(ref _accountText, value); }
    public string ReputationFilePath { get => _reputationFilePath; set => SetProperty(ref _reputationFilePath, value); }
    public string ReputationText { get => _reputationText; set => SetProperty(ref _reputationText, value); }
    public bool IsSignedIn { get => _isSignedIn; set => SetProperty(ref _isSignedIn, value); }

    public async Task SaveApiUrlAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        try
        {
            _settings.Current.ApiBaseUrl = ApiUrl.Trim();
            await _settings.SaveAsync();
            StatusMessage = "API URL saved. Test the connection to verify it.";
            await TestConnectionAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task TestConnectionAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var health = await _cloud.GetHealthAsync();
            if (health.Success && health.Value is not null)
            {
                ConnectionText = $"Connected — API {health.Value.Version}, server time {health.Value.ServerTime:u}";
                StatusMessage = "Cloud API is reachable.";
            }
            else
            {
                ConnectionText = "Not connected";
                ErrorMessage = health.Message;
            }

            await RefreshAccountAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Load every workspace the account can reach. Safe to call before sign-in:
    /// it simply leaves the list empty.
    /// </summary>
    public async Task RefreshWorkspacesAsync()
    {
        if (IsBusy || !IsSignedIn)
            return;

        IsBusy = true;
        try
        {
            var result = await _cloud.GetWorkspacesAsync();
            Workspaces.Clear();
            if (result.Success && result.Value is not null)
            {
                foreach (var w in result.Value)
                    Workspaces.Add(w);
            }

            // Keep the selection meaningful across a reload rather than losing it.
            SelectedWorkspace = Workspaces.FirstOrDefault(w => w.IsCurrent) ?? Workspaces.FirstOrDefault();
            OnPropertyChanged(nameof(HasMultipleWorkspaces));
            RefreshWorkspacesCommand.RaiseCanExecuteChanged();
            SwitchWorkspaceCommand.RaiseCanExecuteChanged();
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Switch to another workspace. The server rotates the session, so everything
    /// on screen belongs to the previous customer until this method reloads it —
    /// which is why the reload is not optional here.
    /// </summary>
    private async Task SwitchSelectedWorkspaceAsync() => await SwitchWorkspaceAsync(SelectedWorkspace);

    public async Task SwitchWorkspaceAsync(WorkspaceSummary? workspace)
    {
        if (IsBusy || workspace is null || workspace.IsCurrent)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var result = await _cloud.SwitchWorkspaceAsync(workspace.Id);
            if (!result.Success)
            {
                ErrorMessage = result.Message;
                return;
            }

            StatusMessage = result.Message;
            await _events.RecordAsync("cloud.workspace_switched",
                $"Switched workspace to {workspace.Name}", true);

            // Reload everything that is tenant-scoped. Leaving the previous
            // customer's devices on screen after a switch would be a data-leak
            // by accident, and the user cannot tell which customer they are in.
            Devices.Clear();
            OnPropertyChanged(nameof(HasDevices));
            await RefreshWorkspacesAsync();
            await RefreshDevicesAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task LoginAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var result = await _cloud.LoginAsync(Email.Trim(), Password);
            if (result.Success)
            {
                StatusMessage = result.Message;
                await _events.RecordAsync("cloud.login", "Signed in to cloud API", true);
            }
            else
            {
                ErrorMessage = result.Message;
                await _events.RecordAsync("cloud.login.failed", result.Message, false);
            }

            await RefreshAccountAsync();
            if (IsSignedIn)
                await RefreshWorkspacesAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RegisterAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var result = await _cloud.RegisterAsync(Email.Trim(), Password);
            if (result.Success)
            {
                StatusMessage = result.Message;
                await _events.RecordAsync("cloud.register", "Created cloud account", true);
            }
            else
            {
                ErrorMessage = result.Message;
                await _events.RecordAsync("cloud.register.failed", result.Message, false);
            }

            await RefreshAccountAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task LogoutAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var result = await _cloud.LogoutAsync();
            StatusMessage = result.Message;
            await RefreshAccountAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RefreshAccountAsync()
    {
        // Try/catch kept consistent with every other command method in this ViewModel:
        // RelayCommand.Execute only has try/finally, not try/catch, so an uncaught
        // exception here would otherwise surface as an unhandled exception on the UI
        // thread instead of a normal ErrorMessage.
        try
        {
            IsSignedIn = _cloud.IsAuthenticated;
            if (!_cloud.IsAuthenticated)
            {
                AccountText = "Not signed in";
                return;
            }

            var me = await _cloud.GetCurrentUserEmailAsync();
            AccountText = me.Success ? $"Signed in as {me.Value}" : "Session present, account details unavailable";

            await RefreshDevicesAsync();
        }
        catch (Exception ex)
        {
            AccountText = "Account details unavailable";
            ErrorMessage = $"Could not refresh account details: {ex.Message}";
        }
    }

    public async Task InitializeAsync()
    {
        await RefreshAccountAsync();
    }

    /// <summary>
    /// Sends a real heartbeat for this installation (so it shows up on the
    /// dashboard) and then refreshes the real device list from the server.
    /// </summary>
    public async Task RefreshDevicesAsync()
    {
        if (!_cloud.IsAuthenticated)
        {
            Devices.Clear();
            OnPropertyChanged(nameof(HasDevices));
            DevicesStatusText = "Sign in to see devices on this account.";
            RefreshDevicesCommand.RaiseCanExecuteChanged();
            return;
        }

        try
        {
            var heartbeat = await _cloud.SendDeviceHeartbeatAsync(Environment.MachineName, "Windows", AppVersion);
            if (!heartbeat.Success)
                DevicesStatusText = $"Could not update this device's check-in: {heartbeat.Message}";

            var devices = await _cloud.GetDevicesAsync();
            if (devices.Success && devices.Value is not null)
            {
                Devices.Clear();
                foreach (var device in devices.Value)
                    Devices.Add(device);

                DevicesStatusText = Devices.Count switch
                {
                    0 => "No devices have checked in yet.",
                    1 => "1 device on this account.",
                    _ => $"{Devices.Count} devices on this account."
                };
            }
            else if (heartbeat.Success)
            {
                DevicesStatusText = $"Could not load devices: {devices.Message}";
            }
        }
        catch (Exception ex)
        {
            DevicesStatusText = $"Could not load devices: {ex.Message}";
        }
        finally
        {
            OnPropertyChanged(nameof(HasDevices));
            RefreshDevicesCommand.RaiseCanExecuteChanged();
        }
    }

    /// <summary>Removes a device from the dashboard. Called from the page's code-behind with the clicked row's DeviceSummary.</summary>
    public async Task RemoveDeviceAsync(DeviceSummary device)
    {
        if (IsBusy)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var result = await _cloud.RemoveDeviceAsync(device.DeviceId);
            if (result.Success)
            {
                StatusMessage = $"Removed {device.DeviceName} from this account.";
                await _events.RecordAsync("cloud.device.remove", $"Removed device {device.DeviceName}", true);
                await RefreshDevicesAsync();
            }
            else
            {
                ErrorMessage = result.Message;
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task CheckReputationAsync()
    {
        if (IsBusy)
            return;

        if (string.IsNullOrWhiteSpace(ReputationFilePath) || !File.Exists(ReputationFilePath))
        {
            ErrorMessage = "Choose an existing file to check.";
            return;
        }

        IsBusy = true;
        ClearMessages();
        try
        {
            ReputationText = "Hashing file locally...";
            var sha256 = await FileHashService.ComputeSha256Async(ReputationFilePath);
            ReputationText = $"SHA-256: {sha256}\nAsking cloud API...";

            var result = await _cloud.CheckReputationAsync(sha256);
            if (result.Success && result.Value is not null)
            {
                var v = result.Value;
                ReputationText = $"Verdict: {v.Verdict}\nSource: {v.Source}\nDetail: {v.Detail ?? "—"}\nChecked: {v.CheckedAt:u}";
                await _events.RecordAsync("cloud.reputation", $"Reputation check: {v.Verdict} ({v.Source})", true, sha256);
            }
            else
            {
                ReputationText = "Reputation check failed.";
                ErrorMessage = result.Message;
                await _events.RecordAsync("cloud.reputation.failed", result.Message, false, sha256);
            }
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Could not hash the file: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }
}
