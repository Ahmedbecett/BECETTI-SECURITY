using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Text;
using Microsoft.UI.Dispatching;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Embedded PowerShell/CMD console (Kali-style terminal page) inside the app.
/// Runs commands as local processes and streams output to the UI.
/// </summary>
public sealed class PowerShellConsoleViewModel : ViewModelBase
{
    private readonly DispatcherQueue? _dispatcher;
    private readonly StringBuilder _outputBuffer = new();
    private readonly object _bufferLock = new();
    private Process? _currentProcess;
    private CancellationTokenSource? _cts;
    private int _historyIndex = -1;

    private string _commandText = string.Empty;
    private string _outputText = string.Empty;
    private string _workingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    private bool _isRunning;
    private string _selectedShell = "PowerShell";
    private string _exitCodeText = string.Empty;
    private int _commandCount;

    private const int MaxOutputChars = 200_000;

    public PowerShellConsoleViewModel()
    {
        _dispatcher = DispatcherQueue.GetForCurrentThread();
        RunCommand = new RelayCommand(RunAsync, () => !IsRunning && !string.IsNullOrWhiteSpace(CommandText));
        StopCommand = new RelayCommand(StopAsync, () => IsRunning);
        ClearCommand = new RelayCommand(ClearAsync);
        CopyOutputCommand = new RelayCommand(CopyOutputAsync, () => !string.IsNullOrWhiteSpace(OutputText));

        AppendSystemLine("BECETTI SECURITY Terminal");
        AppendSystemLine("PowerShell / CMD console embedded inside the app. Type a command and press Run (or Enter).");
        AppendSystemLine($"Shell: {SelectedShell} | Working directory: {WorkingDirectory}");
        AppendSystemLine(new string('─', 72));
    }

    public RelayCommand RunCommand { get; }
    public RelayCommand StopCommand { get; }
    public RelayCommand ClearCommand { get; }
    public RelayCommand CopyOutputCommand { get; }

    public ObservableCollection<string> CommandHistory { get; } = new();

    public IReadOnlyList<string> ShellOptions { get; } = new[] { "PowerShell", "CMD" };

    public string CommandText
    {
        get => _commandText;
        set
        {
            if (SetProperty(ref _commandText, value))
                RunCommand.RaiseCanExecuteChanged();
        }
    }

    public string OutputText
    {
        get => _outputText;
        private set
        {
            if (SetProperty(ref _outputText, value))
                CopyOutputCommand.RaiseCanExecuteChanged();
        }
    }

    public string WorkingDirectory
    {
        get => _workingDirectory;
        set => SetProperty(ref _workingDirectory, value);
    }

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (SetProperty(ref _isRunning, value))
            {
                RunCommand.RaiseCanExecuteChanged();
                StopCommand.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(CanType));
            }
        }
    }

    public bool CanType => !IsRunning;

    public string SelectedShell
    {
        get => _selectedShell;
        set
        {
            if (SetProperty(ref _selectedShell, value))
            {
                AppendSystemLine($"Shell switched to: {value}");
            }
        }
    }

    public string ExitCodeText
    {
        get => _exitCodeText;
        private set => SetProperty(ref _exitCodeText, value);
    }

    public int CommandCount
    {
        get => _commandCount;
        private set => SetProperty(ref _commandCount, value);
    }

    public string HistoryUp()
    {
        if (CommandHistory.Count == 0) return CommandText;
        if (_historyIndex < 0) _historyIndex = CommandHistory.Count - 1;
        else if (_historyIndex > 0) _historyIndex--;
        return CommandHistory[_historyIndex];
    }

    public string HistoryDown()
    {
        if (CommandHistory.Count == 0) return CommandText;
        if (_historyIndex < 0) return string.Empty;
        if (_historyIndex < CommandHistory.Count - 1)
        {
            _historyIndex++;
            return CommandHistory[_historyIndex];
        }
        _historyIndex = -1;
        return string.Empty;
    }

    private void ResetHistoryCursor() => _historyIndex = -1;

    private async Task RunAsync()
    {
        var command = (CommandText ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(command) || IsRunning)
            return;

        ClearMessages();
        ExitCodeText = string.Empty;
        IsRunning = true;
        CommandCount++;
        ResetHistoryCursor();

        if (CommandHistory.Count == 0 || !string.Equals(CommandHistory[^1], command, StringComparison.Ordinal))
            CommandHistory.Add(command);

        AppendLine(string.Empty);
        var prompt = string.Equals(SelectedShell, "CMD", StringComparison.OrdinalIgnoreCase) ? "CMD" : "PS";
        AppendLine($"[{DateTime.Now:HH:mm:ss}] {prompt} {WorkingDirectory}> {command}");

        var workDir = ResolveWorkingDirectory();
        if (workDir is null)
        {
            IsRunning = false;
            return;
        }

        _cts?.Dispose();
        _cts = new CancellationTokenSource();

        try
        {
            var (fileName, arguments) = BuildShellCommand(command);
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                WorkingDirectory = workDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
            _currentProcess = process;

            process.OutputDataReceived += (_, e) => { if (e.Data is not null) AppendLine(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (e.Data is not null) AppendLine(e.Data); };

            if (!process.Start())
            {
                ErrorMessage = "Failed to start the shell process.";
                AppendSystemLine("ERROR: Failed to start shell process.");
                return;
            }

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            using (_cts.Token.Register(() =>
                   {
                       try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (Exception ex) { Becetti.Security.App.Helpers.AppLog.Warning("PowerShellConsoleViewModel", ex); }
                   }))
            {
                await process.WaitForExitAsync(_cts.Token).ConfigureAwait(true);
            }

            // Ensure async output events flush
            try { process.WaitForExit(); } catch (Exception ex) { Becetti.Security.App.Helpers.AppLog.Warning("PowerShellConsoleViewModel", ex); }

            var exitCode = process.ExitCode;
            ExitCodeText = $"Exit code: {exitCode}";
            StatusMessage = exitCode == 0
                ? "Command completed successfully."
                : $"Command finished with exit code {exitCode}.";
            AppendLine($"[exit {exitCode}]");
        }
        catch (OperationCanceledException)
        {
            ExitCodeText = "Stopped";
            StatusMessage = "Command stopped.";
            AppendSystemLine("Command stopped by user.");
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            AppendSystemLine($"ERROR: {ex.Message}");
        }
        finally
        {
            try { _currentProcess?.Dispose(); } catch (Exception ex) { Becetti.Security.App.Helpers.AppLog.Warning("PowerShellConsoleViewModel", ex); }
            _currentProcess = null;
            IsRunning = false;
        }
    }

    private (string fileName, string arguments) BuildShellCommand(string command)
    {
        if (string.Equals(SelectedShell, "CMD", StringComparison.OrdinalIgnoreCase))
        {
            return ("cmd.exe", "/C " + command);
        }

        // PowerShell (Windows PowerShell 5.1, available on all Windows 10/11)
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(command));
        return ("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}");
    }

    private string? ResolveWorkingDirectory()
    {
        var dir = (WorkingDirectory ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(dir))
        {
            dir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            WorkingDirectory = dir;
        }

        if (!Directory.Exists(dir))
        {
            ErrorMessage = $"Working directory not found: {dir}";
            AppendSystemLine($"ERROR: Working directory not found: {dir}");
            return null;
        }

        return dir;
    }

    private async Task StopAsync()
    {
        if (!IsRunning)
            return;

        try
        {
            _cts?.Cancel();
        }
        catch (Exception ex) { Becetti.Security.App.Helpers.AppLog.Warning("PowerShellConsoleViewModel", ex); }

        await Task.CompletedTask;
    }

    private Task ClearAsync()
    {
        lock (_bufferLock)
        {
            _outputBuffer.Clear();
        }
        OutputText = string.Empty;
        ExitCodeText = string.Empty;
        ClearMessages();
        AppendSystemLine("Console cleared.");
        return Task.CompletedTask;
    }

    private async Task CopyOutputAsync()
    {
        try
        {
            var text = OutputText;
            if (string.IsNullOrWhiteSpace(text))
                return;

            var package = new Windows.ApplicationModel.DataTransfer.DataPackage();
            package.SetText(text);
            Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(package);
            StatusMessage = "Output copied to clipboard.";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Copy failed: {ex.Message}";
        }

        await Task.CompletedTask;
    }

    private void AppendSystemLine(string message) => AppendLine($"[BECETTI] {message}");

    private void AppendLine(string line)
    {
        void DoAppend()
        {
            lock (_bufferLock)
            {
                _outputBuffer.AppendLine(line);
                if (_outputBuffer.Length > MaxOutputChars)
                {
                    var keep = _outputBuffer.ToString(_outputBuffer.Length - (MaxOutputChars - 1024), MaxOutputChars - 1024);
                    _outputBuffer.Clear();
                    _outputBuffer.AppendLine("[...output trimmed...]");
                    _outputBuffer.Append(keep);
                }
                OutputText = _outputBuffer.ToString();
            }
        }

        if (_dispatcher is null || _dispatcher.HasThreadAccess)
        {
            DoAppend();
        }
        else
        {
            _dispatcher.TryEnqueue(DoAppend);
        }
    }
}
