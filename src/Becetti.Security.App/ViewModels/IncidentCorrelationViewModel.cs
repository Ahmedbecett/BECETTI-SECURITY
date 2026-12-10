using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

public sealed class IncidentCorrelationViewModel : ViewModelBase
{
    private readonly IIncidentCorrelationService _service;

    private string _status = "No correlation run yet.";
    private AttackStory? _selectedStory;
    private string _selectedStoryTitle = "No story selected.";
    private string _selectedStorySummary = string.Empty;
    private bool _killProcess = true;
    private bool _quarantineFile = true;
    private bool _blockIp = true;
    private bool _exportEvidence = true;
    private string _containmentResult = string.Empty;

    public IncidentCorrelationViewModel(IIncidentCorrelationService service)
    {
        _service = service;
        RefreshCommand = new RelayCommand(RefreshAsync, () => !IsBusy);
        ContainCommand = new RelayCommand(ContainAsync, () => !IsBusy && SelectedStory is not null);
    }

    public RelayCommand RefreshCommand { get; }
    public RelayCommand ContainCommand { get; }

    public ObservableCollection<AttackStory> Stories { get; } = new();
    public ObservableCollection<IncidentEvidence> Evidence { get; } = new();
    public ObservableCollection<ContainmentActionResult> ContainmentResults { get; } = new();

    public string Status { get => _status; private set => SetProperty(ref _status, value); }

    public AttackStory? SelectedStory
    {
        get => _selectedStory;
        set
        {
            if (SetProperty(ref _selectedStory, value))
            {
                LoadSelectedStory();
                ContainCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string SelectedStoryTitle { get => _selectedStoryTitle; private set => SetProperty(ref _selectedStoryTitle, value); }
    public string SelectedStorySummary { get => _selectedStorySummary; private set => SetProperty(ref _selectedStorySummary, value); }

    public bool KillProcess { get => _killProcess; set => SetProperty(ref _killProcess, value); }
    public bool QuarantineFile { get => _quarantineFile; set => SetProperty(ref _quarantineFile, value); }
    public bool BlockIp { get => _blockIp; set => SetProperty(ref _blockIp, value); }
    public bool ExportEvidence { get => _exportEvidence; set => SetProperty(ref _exportEvidence, value); }

    public string ContainmentResult { get => _containmentResult; private set => SetProperty(ref _containmentResult, value); }

    public async Task RefreshAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = await _service.BuildStoriesAsync();
            Stories.Clear();
            Evidence.Clear();
            ContainmentResults.Clear();
            ContainmentResult = string.Empty;

            if (!res.Success || res.Value is null)
            {
                ErrorMessage = res.Message;
                Status = res.Message;
                return;
            }

            foreach (var story in res.Value) Stories.Add(story);
            SelectedStory = Stories.FirstOrDefault();
            Status = res.Message;
            StatusMessage = res.Message;
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            Status = ex.Message;
        }
        finally
        {
            IsBusy = false;
            RefreshCommand.RaiseCanExecuteChanged();
            ContainCommand.RaiseCanExecuteChanged();
        }
    }

    public async Task ContainAsync()
    {
        if (SelectedStory is null) { ErrorMessage = "Select a story first."; return; }
        if (IsBusy) return;
        IsBusy = true;
        ClearMessages();
        try
        {
            var req = new ContainmentRequest
            {
                KillProcess = KillProcess,
                QuarantineFile = QuarantineFile,
                BlockIp = BlockIp,
                ExportEvidence = ExportEvidence
            };
            var res = await _service.ContainStoryAsync(SelectedStory.Id, req);
            ContainmentResults.Clear();
            if (res.Success && res.Value is not null)
            {
                foreach (var r in res.Value.Results) ContainmentResults.Add(r);
                ContainmentResult = res.Message;
                StatusMessage = res.Message;
                Status = res.Message;
            }
            else
            {
                ErrorMessage = res.Message;
                Status = res.Message;
            }
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            Status = ex.Message;
        }
        finally
        {
            IsBusy = false;
            RefreshCommand.RaiseCanExecuteChanged();
            ContainCommand.RaiseCanExecuteChanged();
        }
    }

    private void LoadSelectedStory()
    {
        Evidence.Clear();
        ContainmentResults.Clear();
        ContainmentResult = string.Empty;
        if (SelectedStory is null)
        {
            SelectedStoryTitle = "No story selected.";
            SelectedStorySummary = string.Empty;
            return;
        }

        SelectedStoryTitle = SelectedStory.Title;
        SelectedStorySummary = $"{SelectedStory.Severity} | Score {SelectedStory.Score} | {SelectedStory.Summary}";
        foreach (var e in SelectedStory.Evidence) Evidence.Add(e);
    }
}
