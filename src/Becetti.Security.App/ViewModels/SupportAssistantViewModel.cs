using System.Collections.ObjectModel;
using System.Text;
using System.Text.RegularExpressions;
using Becetti.Security.App.Views;
using Becetti.Security.Core.Services;
using Windows.System;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Smart Support widget: phase 1 is a real AI auto-responder conversation
/// (same backend /api/chat, same honesty rules as the BECETTI AI page);
/// phase 2 escalates to a real support ticket POSTed to the backend's
/// /api/support-ticket relay, which emails the developer with Reply-To set
/// to the user. Contains no API keys — only the backend's public URL.
/// One singleton instance is shared by the sidebar page and the floating
/// popup window, so the conversation continues seamlessly between them.
/// </summary>
public sealed class SupportAssistantViewModel : ViewModelBase
{
    private const string SupportTicketSentinel = "[[OFFER_SUPPORT_TICKET]]";
    private const string DeveloperEmail = "ahmedbecetti41@gmail.com";
    private const int MaxMessageChars = 3000;

    private static readonly Regex EmailRegex = new(
        @"^[^\s@]+@[^\s@]+\.[^\s@]+$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly IBecettiAiService _ai;
    private readonly ISupportTicketService _tickets;
    private readonly LocalizationService _loc;

    private string _inputText = string.Empty;
    private bool _isSending;
    private string? _chatError;
    private bool _sessionResolved;
    private int? _rating;
    private bool _ratingGiven;
    private bool _isTicketMode;
    private string _ticketEmail = string.Empty;
    private string _ticketSubject = string.Empty;
    private string _ticketMessage = string.Empty;
    private bool _includeDiagnostics = true;
    private bool _isSendingTicket;
    private string? _ticketError;
    private string? _sentTicketId;

    public SupportAssistantViewModel(
        IBecettiAiService ai,
        ISupportTicketService tickets,
        LocalizationService loc)
    {
        _ai = ai;
        _tickets = tickets;
        _loc = loc;

        SendCommand = new RelayCommand(SendAsync, () => CanSendChat);
        ResolveCommand = new RelayCommand(ResolveSessionAsync, () => !SessionResolved);
        RateCommand = new RelayCommand<string>(RateAsync, () => SessionResolved && !RatingGiven);
        NewSessionCommand = new RelayCommand(NewSessionAsync);
        EscalateCommand = new RelayCommand(EscalateAsync, () => !IsTicketMode && HasConversation);
        SendTicketCommand = new RelayCommand(SendTicketAsync, () => !IsSendingTicket && !IsTicketSent);
        BackToChatCommand = new RelayCommand(BackToChatAsync);
        OpenMailtoCommand = new RelayCommand(OpenMailtoAsync);
        OpenFloatingWindowCommand = new RelayCommand(OpenFloatingWindowAsync);

        Messages.CollectionChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(HasNoMessages));
            SendCommand.RaiseCanExecuteChanged();
            EscalateCommand.RaiseCanExecuteChanged();
        };
    }

    // ------------------------------------------------------------------
    // Chat (phase 1)
    // ------------------------------------------------------------------

    public ObservableCollection<SupportChatMessage> Messages { get; } = new();

    public RelayCommand SendCommand { get; }
    public RelayCommand ResolveCommand { get; }
    public RelayCommand<string> RateCommand { get; }
    public RelayCommand NewSessionCommand { get; }
    public RelayCommand EscalateCommand { get; }
    public RelayCommand SendTicketCommand { get; }
    public RelayCommand BackToChatCommand { get; }
    public RelayCommand OpenMailtoCommand { get; }
    public RelayCommand OpenFloatingWindowCommand { get; }

    public string InputText
    {
        get => _inputText;
        set
        {
            if (SetProperty(ref _inputText, value))
                SendCommand.RaiseCanExecuteChanged();
        }
    }

    public bool IsSending
    {
        get => _isSending;
        private set
        {
            if (SetProperty(ref _isSending, value))
                SendCommand.RaiseCanExecuteChanged();
        }
    }

    public string? ChatError
    {
        get => _chatError;
        private set
        {
            if (SetProperty(ref _chatError, value))
                OnPropertyChanged(nameof(HasChatError));
        }
    }

    public bool HasChatError => !string.IsNullOrEmpty(ChatError);

    public bool HasNoMessages => Messages.Count == 0;

    private bool HasConversation => Messages.Any(m => !m.IsFromUser && !m.IsPending && !string.IsNullOrWhiteSpace(m.Text))
                                || Messages.Any(m => m.IsFromUser && !string.IsNullOrWhiteSpace(m.Text));

    private bool CanSendChat =>
        !IsSending && !SessionResolved && !IsTicketMode && !string.IsNullOrWhiteSpace(InputText);

    // ------------------------------------------------------------------
    // Session resolution + quick rating
    // ------------------------------------------------------------------

    public bool SessionResolved
    {
        get => _sessionResolved;
        private set
        {
            if (SetProperty(ref _sessionResolved, value))
            {
                SendCommand.RaiseCanExecuteChanged();
                ResolveCommand.RaiseCanExecuteChanged();
                RateCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public int? Rating
    {
        get => _rating;
        private set => SetProperty(ref _rating, value);
    }

    public bool RatingGiven
    {
        get => _ratingGiven;
        private set
        {
            if (SetProperty(ref _ratingGiven, value))
                RateCommand.RaiseCanExecuteChanged();
        }
    }

    // ------------------------------------------------------------------
    // Ticket escalation (phase 2)
    // ------------------------------------------------------------------

    public bool IsTicketMode
    {
        get => _isTicketMode;
        private set
        {
            if (SetProperty(ref _isTicketMode, value))
            {
                EscalateCommand.RaiseCanExecuteChanged();
                SendCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string TicketEmail
    {
        get => _ticketEmail;
        set => SetProperty(ref _ticketEmail, value);
    }

    public string TicketSubject
    {
        get => _ticketSubject;
        set => SetProperty(ref _ticketSubject, value);
    }

    public string TicketMessage
    {
        get => _ticketMessage;
        set => SetProperty(ref _ticketMessage, value);
    }

    public bool IncludeDiagnostics
    {
        get => _includeDiagnostics;
        set => SetProperty(ref _includeDiagnostics, value);
    }

    public bool IsSendingTicket
    {
        get => _isSendingTicket;
        private set
        {
            if (SetProperty(ref _isSendingTicket, value))
                SendTicketCommand.RaiseCanExecuteChanged();
        }
    }

    public string? TicketError
    {
        get => _ticketError;
        private set
        {
            if (SetProperty(ref _ticketError, value))
                OnPropertyChanged(nameof(HasTicketError));
        }
    }

    public bool HasTicketError => !string.IsNullOrEmpty(TicketError);

    public string ManualSupportEmail => DeveloperEmail;

    public string? SentTicketId
    {
        get => _sentTicketId;
        private set
        {
            if (SetProperty(ref _sentTicketId, value))
            {
                OnPropertyChanged(nameof(IsTicketSent));
                SendTicketCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsTicketSent => !string.IsNullOrEmpty(_sentTicketId);

    // ------------------------------------------------------------------
    // Phase 1 — real AI reply through the existing backend
    // ------------------------------------------------------------------

    private async Task SendAsync()
    {
        var text = InputText.Trim();
        if (string.IsNullOrWhiteSpace(text) || !CanSendChat)
            return;

        InputText = string.Empty;
        Messages.Add(new SupportChatMessage { IsFromUser = true, Text = text });

        var pending = new SupportChatMessage { IsFromUser = false, Text = string.Empty, IsPending = true };
        Messages.Add(pending);

        IsSending = true;
        ChatError = null;
        try
        {
            var history = BuildHistory();
            var result = await _ai.SendAsync(history);

            if (result.Success && result.Value is not null)
            {
                // The backend appends its honesty marker when a human must
                // take over — strip it from display (the escalate button is
                // already shown under every reply anyway).
                var display = result.Value.Contains(SupportTicketSentinel, StringComparison.Ordinal)
                    ? result.Value.Replace(SupportTicketSentinel, string.Empty).TrimEnd()
                    : result.Value;

                Messages.Add(new SupportChatMessage { IsFromUser = false, Text = display });
            }
            else
            {
                // A real failure is shown as-is and still offers escalation.
                Messages.Add(new SupportChatMessage { IsFromUser = false, Text = result.Message, IsError = true });
                ChatError = result.Message;
            }
        }
        catch (Exception ex)
        {
            // Keep the transcript usable even if an unexpected client error
            // escapes the AI service: never leave a permanent typing bubble.
            var error = string.IsNullOrWhiteSpace(ex.Message)
                ? "The assistant could not complete the request. Try again or contact the developer."
                : ex.Message;
            Messages.Add(new SupportChatMessage { IsFromUser = false, Text = error, IsError = true });
            ChatError = error;
        }
        finally
        {
            Messages.Remove(pending);
            IsSending = false;
        }
    }

    private List<AiChatTurn> BuildHistory() =>
        Messages
            .Where(m => !m.IsPending && !m.IsError && !string.IsNullOrWhiteSpace(m.Text))
            .Select(m => new AiChatTurn
            {
                Role = m.IsFromUser ? "user" : "assistant",
                Content = m.Text
            })
            .ToList();

    // ------------------------------------------------------------------
    // Resolution + rating
    // ------------------------------------------------------------------

    private Task ResolveSessionAsync()
    {
        SessionResolved = true;
        Rating = null;
        RatingGiven = false;
        return Task.CompletedTask;
    }

    private Task RateAsync(string? parameter)
    {
        if (!SessionResolved || RatingGiven)
            return Task.CompletedTask;

        if (int.TryParse(parameter, out var stars) && stars is >= 1 and <= 5)
        {
            Rating = stars;
            RatingGiven = true;
        }

        return Task.CompletedTask;
    }

    private Task NewSessionAsync()
    {
        Messages.Clear();
        SessionResolved = false;
        Rating = null;
        RatingGiven = false;
        IsTicketMode = false;
        SentTicketId = null;
        ChatError = null;
        TicketError = null;
        InputText = string.Empty;
        return Task.CompletedTask;
    }

    // ------------------------------------------------------------------
    // Escalation
    // ------------------------------------------------------------------

    private Task EscalateAsync()
    {
        if (IsTicketMode)
            return Task.CompletedTask;

        // Prefill subject from the user's first question and the body with
        // a compact transcript so the developer has full context and the
        // user can edit both before sending.
        var firstUserQuestion = Messages.FirstOrDefault(m => m.IsFromUser && !string.IsNullOrWhiteSpace(m.Text))?.Text.Trim();
        TicketSubject = string.IsNullOrWhiteSpace(firstUserQuestion)
            ? "BECETTI SECURITY support request"
            : Truncate(firstUserQuestion.Replace('\n', ' '), 100);

        TicketMessage = Truncate(BuildTranscript(), MaxMessageChars);
        TicketError = null;
        SentTicketId = null;
        IsTicketMode = true;
        return Task.CompletedTask;
    }

    private string BuildTranscript()
    {
        var sb = new StringBuilder();
        foreach (var m in Messages.Where(m => !m.IsPending && !string.IsNullOrWhiteSpace(m.Text)).TakeLast(12))
        {
            if (sb.Length > 0)
                sb.AppendLine().AppendLine();
            sb.Append(m.IsFromUser ? "User: " : "BECETTI AI: ").Append(m.Text.Trim());
        }

        var text = sb.ToString();
        return string.IsNullOrWhiteSpace(text) ? "No conversation transcript available." : text;
    }

    private async Task SendTicketAsync()
    {
        if (IsSendingTicket || IsTicketSent)
            return;

        var email = TicketEmail.Trim();
        if (!EmailRegex.IsMatch(email))
        {
            TicketError = _loc.Get("SupportErrEmail", "Enter a valid email address.");
            return;
        }

        var message = TicketMessage.Trim();
        if (message.Length == 0)
        {
            TicketError = _loc.Get("SupportErrEmpty", "The message cannot be empty.");
            return;
        }

        if (message.Length > MaxMessageChars)
        {
            message = message[..MaxMessageChars];
            TicketMessage = message;
        }

        IsSendingTicket = true;
        TicketError = null;
        try
        {
            string? diagnostics = null;
            if (IncludeDiagnostics)
                diagnostics = await _tickets.BuildDiagnosticsAsync();

            var result = await _tickets.SendAsync(new SupportTicket
            {
                UserEmail = email,
                Subject = TicketSubject,
                Message = message,
                Diagnostics = diagnostics
            });

            if (result.Success && !string.IsNullOrWhiteSpace(result.Value))
            {
                SentTicketId = "#" + result.Value.Trim().TrimStart('#');
                TicketError = null;
            }
            else
            {
                // Real failure — the mailto fallback button appears with it.
                TicketError = string.IsNullOrWhiteSpace(result.Message)
                    ? "The ticket could not be sent."
                    : result.Message;
            }
        }
        finally
        {
            IsSendingTicket = false;
        }
    }

    private Task BackToChatAsync()
    {
        IsTicketMode = false;
        TicketError = null;
        return Task.CompletedTask;
    }

    private async Task OpenMailtoAsync()
    {
        // Manual fallback (spec §4): the user's own mail app, prefilled with
        // exactly what the ticket form holds — nothing is sent automatically.
        var subject = string.IsNullOrWhiteSpace(TicketSubject)
            ? "BECETTI SECURITY support request"
            : TicketSubject;

        var body = new StringBuilder()
            .AppendLine(TicketMessage)
            .AppendLine()
            .AppendLine($"My email (reply-to): {TicketEmail}");

        if (IncludeDiagnostics)
        {
            body.AppendLine().AppendLine("--- Anonymous diagnostics ---")
                 .AppendLine(await _tickets.BuildDiagnosticsAsync());
        }

        var recipient = DeveloperEmail;

        var uri = $"mailto:{Uri.EscapeDataString(recipient)}" +
                  $"?subject={Uri.EscapeDataString(subject)}" +
                  $"&body={Uri.EscapeDataString(body.ToString())}";

        try
        {
            var launched = await Launcher.LaunchUriAsync(new Uri(uri));
            if (!launched)
                TicketError = $"No email app could be opened. Please send your message directly to {recipient}.";
        }
        catch
        {
            // Keep the real fallback address visible if Windows has no mail
            // client or cannot launch mailto links.
            TicketError = $"Could not open an email app. Please send your message directly to {recipient}.";
        }
    }

    private Task OpenFloatingWindowAsync()
    {
        SupportWindow.OpenOrActivate();
        return Task.CompletedTask;
    }

    private static string Truncate(string value, int max) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= max ? value : value[..max];
}
