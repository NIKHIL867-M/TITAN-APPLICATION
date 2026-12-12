using System.Collections.ObjectModel;
using System.Text.Json;
using TitanEndpoint.App.Common;
using TitanEndpoint.Core.CustomRule;

namespace TitanEndpoint.App.ViewModels;

/// <summary>One line of "which logs actually backed this answer" shown under the answer, so the
/// answer is never just the model's unverifiable word -- matches TITAN's evidence-first standard
/// used everywhere else (Correlator confidence, STIX export, etc.).</summary>
public sealed class LogSearchEvidenceRowViewModel
{
    public string ComponentName { get; init; } = "";
    public string StatusText { get; init; } = "";
}

/// <summary>Ask TITAN (Log Search Assistant): a plain-English question box answered by Groq,
/// grounded only in this machine's own real log evidence pulled from the 6 endpoints' log
/// directories -- never a guess, never outside knowledge. Talks to CUSTOM RULE's FastAPI service
/// (POST /api/log-search) the same way the Custom Rule wizard already does, through its own
/// CustomRuleApiClient instance and the same X-GEKKO-Token auth -- no new transport, no change to
/// the existing rule-parsing path. Uses its own two Groq API keys (configured server-side only,
/// never in this GUI) so a rate limit here never touches rule authoring.</summary>
public sealed class LogSearchViewModel : ViewModelBase
{
    private readonly CustomRuleApiClient _apiClient;

    private string _question = "";
    public string Question { get => _question; set => SetField(ref _question, value); }

    private string _answer = "Ask a question below -- e.g. \"did python or powershell run recently\" or \"any new network connections in the last few minutes\". The answer only ever comes from this machine's own real logs, never a guess.";
    public string Answer { get => _answer; private set => SetField(ref _answer, value); }

    private string _statusText = "";
    public string StatusText { get => _statusText; private set => SetField(ref _statusText, value); }

    private bool _isBusy;
    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (!SetField(ref _isBusy, value)) return;
            AskCommand.RaiseCanExecuteChanged();
        }
    }

    public ObservableCollection<LogSearchEvidenceRowViewModel> EvidenceRows { get; } = new();

    public RelayCommand AskCommand { get; }

    public LogSearchViewModel()
    {
        var dataDir = App.Fleet.Settings.CustomRuleDataDirectory;
        _apiClient = new CustomRuleApiClient(App.Fleet.Settings.CustomRuleApiBaseUrl, dataDir);

        AskCommand = new RelayCommand(async () => await AskAsync(),
            () => !IsBusy && !string.IsNullOrWhiteSpace(Question));
    }

    private async Task AskAsync()
    {
        var question = Question.Trim();
        if (question.Length == 0 || IsBusy) return;

        IsBusy = true;
        StatusText = "Searching your logs and asking Groq...";
        EvidenceRows.Clear();
        try
        {
            var result = await _apiClient.LogSearchAsync(question);

            if (!result.Reachable)
            {
                Answer = $"Custom Rule API is unreachable ({result.TransportError}). Start TITAN's Custom Rule desktop app first.";
                StatusText = "Not reachable.";
                return;
            }

            if (!result.Success || result.Body is null)
            {
                var err = TryGetString(result.Body, "error") ?? TryGetString(result.Body, "message") ?? result.RawBody;
                Answer = $"Could not get an answer: {err}";
                StatusText = $"Failed ({result.StatusCode}).";
                return;
            }

            var body = result.Body.Value;
            Answer = TryGetString(body, "answer") ?? "(no answer text returned)";

            var scanned = TryGetStringArray(body, "components_scanned");
            var withMatches = new HashSet<string>(TryGetStringArray(body, "components_with_matches"));
            foreach (var comp in scanned)
            {
                EvidenceRows.Add(new LogSearchEvidenceRowViewModel
                {
                    ComponentName = comp,
                    StatusText = withMatches.Contains(comp) ? "Matching evidence found" : "Scanned, nothing relevant found"
                });
            }

            var keyUsed = TryGetString(body, "key_used") ?? "unknown";
            var model = TryGetString(body, "model_used") ?? "unknown";
            var totalLines = body.TryGetProperty("total_matched_lines", out var tl) ? tl.GetInt32() : 0;
            StatusText = $"Answered using the {keyUsed} key ({model}) — {totalLines} matching log line(s) across {scanned.Count} component(s) scanned.";
        }
        catch (Exception ex)
        {
            Answer = $"Unexpected error: {ex.Message}";
            StatusText = "Failed.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private static string? TryGetString(JsonElement? element, string property)
    {
        if (element is null) return null;
        return element.Value.TryGetProperty(property, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;
    }

    private static List<string> TryGetStringArray(JsonElement element, string property)
    {
        var list = new List<string>();
        if (element.TryGetProperty(property, out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in arr.EnumerateArray())
                if (item.ValueKind == JsonValueKind.String) list.Add(item.GetString() ?? "");
        }
        return list;
    }
}
