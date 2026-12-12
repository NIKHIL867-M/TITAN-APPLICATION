using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows.Threading;
using TitanEndpoint.App.Common;

namespace TitanEndpoint.App.ViewModels;

/// <summary>Read-only view of the Custom Rule watcher's OpenCTI live bridge (CUSTOM RULE\intel).
/// The bridge writes data\intel_status.json every few seconds; this only reads that file, so the
/// GUI has no network code, token or OpenCTI dependency of its own for the live feed.</summary>
public sealed class OpenCtiFeedViewModel : ViewModelBase
{
    private static readonly TimeSpan StaleAfter = TimeSpan.FromSeconds(20);
    private readonly string _statusPath;
    private readonly DispatcherTimer _timer;

    private string _stateText = "Checking...";
    public string StateText { get => _stateText; private set => SetField(ref _stateText, value); }

    private string _detailText = "";
    public string DetailText { get => _detailText; private set => SetField(ref _detailText, value); }

    private bool _isLive;
    public bool IsLive { get => _isLive; private set => SetField(ref _isLive, value); }

    public OpenCtiFeedViewModel(string customRuleDataDirectory)
    {
        _statusPath = Path.Combine(customRuleDataDirectory, "intel_status.json");
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
        _timer.Tick += (_, _) => Refresh();
        _timer.Start();
        Refresh();
    }

    private void Refresh()
    {
        JsonElement root;
        try
        {
            using var file = new FileStream(_statusPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            root = JsonDocument.Parse(file).RootElement.Clone();
        }
        catch (FileNotFoundException) { SetOff("Not running -- start Custom Rule (the watcher hosts the live feed)."); return; }
        catch (DirectoryNotFoundException) { SetOff("Not running -- start Custom Rule (the watcher hosts the live feed)."); return; }
        catch (Exception ex) when (ex is IOException or JsonException) { return; } // mid-write: keep last view

        if (!Bool(root, "enabled"))
        {
            SetOff("Not configured. Add OPENCTI_URL, OPENCTI_TOKEN and OPENCTI_STREAM_ID (inbound) and/or " +
                   "OPENCTI_PUSH_COLLECTION_ID (outbound) to CUSTOM RULE\\.env, then restart Custom Rule.");
            return;
        }

        var updated = Str(root, "updated_at");
        var stale = DateTimeOffset.TryParse(updated, out var at) && DateTimeOffset.UtcNow - at > StaleAfter;
        var stream = Str(root, "stream_state");
        var push = Str(root, "push_state");
        IsLive = !stale && (stream == "connected" || push is "idle" or "sending");
        StateText = stale ? $"Stale -- last update {updated}" : $"Inbound: {stream}    Outbound: {push}";

        var sb = new StringBuilder();
        sb.AppendLine($"OpenCTI: {Str(root, "opencti_url")}");
        sb.AppendLine($"Indicators loaded: {Num(root, "indicators")}   stream events: {Num(root, "stream_events")}   " +
                      $"last event: {Str(root, "last_stream_event_at") ?? "-"}");
        sb.AppendLine($"Indicator matches on this machine: {Num(root, "matches")}   (each one is a normal alert in Alerts & Evidence)");
        sb.AppendLine($"Sent to OpenCTI: {Num(root, "alerts_pushed")} alert(s), {Num(root, "objects_pushed")} STIX object(s) " +
                      $"in {Num(root, "push_batches")} batch(es)   last push: {Str(root, "last_push_at") ?? "-"}");
        if (Num(root, "unsupported_patterns") > 0)
            sb.AppendLine($"Skipped indicators with patterns TITAN cannot evaluate exactly: {Num(root, "unsupported_patterns")}");
        var err = Str(root, "last_error");
        if (!string.IsNullOrEmpty(err)) sb.Append($"Last error: {err}");
        DetailText = sb.ToString().TrimEnd();
    }

    private void SetOff(string message)
    {
        IsLive = false;
        StateText = "Off";
        DetailText = message;
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static long Num(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : 0;

    private static bool Bool(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
}
