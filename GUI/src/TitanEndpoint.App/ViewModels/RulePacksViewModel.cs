using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using TitanEndpoint.App.Common;

namespace TitanEndpoint.App.ViewModels;

/// <summary>The "Rule Packs" tab: known community rules (Sigma / Wazuh) and the universal importer.
///
/// Deliberately thin and self-contained: every rule decision (parse, check against what TITAN watches,
/// install) is made by CUSTOM RULE's own <c>python -m knownrules</c> command, the same code the watcher
/// runs, so the GUI can never disagree with the engine. This class only starts that command, reads its
/// JSON, and shows the result in plain words. Live numbers come from data\known_rules_status.json.</summary>
public sealed class RulePacksViewModel : ViewModelBase
{
    private readonly string _dataDir;
    private readonly string _customRuleRoot;
    private readonly DispatcherTimer _timer;

    private string _statusText = "Waiting for the watcher to load rule packs...";
    public string StatusText { get => _statusText; private set => SetField(ref _statusText, value); }

    private string _detailText = "";
    public string DetailText { get => _detailText; private set => SetField(ref _detailText, value); }

    private string _lastImportText = "No import yet. Drop Sigma (.yml), Wazuh (.xml), TITAN (.json) files, folders or a .zip.";
    public string LastImportText { get => _lastImportText; private set => SetField(ref _lastImportText, value); }

    private bool _isBusy;
    public bool IsBusy
    {
        get => _isBusy;
        private set { if (SetField(ref _isBusy, value)) CommandManager_Invalidate(); }
    }

    public RelayCommand ImportFilesCommand { get; }
    public RelayCommand ImportFolderCommand { get; }
    public RelayCommand OpenDropFolderCommand { get; }
    public RelayCommand ShowWatchedCommand { get; }
    public RelayCommand ShowLastReportCommand { get; }

    public string DropFolder => Path.Combine(_dataDir, "rule_packs", "inbox");

    public RulePacksViewModel(string customRuleDataDirectory)
    {
        _dataDir = customRuleDataDirectory;
        _customRuleRoot = Path.GetDirectoryName(customRuleDataDirectory.TrimEnd('\\', '/')) ?? customRuleDataDirectory;
        ImportFilesCommand = new RelayCommand(async () => await ImportFilesAsync(), () => !IsBusy);
        ImportFolderCommand = new RelayCommand(async () => await ImportFolderAsync(), () => !IsBusy);
        OpenDropFolderCommand = new RelayCommand(OpenDropFolder);
        ShowWatchedCommand = new RelayCommand(async () => await ShowWatchedAsync(), () => !IsBusy);
        ShowLastReportCommand = new RelayCommand(ShowLastReport);
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(3) };
        _timer.Tick += (_, _) => RefreshStatus();
        _timer.Start();
        RefreshStatus();
    }

    private static void CommandManager_Invalidate() => System.Windows.Input.CommandManager.InvalidateRequerySuggested();

    // ── live status ──────────────────────────────────────────────────────
    private DateTime _reportSeenUtc;

    /// <summary>Drop-in imports are done by the watcher, not by this tab: show their result too.</summary>
    private void RefreshLastImport()
    {
        var path = Path.Combine(_dataDir, "rule_packs", "import_report.json");
        try
        {
            if (!File.Exists(path) || IsBusy) return;
            var written = File.GetLastWriteTimeUtc(path);
            if (written <= _reportSeenUtc) return;
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            _reportSeenUtc = written;
            LastImportText = SummaryLine(doc.RootElement) + "  (\"Last import report\" shows the details.)";
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { /* next tick */ }
    }

    private void RefreshStatus()
    {
        RefreshLastImport();
        var path = Path.Combine(_dataDir, "known_rules_status.json");
        try
        {
            if (!File.Exists(path)) { StatusText = "Known-rule engine not running (start Custom Rule / the watcher)."; return; }
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var doc = JsonDocument.Parse(fs);
            var r = doc.RootElement;
            var state = Str(r, "state");
            var loaded = Num(r, "rules_loaded");
            var bySource = r.TryGetProperty("by_source", out var bs) && bs.ValueKind == JsonValueKind.Object
                ? string.Join("  ·  ", bs.EnumerateObject().Select(p => $"{Label(p.Name)} {p.Value.GetInt64():N0}"))
                : "";
            var rejected = r.TryGetProperty("rejected", out var rj) && rj.ValueKind == JsonValueKind.Object
                ? rj.EnumerateObject().Sum(p => p.Value.GetInt64()) : 0;
            var slow = r.TryGetProperty("disabled_slow", out var ds) && ds.ValueKind == JsonValueKind.Array ? ds.GetArrayLength() : 0;
            StatusText = state == "ready"
                ? $"{loaded:N0} known rules running ({bySource}). {rejected:N0} rule(s) in the packs cannot run on what TITAN watches. " +
                  $"{slow} switched off for CPU cost."
                : state == "loading" ? "Loading rule packs (first start takes a few seconds)..." : $"Engine state: {state} {Str(r, "last_error")}";
            DetailText = $"Events checked: {Num(r, "events_checked"):N0}   avg cost: {Dbl(r, "eval_us_avg"):N0} µs/event   " +
                         $"rule matches: {Num(r, "matches"):N0}   alerts: {Num(r, "alerts"):N0}   " +
                         $"held back by cooldown: {Num(r, "suppressed_cooldown"):N0}   by rate cap: {Num(r, "suppressed_rate"):N0}" +
                         (Num(r, "rescued_from_drops") > 0 ? $"   rescued from dropped events: {Num(r, "rescued_from_drops"):N0}" : "");
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidOperationException)
        {
            /* being rewritten -- next tick */
        }
    }

    // ── import ───────────────────────────────────────────────────────────
    private async Task ImportFilesAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Import detection rules (Sigma .yml, Wazuh .xml, TITAN .json, or a .zip of them)",
            Filter = "Rule files|*.yml;*.yaml;*.xml;*.json;*.jsonl;*.zip|All files|*.*",
            Multiselect = true
        };
        if (dlg.ShowDialog() == true) await ImportAsync(dlg.FileNames);
    }

    private async Task ImportFolderAsync()
    {
        var dlg = new OpenFolderDialog { Title = "Import every rule file in a folder", Multiselect = true };
        if (dlg.ShowDialog() == true) await ImportAsync(dlg.FolderNames);
    }

    private async Task ImportAsync(IReadOnlyList<string> paths)
    {
        IsBusy = true;
        LastImportText = $"Checking {paths.Count} item(s) against what TITAN watches...";
        try
        {
            var args = new List<string> { "-m", "knownrules", "import" };
            args.AddRange(paths);
            var (ok, output) = await RunKnownRulesAsync(args);
            if (!ok) { LastImportText = "Import failed: " + output; return; }
            using var doc = JsonDocument.Parse(output);
            var report = doc.RootElement;
            if (report.TryGetProperty("error", out var err)) { LastImportText = "Import failed: " + err.GetString(); return; }
            LastImportText = SummaryLine(report);
            ShowWindow("Rule import result", FormatReport(report), FormatWatched(report.GetProperty("watched")));
        }
        catch (JsonException ex) { LastImportText = "Import output could not be read: " + ex.Message; }
        finally { IsBusy = false; }
    }

    private void ShowLastReport()
    {
        var path = Path.Combine(_dataDir, "rule_packs", "import_report.json");
        if (!File.Exists(path)) { LastImportText = "No import report yet."; return; }
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var report = doc.RootElement;
            ShowWindow("Last rule import", FormatReport(report),
                report.TryGetProperty("watched", out var w) ? FormatWatched(w) : "");
        }
        catch (Exception ex) when (ex is IOException or JsonException) { LastImportText = "Could not read the last report: " + ex.Message; }
    }

    private async Task ShowWatchedAsync()
    {
        IsBusy = true;
        try
        {
            var (ok, output) = await RunKnownRulesAsync(new[] { "-m", "knownrules", "watched" });
            if (!ok) { LastImportText = "Could not list what TITAN watches: " + output; return; }
            using var doc = JsonDocument.Parse(output);
            ShowWindow("What TITAN watches", "", FormatWatched(doc.RootElement));
        }
        catch (JsonException ex) { LastImportText = "Could not read the watched list: " + ex.Message; }
        finally { IsBusy = false; }
    }

    private void OpenDropFolder()
    {
        try
        {
            Directory.CreateDirectory(DropFolder);
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{DropFolder}\"") { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
        {
            LastImportText = "Could not open the drop-in folder: " + ex.Message;
        }
    }

    private async Task<(bool Ok, string Output)> RunKnownRulesAsync(IEnumerable<string> args)
    {
        var python = Path.Combine(_customRuleRoot, ".venv", "Scripts", "python.exe");
        if (!File.Exists(python)) return (false, $"Python environment not found at {python}");
        var psi = new ProcessStartInfo(python)
        {
            WorkingDirectory = _customRuleRoot, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        psi.Environment["PYTHONUTF8"] = "1";
        foreach (var a in args) psi.ArgumentList.Add(a);
        return await Task.Run(() =>
        {
            using var p = Process.Start(psi);
            if (p is null) return (false, "could not start Python");
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(180_000)) { try { p.Kill(); } catch (InvalidOperationException) { } return (false, "timed out"); }
            var output = stdout.Result.Trim();
            return p.ExitCode == 0 && output.Length > 0 ? (true, output)
                : (false, (stderr.Result.Trim().Split('\n').LastOrDefault() ?? "") + output);
        });
    }

    private static void ShowWindow(string title, string report, string watched)
    {
        var window = new Views.RuleImportReportWindow(title, report, watched)
        {
            Owner = Application.Current.MainWindow
        };
        window.Show();
    }

    // ── formatting (plain words) ─────────────────────────────────────────
    private static string SummaryLine(JsonElement r) =>
        $"Last import {Str(r, "imported_at")}: {Num(r, "loaded"):N0} rule(s) loaded and running, " +
        $"{Num(r, "not_applicable"):N0} not matching what TITAN watches, {Num(r, "unsupported"):N0} using unsupported features, " +
        $"{Num(r, "invalid"):N0} invalid.";

    private static string FormatReport(JsonElement r)
    {
        var sb = new StringBuilder();
        sb.AppendLine(SummaryLine(r)).AppendLine();
        var loaded = new List<string>();
        var rejected = new List<string>();
        if (r.TryGetProperty("files", out var files))
            foreach (var f in files.EnumerateArray())
            {
                var file = Str(f, "file");
                foreach (var x in f.GetProperty("loaded").EnumerateArray())
                    loaded.Add($"  ✔ [{Label(Str(x, "source"))}] {Str(x, "title")}   ({string.Join(", ", x.GetProperty("event_types").EnumerateArray().Select(e => e.GetString()))})   {file}");
                foreach (var x in f.GetProperty("rejected").EnumerateArray())
                    rejected.Add($"  ✖ {Str(x, "title")}\n      why: {Str(x, "reason")}   ({file})");
            }
        sb.AppendLine($"LOADED AND RUNNING ({loaded.Count})");
        foreach (var l in loaded.Take(400)) sb.AppendLine(l);
        if (loaded.Count > 400) sb.AppendLine($"  + {loaded.Count - 400} more");
        sb.AppendLine().AppendLine($"NOT MATCHING / NOT USABLE ON THIS MACHINE ({rejected.Count})");
        foreach (var l in rejected.Take(400)) sb.AppendLine(l);
        if (rejected.Count > 400) sb.AppendLine($"  + {rejected.Count - 400} more");
        if (r.TryGetProperty("skipped_files", out var skipped) && skipped.GetArrayLength() > 0)
        {
            sb.AppendLine().AppendLine("SKIPPED FILES");
            foreach (var s in skipped.EnumerateArray()) sb.AppendLine($"  - {Str(s, "file")}: {Str(s, "reason")}");
        }
        if (r.TryGetProperty("missing_fields", out var mf) && mf.GetArrayLength() > 0)
            sb.AppendLine().AppendLine("Fields these rules asked for that TITAN does not observe: " +
                                       string.Join(", ", mf.EnumerateArray().Select(x => x.GetString())))
              .AppendLine("See the \"What TITAN watches\" tab for everything a rule can use.");
        return sb.ToString();
    }

    private static string FormatWatched(JsonElement watched)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Every event type and field an imported rule can use. Sigma field names (Image, CommandLine,")
          .AppendLine("TargetFilename, ...) and Wazuh names (win.eventdata.image, ...) map onto these, case-insensitive.").AppendLine();
        foreach (var e in watched.EnumerateArray())
        {
            sb.AppendLine($"{Str(e, "label")}   [{Str(e, "event_type")}]   from: {Str(e, "origin")}");
            foreach (var f in e.GetProperty("fields").EnumerateArray())
                sb.AppendLine($"     {Str(f, "name"),-22} {Str(f, "meaning")}");
            sb.AppendLine();
        }
        return sb.ToString();
    }

    private static string Label(string source) => source switch
    {
        "sigma" => "Sigma", "wazuh" => "Wazuh", "titan" => "Imported", _ => source
    };

    private static string Str(JsonElement e, string n) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(n, out var v) ? v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString() : "";
    private static long Num(JsonElement e, string n) =>
        e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var x) ? x : 0;
    private static double Dbl(JsonElement e, string n) =>
        e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : 0;
}
