using System.Collections.ObjectModel;
using System.Text.Json;
using System.Windows.Media;
using System.Windows.Threading;
using TitanEndpoint.App.Common;
using TitanEndpoint.Core.Config;
using TitanEndpoint.Core.CustomRule;
using TitanEndpoint.Core.Evidence;
using TitanEndpoint.Core.Json;

namespace TitanEndpoint.App.ViewModels;

/// <summary>Santosh, 2026-11-21: "we'll only show the suspicious ones... red and orange ones...
/// so that at the time this fake virus can be shown" — a second, independent live view of the same
/// Correlator output Incident Graph already shows, filtered to only the incidents that have at
/// least one flagged (Notable/StandsOut) member, so a real incident is not buried under this
/// machine's own ordinary background correlation volume (confirmed live, 2026-11-21: tens of
/// thousands of connected incidents in a couple of minutes on a busy dev machine).
///
/// Deliberately a SIBLING of CorrelationGraphViewModel/IncidentViewModel, never a dependent of
/// either: per Santosh's own instruction ("do not disturb whatever things we have built... copy
/// paste... one thing should not interpret or disturb one more"), this class does not reference,
/// subclass or modify that file at all — it reads the exact same Correlator tailer independently
/// and reuses only the same already-shared, lower-level building blocks both this and that class
/// equally depend on: CorrelationMemberViewModel, ChainSegmentViewModel, EndpointHeaderViewModel,
/// CorrelationRowViewModel.ExtractDetails, and (new) EvidenceNotability.ClassifyIncident. No class
/// in this file is ever constructed by, or constructs, anything in CorrelationGraphViewModel.cs.
///
/// Still NOT a detection/threat page (see EvidenceNotability's own doc comment) — "flagged" means
/// one or more concrete fields looked unusual, never "confirmed malicious".</summary>
public sealed class FlaggedIncidentsViewModel : ViewModelBase
{
    private const int MaxTrackedIncidents = 300;
    private const int MaxDisplayedIncidents = 60;
    /// <summary>Same RAM/render bound rationale as CorrelationGraphViewModel's own
    /// MaxDisplayedSegmentsPerIncident — a huge incident still counts and summarizes every member,
    /// only the rendered card row is capped.</summary>
    private const int MaxDisplayedSegmentsPerIncident = 40;

    public EndpointHeaderViewModel Header { get; }
    public ObservableCollection<FlaggedIncidentViewModel> Incidents { get; } = new();

    private string _statusText = "Waiting for the first connected incident with a flagged signal...";
    public string StatusText { get => _statusText; private set => SetField(ref _statusText, value); }

    /// <summary>Same reasoning as CorrelationGraphViewModel.IsPaused: a flagged incident can still
    /// arrive and insert at the top fast enough to be unreadable/unclickable without this.</summary>
    private bool _isPaused;
    public bool IsPaused
    {
        get => _isPaused;
        set
        {
            if (_isPaused == value) return;
            _isPaused = value;
            if (!_isPaused) SyncDisplayed();
            OnPropertyChanged(nameof(IsPaused));
        }
    }

    private string _filterText = "";
    public string FilterText
    {
        get => _filterText;
        set { if (SetField(ref _filterText, value ?? "")) SyncDisplayed(); }
    }

    private bool _onlyStandsOut;
    public bool OnlyStandsOut
    {
        get => _onlyStandsOut;
        set { if (SetField(ref _onlyStandsOut, value)) SyncDisplayed(); }
    }

    private bool _onlyKnownRules;
    /// <summary>Show only cards where a known community rule (Sigma / Wazuh / imported) matched a record.</summary>
    public bool OnlyKnownRules
    {
        get => _onlyKnownRules;
        set { if (SetField(ref _onlyKnownRules, value)) SyncDisplayed(); }
    }

    /// <summary>Known-rule hits written by the watcher, joined to incident members by exact native record identity.</summary>
    private readonly KnownRuleHitIndex _hits = new(App.Fleet.Settings.CustomRuleDataDirectory);

    /// <summary>One card per distinct flagged activity, bounded: every "Stands out" card first, then
    /// every "Notable" card, newest first within each, so a red one is never pushed down by orange noise.</summary>
    private readonly List<FlaggedIncidentViewModel> _allFlagged = new();
    private readonly Dictionary<string, FlaggedIncidentViewModel> _byActivity = new(StringComparer.OrdinalIgnoreCase);
    private long _lastSeq = -1;
    private long _connectedIncidentsSeen;
    private long _flaggedIncidentsSeen;
    private readonly DispatcherTimer _timer;

    /// <summary>Everything every sensor recorded per program, joined or not: a lone beacon or file open has
    /// nothing within the Correlator's window to join with, so it would never show on a card otherwise.</summary>
    private readonly Dictionary<string, ProgramActivity> _activity = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>PID -> program, from Process and Network records, so a child PID the Application sensor filed
    /// under its parent's watch-list name is still counted for the program that actually ran.</summary>
    private readonly Dictionary<long, string> _programByPid = new();
    /// <summary>Programs the Process sensor reported as unsigned, outside SYSTEM, under a user folder -> image path.</summary>
    private readonly Dictionary<string, string> _unsignedUserPrograms = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxTrackedPrograms = 500;

    public FlaggedIncidentsViewModel()
    {
        Header = new EndpointHeaderViewModel(EndpointId.Correlator,
            "The same live incidents Incident Graph shows, filtered to only ones with at least one " +
            "flagged (pale orange/red) member — see that page for every real correlated incident, " +
            "unfiltered. Not a virus/threat verdict, only a visual-triage highlight on real fields.");

        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(700) };
        _timer.Tick += (_, _) => Tick();
        _timer.Start();
        Tick();
    }

    /// <summary>Moves Incidents to the wanted list with the fewest changes, so cards already on screen
    /// (and the scroll position) are left alone.</summary>
    private void SyncDisplayed()
    {
        var wanted = _allFlagged
            .Where(i => (!_onlyStandsOut || i.Severity == NotabilityLevel.StandsOut)
                        && (!_onlyKnownRules || i.HasKnownRule) && i.Matches(_filterText.Trim()))
            .Take(MaxDisplayedIncidents).ToList();

        var keep = wanted.ToHashSet();
        for (var i = Incidents.Count - 1; i >= 0; i--)
            if (!keep.Contains(Incidents[i])) Incidents.RemoveAt(i);

        for (var i = 0; i < wanted.Count; i++)
        {
            if (i < Incidents.Count && ReferenceEquals(Incidents[i], wanted[i])) continue;
            var existing = Incidents.IndexOf(wanted[i]);
            if (existing >= 0) Incidents.Move(existing, i);
            else Incidents.Insert(i, wanted[i]);
        }
    }

    private FlaggedIncidentViewModel Track(FlaggedIncidentViewModel incident)
    {
        if (_byActivity.TryGetValue(incident.ActivityKey, out var seen))
        {
            seen.AddRepeat(incident.Time);
            return seen;
        }

        var index = incident.Severity == NotabilityLevel.StandsOut
            ? 0
            : _allFlagged.TakeWhile(i => i.Severity == NotabilityLevel.StandsOut).Count();
        _allFlagged.Insert(index, incident);
        _byActivity[incident.ActivityKey] = incident;

        if (_allFlagged.Count <= MaxTrackedIncidents) return incident;
        _byActivity.Remove(_allFlagged[^1].ActivityKey);
        _allFlagged.RemoveAt(_allFlagged.Count - 1);
        return incident;
    }

    private void Tick()
    {
        var tailer = Header.State.Tailer;
        var snapshot = tailer.Records.Snapshot();
        var newHitKeys = _hits.Poll();
        Ingest(snapshot);
        ApplyLateHits(newHitKeys);
        foreach (var card in _allFlagged) card.UpdateActivity(_activity);
        if (!_isPaused) SyncDisplayed();

        StatusText = tailer.ActiveFilePath is null
            ? "No active log file found for the Correlator yet."
            : _connectedIncidentsSeen == 0 && _allFlagged.Count == 0
                ? "Waiting for the first connected multi-source incident — nothing is hidden yet, there just isn't one."
                : $"{_flaggedIncidentsSeen:N0} flagged of {_connectedIncidentsSeen:N0} connected incident(s) observed this session, " +
                  $"grouped into {_allFlagged.Count:N0} card(s): {_allFlagged.Count(i => i.Severity == NotabilityLevel.StandsOut):N0} stand out, " +
                  $"{_allFlagged.Count(i => i.Severity == NotabilityLevel.Notable):N0} notable, " +
                  $"{_allFlagged.Count(i => i.HasKnownRule):N0} with a known-rule match. Showing {Incidents.Count:N0}.";
    }

    /// <summary>Same per-record parsing as CorrelationGraphViewModel.Ingest (own independent copy,
    /// not shared code — see this class's own doc comment on why), plus one extra step: every
    /// incident is classified via EvidenceNotability.ClassifyIncident and dropped unless it is at
    /// least Notable.</summary>
    /// <summary>One incident member as read from the Correlator record -- cheap to keep while an
    /// incident waits a few seconds for a late known-rule hit; turned into a view model only when shown.</summary>
    private sealed record MemberData(string Endpoint, string RawSource, string RecordType, long Pid, long TUnixMs,
        long Repeat, string NativeRecordId, string NativeSessionId, string NativeSourceFile, long NativeByteOffset,
        string NativeContentHash)
    {
        public long RecordNumber => long.TryParse(NativeRecordId, out var v) ? v : 0;
        public string Key => KnownRuleHitIndex.Key(NativeSessionId, RecordNumber);
        public string HashKey => KnownRuleHitIndex.HashKey(NativeContentHash);

        public CorrelationMemberViewModel ToViewModel()
        {
            var (subject, detail) = CorrelationRowViewModel.ExtractDetails(Endpoint, RawSource);
            return new CorrelationMemberViewModel
            {
                Endpoint = Endpoint, RecordType = RecordType, Pid = Pid, TUnixMs = TUnixMs, RepeatCount = Repeat,
                Subject = subject, DetailText = detail, RawSource = RawSource, NativeRecordId = NativeRecordId,
                NativeSessionId = NativeSessionId, NativeSourceFile = NativeSourceFile,
                NativeByteOffset = NativeByteOffset, NativeContentHash = NativeContentHash
            };
        }
    }

    /// <summary>An incident (or a lone record) that had no flag yet: kept briefly, because the watcher's
    /// known-rule hit for one of its records can land a few seconds after the Correlator wrote it.</summary>
    private sealed record PendingIncident(long GroupId, string Time, IReadOnlyList<MemberData> Members,
        IReadOnlyList<string> EdgeLabels, NotabilityResult Severity, DateTime ExpiresUtc);

    private static readonly TimeSpan PendingLifetime = TimeSpan.FromSeconds(60);
    private const int MaxPending = 5000;
    private readonly Dictionary<string, PendingIncident> _pendingByKey = new(StringComparer.Ordinal);
    private readonly Queue<PendingIncident> _pendingOrder = new();
    private readonly Dictionary<string, FlaggedIncidentViewModel> _cardByMemberKey = new(StringComparer.Ordinal);

    private static MemberData ReadMember(JsonElement member)
    {
        static string S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        static long L(JsonElement e, string n, long fallback) =>
            e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var x) ? x : fallback;
        return new MemberData(S(member, "endpoint"), S(member, "raw_source"), S(member, "record_type"), L(member, "pid", 0),
            L(member, "t_unix_ms", 0), Math.Max(1, L(member, "repeat_count", 1)), S(member, "native_record_id"),
            S(member, "native_session_id"), S(member, "native_source_file"), L(member, "native_byte_offset", -1),
            S(member, "native_content_hash"));
    }

    private IReadOnlyList<KnownRuleHit> HitsFor(MemberData m) => _hits.For(m.NativeSessionId, m.RecordNumber, m.NativeContentHash);

    private void Ingest(JsonRecord[] snapshot)
    {
        foreach (var record in snapshot)
        {
            if (record.SequenceId <= _lastSeq) continue;
            _lastSeq = record.SequenceId;
            if (!record.Is("type", "unified_event") && !record.Is("type", "session_timeline")) continue;

            var memberKey = record.Is("type", "unified_event") ? "events" : "members";
            if (!record.Root.TryGetProperty(memberKey, out var membersEl) || membersEl.ValueKind != JsonValueKind.Array) continue;
            var members = membersEl.EnumerateArray().Select(ReadMember).ToList();
            if (members.Count == 0) continue;

            var networkOnlyFlags = new List<(int Index, string Path)>();
            for (var i = 0; i < members.Count; i++)
            {
                var path = Observe(members[i].Endpoint, members[i].RawSource);
                if (path is not null) networkOnlyFlags.Add((i, path));
            }

            var groupId = record.GetLong("group_id") ?? 0;
            var time = record.EventTimeUtc.ToLocalTime().ToString("HH:mm:ss.fff");

            if (!record.Root.TryGetProperty("connections", out var connArray) || connArray.ValueKind != JsonValueKind.Array
                || connArray.GetArrayLength() == 0)
            {
                // Not a joined incident: each record stands alone. It is shown when it is an unsigned program
                // run from Downloads/Temp using the network, or when a known rule matched it (now or shortly).
                for (var i = 0; i < members.Count; i++)
                {
                    var m = members[i];
                    var flagPath = networkOnlyFlags.FirstOrDefault(f => f.Index == i).Path;
                    var hits = HitsFor(m);
                    if (flagPath is null && hits.Count == 0)
                    {
                        AddPending(new PendingIncident(groupId, time, new[] { m }, Array.Empty<string>(),
                            NotabilityResult.Routine, DateTime.UtcNow + PendingLifetime));
                        continue;
                    }
                    var reason = flagPath is null ? null : $"Unsigned program using the network, run from {flagPath}";
                    var level = reason is null ? NotabilityResult.Routine : new NotabilityResult(NotabilityLevel.StandsOut, reason);
                    Show(groupId, time, new[] { m }, Array.Empty<string>(), level, reason);
                }
                continue;
            }

            var connections = new List<(int From, int To, string Reason)>();
            foreach (var c in connArray.EnumerateArray())
            {
                var from = c.TryGetProperty("from", out var fe) && fe.ValueKind == JsonValueKind.Number && fe.TryGetInt32(out var fv) ? fv : -1;
                var to = c.TryGetProperty("to", out var te) && te.ValueKind == JsonValueKind.Number && te.TryGetInt32(out var tv) ? tv : -1;
                var reason = c.TryGetProperty("reason", out var re) && re.ValueKind == JsonValueKind.String ? re.GetString() ?? "" : "";
                if (from < 0 || to < 0 || from >= members.Count || to >= members.Count) continue;
                connections.Add((from, to, reason));
            }
            if (connections.Count == 0) continue;

            _connectedIncidentsSeen++;

            var severity = EvidenceNotability.ClassifyIncident(
                members.Select(m => new EvidenceNotability.IncidentMember(m.Endpoint, m.RawSource)));

            var edgeLabels = new List<string>();
            for (var i = 0; i < members.Count - 1; i++)
            {
                var reason = connections.Where(c => (c.From == i && c.To == i + 1) || (c.From == i + 1 && c.To == i))
                    .Select(c => c.Reason).FirstOrDefault() ?? "";
                edgeLabels.Add(reason);
            }

            if (severity.Level == NotabilityLevel.Routine && !members.Any(m => HitsFor(m).Count > 0))
            {
                AddPending(new PendingIncident(groupId, time, members, edgeLabels, severity, DateTime.UtcNow + PendingLifetime));
                continue;
            }
            Show(groupId, time, members, edgeLabels, severity, null);
        }
    }

    private void Show(long groupId, string time, IReadOnlyList<MemberData> members, IReadOnlyList<string> edgeLabels,
        NotabilityResult severity, string? onlyReason)
    {
        _flaggedIncidentsSeen++;
        var incident = new FlaggedIncidentViewModel(groupId, time, members.Select(m => m.ToViewModel()).ToList(), edgeLabels,
            severity, MaxDisplayedSegmentsPerIncident, onlyReason, () => members.Select(HitsFor).ToList());
        var card = Track(incident);
        foreach (var m in members)
        {
            if (m.Key.Length > 0) _cardByMemberKey[m.Key] = card;
            if (m.HashKey.Length > 0) _cardByMemberKey[m.HashKey] = card;
        }
        if (_cardByMemberKey.Count > 20000) _cardByMemberKey.Clear();   // bounded; only late-hit annotation is lost
    }

    private void AddPending(PendingIncident pending)
    {
        _pendingOrder.Enqueue(pending);
        foreach (var m in pending.Members)
        {
            if (m.Key.Length > 0) _pendingByKey[m.Key] = pending;
            if (m.HashKey.Length > 0) _pendingByKey[m.HashKey] = pending;
        }
        while (_pendingOrder.Count > MaxPending) ForgetPending(_pendingOrder.Dequeue());
    }

    private void ForgetPending(PendingIncident pending)
    {
        foreach (var m in pending.Members)
        {
            if (_pendingByKey.TryGetValue(m.Key, out var p) && ReferenceEquals(p, pending)) _pendingByKey.Remove(m.Key);
            if (_pendingByKey.TryGetValue(m.HashKey, out var q) && ReferenceEquals(q, pending)) _pendingByKey.Remove(m.HashKey);
        }
    }

    /// <summary>Known-rule hits that arrived after their record: promote the waiting incident, or add the
    /// rule to the card already on screen.</summary>
    private void ApplyLateHits(IReadOnlyList<string> keys)
    {
        foreach (var key in keys)
        {
            if (_pendingByKey.TryGetValue(key, out var pending))
            {
                ForgetPending(pending);
                Show(pending.GroupId, pending.Time, pending.Members, pending.EdgeLabels, pending.Severity, null);
            }
            else if (_cardByMemberKey.TryGetValue(key, out var card))
            {
                card.RefreshKnownRules();
            }
        }
        var now = DateTime.UtcNow;
        while (_pendingOrder.Count > 0 && _pendingOrder.Peek().ExpiresUtc < now) ForgetPending(_pendingOrder.Dequeue());
    }

    /// <summary>Records what this record says its program did. Returns the image path when it is a network
    /// record of an unsigned user-folder program, otherwise null.</summary>
    private string? Observe(string endpoint, string rawSource)
    {
        var r = JsonRecord.TryParse(rawSource, DateTimeOffset.UtcNow);
        if (r is null) return null;
        var pid = r.GetLong("pid") ?? 0;
        var ownName = r.GetString("process_name") ?? r.GetString("process") ?? r.GetString("creator") ?? "";
        var isOwner = endpoint is "process" or "network";
        if (isOwner && pid > 4 && ownName.Length > 0)
        {
            if (_programByPid.Count > 20000) _programByPid.Clear();
            _programByPid[pid] = ownName;
        }
        var name = !isOwner && _programByPid.TryGetValue(pid, out var known) ? known : ownName;
        if (name.Length == 0 || name.Equals("unknown", StringComparison.OrdinalIgnoreCase)) return null;

        if (!_activity.TryGetValue(name, out var activity))
        {
            if (_activity.Count >= MaxTrackedPrograms) return null;
            _activity[name] = activity = new ProgramActivity();
        }

        var path = r.GetString("image_path_raw") ?? r.GetString("path") ?? r.GetString("temp_path") ?? "";
        var action = r.GetString("action") ?? r.GetString("type") ?? "";
        var remoteIp = r.GetString("remote_ip");

        if (endpoint == "process")
        {
            if (path.Length > 0) activity.Add(activity.Processes, $"PID {pid} (parent {r.GetLong("real_parent_pid") ?? r.GetLong("parent_pid")})  {path}");
            // Only Downloads/Temp: signature_valid alone is unreliable (it reads false for signed apps such as
            // VS Code under AppData\Local\Programs), so a plain user-folder program is no longer flagged.
            if (r.GetBool("signature_valid") == false
                && !string.Equals(r.GetString("location_type"), "SYSTEM", StringComparison.OrdinalIgnoreCase)
                && (path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
                    || path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase))
                && _unsignedUserPrograms.Count < MaxTrackedPrograms)
                _unsignedUserPrograms[name] = path;
            return null;
        }

        if (!string.IsNullOrEmpty(remoteIp) && !remoteIp.StartsWith("127.") && remoteIp is not ("::1" or "0.0.0.0" or "::"))
        {
            activity.Add(activity.Network, $"{remoteIp}:{r.GetLong("remote_port")} (PID {pid})");
            return endpoint == "network" && _unsignedUserPrograms.TryGetValue(name, out var imagePath) ? imagePath : null;
        }

        if (endpoint != "network" && path.Length > 0)
            activity.Add(activity.Files, $"{(action == "compacted_repetitions" ? "repeated access" : action)}  {path}");
        return null;
    }
}

/// <summary>Distinct things one program was seen touching, with counts, bounded.</summary>
public sealed class ProgramActivity
{
    private const int MaxEntriesPerKind = 2000;
    public Dictionary<string, int> Processes { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, int> Network { get; } = new();
    public Dictionary<string, int> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
    public long Version { get; private set; }

    public void Add(Dictionary<string, int> kind, string key)
    {
        if (kind.TryGetValue(key, out var count)) kind[key] = count + 1;
        else if (kind.Count < MaxEntriesPerKind) kind[key] = 1;
        else return;
        Version++;
    }
}

/// <summary>One flagged incident — same shape as CorrelationGraphViewModel's IncidentViewModel
/// (own independent copy, see this file's own top doc comment for why), minus the pair/endpoint
/// filter keys that page's pentagon-click interaction needs and this page has no pentagon for, plus
/// the Severity this page exists to compute and show.</summary>
public sealed class FlaggedIncidentViewModel : ViewModelBase
{
    public long GroupId { get; }
    public string IncidentText => $"INC-{GroupId}";
    public string Time { get; }
    public IReadOnlyList<FlaggedSegmentViewModel> Segments { get; }
    public int TotalMemberCount { get; }
    public int HiddenMemberCount => Math.Max(0, TotalMemberCount - Segments.Count);
    public string MoreSegmentsText => HiddenMemberCount > 0
        ? $"+ {HiddenMemberCount} more endpoint record(s) in this incident (not rendered, to keep this page light -- included in the summary above)"
        : "";

    public string EndpointPathText { get; }
    public string CommonProcessesText { get; }
    public string CommonPidsText { get; }
    public string TimeSpanText { get; }
    public string TotalEventsText { get; }

    public string HeaderText => $"{Time}  {IncidentText}  —  {EndpointPathText}";
    public string CommonSummaryText => $"{CommonProcessesText}  |  PID(s): {CommonPidsText}  |  {TimeSpanText}  |  {TotalEventsText} real event(s) across {TotalMemberCount} endpoint record(s)";

    /// <summary>What EvidenceNotability.ClassifyIncident decided for this incident, and why --
    /// drives the card's background tint, the same ThemeBrushes.ForNotability lookup the Overview
    /// page's Recent Activity rows already use.</summary>
    public NotabilityLevel Severity { get; }
    public string SeverityReason { get; }
    public Brush SeverityBrush => ThemeBrushes.ForNotability(Severity);
    public string SeverityLabel => Severity == NotabilityLevel.StandsOut ? "Stands out" : "Notable";
    public string? SeverityTooltip => string.IsNullOrEmpty(SeverityReason) ? null : SeverityReason;

    // ── Known community rules (Sigma / Wazuh / imported) that matched one of this incident's records ──
    private readonly Func<IReadOnlyList<IReadOnlyList<KnownRuleHit>>>? _hitsProvider;
    private IReadOnlyList<IReadOnlyList<KnownRuleHit>> _memberHits = Array.Empty<IReadOnlyList<KnownRuleHit>>();
    public bool HasKnownRule => _memberHits.Any(h => h.Count > 0);
    /// <summary>Card tint: TITAN's own behavioural colour, blended with violet when a known rule matched too.</summary>
    public Brush CardBrush => ThemeBrushes.ForIncident(Severity, HasKnownRule);
    public string BadgeText => (Severity, HasKnownRule) switch
    {
        (NotabilityLevel.StandsOut, true) => "Stands out + known rule",
        (NotabilityLevel.Notable, true) => "Notable + known rule",
        (_, true) => "Known rule",
        (NotabilityLevel.StandsOut, _) => "Stands out",
        _ => "Notable"
    };
    private string _knownRulesText = "";
    public string KnownRulesText { get => _knownRulesText; private set => SetField(ref _knownRulesText, value); }

    /// <summary>Re-reads this incident's known-rule hits (one may arrive after the card was built).</summary>
    public void RefreshKnownRules()
    {
        if (_hitsProvider is null) return;
        _memberHits = _hitsProvider();
        var lines = new List<string>();
        for (var i = 0; i < _memberHits.Count && i < _allMembers.Count; i++)
            foreach (var h in _memberHits[i])
                lines.Add($"◆ [{h.SourceLabel}] {h.Title}  (level {h.Level}{(h.Mitre.Length > 0 ? ", ATT&CK " + h.Mitre : "")})" +
                          $"  —  {_allMembers[i].DisplayEndpoint}" +
                          (string.IsNullOrWhiteSpace(_allMembers[i].Subject) ? "" : $", {_allMembers[i].Subject}") +
                          (h.RescuedFromDrop ? "  [found by the dropped-events rescue scan]" : ""));
        var distinct = lines.Distinct().ToList();
        KnownRulesText = distinct.Count == 0 ? "" : string.Join("\n", distinct.Take(8)) +
            (distinct.Count > 8 ? $"\n+ {distinct.Count - 8} more rule match(es)" : "");
        OnPropertyChanged(nameof(HasKnownRule));
        OnPropertyChanged(nameof(CardBrush));
        OnPropertyChanged(nameof(BadgeText));
    }

    /// <summary>Every distinct reason among the members, each with the endpoint and process it came from.</summary>
    public string WhyFlaggedText { get; }

    /// <summary>Incidents with the same process, PID and reasons are the same activity repeating.</summary>
    public string ActivityKey { get; }

    public int SeenCount { get; private set; } = 1;
    private string _lastSeenTime = "";
    public string RepeatText => SeenCount > 1 ? $"Seen {SeenCount:N0} times, first {Time}, last {_lastSeenTime} (first incident shown below)" : "";

    public void AddRepeat(string time)
    {
        SeenCount++;
        _lastSeenTime = time;
        OnPropertyChanged(nameof(RepeatText));
    }

    private readonly string[] _flaggedPrograms;
    private const int MaxFilesShown = 8;
    private const int MaxNetworkShown = 6;
    private const int MaxProcessesShown = 5;
    private const int MaxFoldersShown = 5;

    /// <summary>"close  C:\\a\\b\\c.txt" -> "C:\\a\\b".</summary>
    private static string FolderOf(string entry)
    {
        var path = entry.Contains("  ") ? entry[(entry.IndexOf("  ", StringComparison.Ordinal) + 2)..] : entry;
        var cut = path.LastIndexOf('\\');
        return cut > 0 ? path[..cut] : path;
    }
    private long _activityVersion = -1;
    private string _activityText = "";
    public string ActivityText { get => _activityText; private set => SetField(ref _activityText, value); }

    /// <summary>What the program(s) that caused the flag touched, across all sensors, matched by program name.</summary>
    public void UpdateActivity(IReadOnlyDictionary<string, ProgramActivity> byProgram)
    {
        var mine = _flaggedPrograms.Where(byProgram.ContainsKey).Select(p => (Name: p, Activity: byProgram[p])).ToList();
        var version = mine.Sum(m => m.Activity.Version);
        if (version == _activityVersion) return;
        _activityVersion = version;

        // Compact by design: a card is a summary, Unified Logs has every line. Changes (write/create/
        // delete/rename) are listed one by one; plain opens/closes are grouped by folder with counts.
        var lines = new List<string>();
        foreach (var (name, a) in mine)
        {
            lines.Add($"What {name} did (all sensors)");

            var net = a.Network.OrderByDescending(n => n.Value).ToList();
            lines.Add($"Network: {net.Count} destination(s)");
            lines.AddRange(net.Take(MaxNetworkShown).Select(n => $"   \u2022 {n.Key}  \u00d7{n.Value:N0}"));
            if (net.Count > MaxNetworkShown) lines.Add($"   + {net.Count - MaxNetworkShown} more destination(s)");

            // One line per PID: repeated snapshots of a PID report differing parents, the first one seen is kept.
            var processes = a.Processes.Keys.GroupBy(k => k.Split(' ')[1]).Select(g => g.First()).ToList();
            lines.Add($"Processes: {processes.Count}");
            lines.AddRange(processes.Take(MaxProcessesShown).Select(p => $"   \u2022 {p}"));
            if (processes.Count > MaxProcessesShown) lines.Add($"   + {processes.Count - MaxProcessesShown} more");

            // Self-extracting programs unpack hundreds of files into Temp\_MEI*; summarised so it cannot bury the rest.
            var files = a.Files.Where(f => !f.Key.Contains(@"\Temp\_MEI", StringComparison.OrdinalIgnoreCase)).ToList();
            var unpacked = a.Files.Count - files.Count;
            static bool IsRead(string key) => key.StartsWith("open") || key.StartsWith("close") || key.StartsWith("repeated");
            var changes = files.Where(f => !IsRead(f.Key)).OrderBy(f => f.Key, StringComparer.OrdinalIgnoreCase).ToList();
            var reads = files.Where(f => IsRead(f.Key)).ToList();
            lines.Add($"Files changed: {changes.Count}");
            lines.AddRange(changes.Take(MaxFilesShown).Select(f => $"   \u2022 {f.Key}"));
            if (changes.Count > MaxFilesShown) lines.Add($"   + {changes.Count - MaxFilesShown} more, see Unified Logs");
            if (reads.Count > 0)
            {
                var folders = reads.GroupBy(f => FolderOf(f.Key), StringComparer.OrdinalIgnoreCase)
                    .Select(g => (Folder: g.Key, Files: g.Count(), Events: g.Sum(x => x.Value)))
                    .OrderByDescending(g => g.Files).ToList();
                lines.Add($"Files only opened/closed: {reads.Count} in {folders.Count} folder(s)");
                lines.AddRange(folders.Take(MaxFoldersShown).Select(g => $"   \u2022 {g.Folder}  ({g.Files:N0} file(s), {g.Events:N0} access(es))"));
                if (folders.Count > MaxFoldersShown) lines.Add($"   + {folders.Count - MaxFoldersShown} more folder(s)");
            }
            if (unpacked > 0)
                lines.Add($"Unpacked itself into a Temp _MEI folder: {unpacked} file record(s)");
        }
        ActivityText = string.Join("\n", lines);
    }

    public bool Matches(string filter) => filter.Length == 0
        || new[] { IncidentText, CommonProcessesText, CommonPidsText, WhyFlaggedText, EndpointPathText, ActivityText, KnownRulesText }
            .Any(t => t.Contains(filter, StringComparison.OrdinalIgnoreCase));

    /// <summary>Santosh: "check any one incident... not only fingerprint, we will also check other
    /// stuff" -- same real MalwareBazaar + VirusTotal lookup IncidentViewModel already offers, kept
    /// for feature parity on this page's own cards.</summary>
    public RelayCommand CheckOnlineCommand { get; }

    private bool _isCheckingOnline;
    public bool IsCheckingOnline { get => _isCheckingOnline; private set => SetField(ref _isCheckingOnline, value); }

    private string _onlineCheckResultText = "";
    public string OnlineCheckResultText { get => _onlineCheckResultText; private set => SetField(ref _onlineCheckResultText, value); }

    private readonly IReadOnlyList<CorrelationMemberViewModel> _allMembers;
    private static CustomRuleApiClient? _sharedApiClient;

    public FlaggedIncidentViewModel(long groupId, string time, IReadOnlyList<CorrelationMemberViewModel> allMembers,
        IReadOnlyList<string> edgeLabelsToNext, NotabilityResult severity, int maxDisplayedSegments, string? onlyReason = null,
        Func<IReadOnlyList<IReadOnlyList<KnownRuleHit>>>? hitsProvider = null)
    {
        _allMembers = allMembers;
        _hitsProvider = hitsProvider;
        RefreshKnownRules();
        CheckOnlineCommand = new RelayCommand(async () => await CheckOnlineAsync(), () => !IsCheckingOnline);
        GroupId = groupId;
        Time = time;
        TotalMemberCount = allMembers.Count;
        Severity = severity.Level;
        SeverityReason = severity.Reason;

        EndpointPathText = string.Join(" → ", allMembers.Select(m => m.DisplayEndpoint));

        var processes = allMembers.Select(m => m.Subject).Where(s => !string.IsNullOrWhiteSpace(s) && !s.StartsWith('(')).Distinct().ToList();
        CommonProcessesText = processes.Count == 0 ? "no named process/device"
            : string.Join(", ", processes.Take(6)) + (processes.Count > 6 ? $" (+{processes.Count - 6} more)" : "");

        var pids = allMembers.Select(m => m.Pid).Where(p => p > 0).Distinct().ToList();
        CommonPidsText = pids.Count == 0 ? "none reported"
            : string.Join(", ", pids.Take(8)) + (pids.Count > 8 ? $" (+{pids.Count - 8} more)" : "");

        var times = allMembers.Select(m => m.TUnixMs).Where(t => t > 0).ToList();
        TimeSpanText = times.Count == 0 ? "time unavailable"
            : times.Min() == times.Max() ? "single point in time"
            : $"{times.Max() - times.Min():N0} ms span";

        TotalEventsText = allMembers.Sum(m => Math.Max(1, m.RepeatCount)).ToString("N0");

        // Same classifier and rules as the incident-level verdict, run one member at a time.
        var memberReasons = allMembers.Select(m => EvidenceNotability.ClassifyIncident(
            new[] { new EvidenceNotability.IncidentMember(m.Endpoint, m.RawSource) }).Reason).ToList();
        if (onlyReason is not null) memberReasons = allMembers.Select(_ => onlyReason).ToList();

        bool HasHit(int i) => i < _memberHits.Count && _memberHits[i].Count > 0;
        _flaggedPrograms = allMembers.Where((m, i) => memberReasons[i].Length > 0 || HasHit(i))
            .Select(m => JsonRecord.TryParse(m.RawSource, DateTimeOffset.UtcNow)?.GetString("process_name") ?? "")
            .Where(n => n.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        var why = allMembers.Select((m, i) => (Member: m, Reason: memberReasons[i]))
            .Where(x => x.Reason.Length > 0)
            .GroupBy(x => x.Reason)
            .Select(g => $"• {g.Key}  —  {g.First().Member.DisplayEndpoint}" +
                         (string.IsNullOrWhiteSpace(g.First().Member.Subject) ? "" : $", {g.First().Member.Subject}"))
            .ToList();
        WhyFlaggedText = why.Count > 0 ? string.Join("\n", why)
            : severity.Reason.Length > 0 ? $"• {severity.Reason}"
            : "• TITAN's own behaviour checks saw nothing unusual here; a known detection rule matched (see below).";

        var ruleKey = string.Join(";", _memberHits.SelectMany(h => h).Select(h => h.RuleId).Distinct().OrderBy(r => r, StringComparer.Ordinal));
        var reasonKey = string.Join(";", memberReasons.Where(r => r.Length > 0).Distinct().OrderBy(r => r, StringComparer.Ordinal)) + "|" + ruleKey;
        ActivityKey = $"{severity.Level}|{CommonProcessesText}|{CommonPidsText}|{reasonKey}";

        var shown = Math.Min(allMembers.Count, maxDisplayedSegments);
        var segments = new List<FlaggedSegmentViewModel>(shown);
        for (var i = 0; i < shown; i++)
        {
            var isLast = i == shown - 1;
            var edgeLabel = i < edgeLabelsToNext.Count ? edgeLabelsToNext[i] : "";
            var ruleText = HasHit(i) ? string.Join("\n", _memberHits[i].Take(3).Select(h => $"◆ {h.SourceLabel}: {h.Title}")) : "";
            segments.Add(new FlaggedSegmentViewModel(allMembers[i], isLast ? "" : edgeLabel, isLast, memberReasons[i], ruleText));
        }
        Segments = segments;
    }

    private static CustomRuleApiClient ApiClient => _sharedApiClient ??=
        new CustomRuleApiClient(App.Fleet.Settings.CustomRuleApiBaseUrl, App.Fleet.Settings.CustomRuleDataDirectory);

    private (List<string> Hashes, List<string> Ips) ExtractObservables()
    {
        var hashes = new List<string>();
        var ips = new List<string>();
        foreach (var member in _allMembers)
        {
            var resolution = EvidenceResolver.Resolve(
                new EvidenceReference(member.Endpoint, member.NativeRecordId, member.NativeSessionId,
                    member.NativeSourceFile, member.NativeByteOffset, member.NativeContentHash, member.RawSource),
                App.Fleet.Settings.Endpoints);
            if (string.IsNullOrWhiteSpace(resolution.Content) || resolution.Content == "No embedded evidence copy is available.") continue;

            try
            {
                using var doc = JsonDocument.Parse(resolution.Content);
                var root = doc.RootElement;
                foreach (var field in new[] { "current_sha256", "sha256" })
                {
                    if (root.TryGetProperty(field, out var h) && h.ValueKind == JsonValueKind.String)
                    {
                        var v = h.GetString();
                        if (!string.IsNullOrWhiteSpace(v) && !hashes.Contains(v)) hashes.Add(v!);
                    }
                }
                foreach (var field in new[] { "remote_ip", "packet_dst_ip", "dest_ip" })
                {
                    if (root.TryGetProperty(field, out var ip) && ip.ValueKind == JsonValueKind.String)
                    {
                        var v = ip.GetString();
                        if (!string.IsNullOrWhiteSpace(v) && !ips.Contains(v) && v != "0.0.0.0") ips.Add(v!);
                    }
                }
            }
            catch (JsonException) { /* not parseable JSON -- skip, never guess */ }
        }
        return (hashes.Take(5).ToList(), ips.Take(5).ToList());
    }

    private async Task CheckOnlineAsync()
    {
        if (IsCheckingOnline) return;
        IsCheckingOnline = true;
        OnlineCheckResultText = "Extracting real observables from this incident...";
        try
        {
            var (hashes, ips) = ExtractObservables();
            if (hashes.Count == 0 && ips.Count == 0)
            {
                OnlineCheckResultText = "No checkable observable (file hash or destination IP) found in this incident's resolvable evidence.";
                return;
            }

            OnlineCheckResultText = $"Checking {hashes.Count} hash(es) and {ips.Count} IP(s) against MalwareBazaar/VirusTotal...";
            var result = await ApiClient.IncidentIntelCheckAsync(hashes, ips);

            if (!result.Reachable)
            {
                OnlineCheckResultText = $"Custom Rule API is unreachable ({result.TransportError}).";
                return;
            }
            if (!result.Success || result.Body is null)
            {
                OnlineCheckResultText = $"Lookup failed: {result.RawBody}";
                return;
            }

            var lines = new List<string>();
            if (result.Body.Value.TryGetProperty("results", out var results) && results.ValueKind == JsonValueKind.Array)
            {
                foreach (var r in results.EnumerateArray())
                {
                    var observable = r.TryGetProperty("observable", out var o) ? o.GetString() : "?";
                    var service = r.TryGetProperty("service", out var s) ? s.GetString() : "?";
                    var configured = r.TryGetProperty("configured", out var c) && c.GetBoolean();
                    if (!configured) { lines.Add($"{observable} [{service}]: not configured."); continue; }
                    var error = r.TryGetProperty("error", out var e) ? e.GetString() : null;
                    if (!string.IsNullOrEmpty(error)) { lines.Add($"{observable} [{service}]: {error}"); continue; }
                    var verdict = r.TryGetProperty("verdict", out var v) ? v.GetString() : "";
                    lines.Add($"{observable} [{service}]: {verdict}");
                }
            }
            OnlineCheckResultText = string.Join("\n", lines);
        }
        catch (Exception ex)
        {
            OnlineCheckResultText = $"Unexpected error: {ex.Message}";
        }
        finally
        {
            IsCheckingOnline = false;
        }
    }
}

/// <summary>A chain card on this page: the shared ChainSegmentViewModel shape plus why this one member was flagged.</summary>
public sealed record FlaggedSegmentViewModel(CorrelationMemberViewModel Member, string EdgeLabelToNext, bool IsLast, string FlagReason,
    string RuleText = "")
{
    public string ArrowText => IsLast ? "" : "→";
    public bool IsFlagged => FlagReason.Length > 0;
    public bool HasRule => RuleText.Length > 0;
}
