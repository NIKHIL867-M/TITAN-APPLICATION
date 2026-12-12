using TitanEndpoint.Core.Config;
using TitanEndpoint.Core.Json;

namespace TitanEndpoint.Core.Evidence;

/// <summary>
/// Santosh, 2026-11-18: "add some colors ... based on some certain criteria" so a raw evidence
/// row that merely happened for 1-2 seconds doesn't look identical to everything else on screen.
///
/// Deliberately NOT a detection/threat engine (TITAN_MASTER_CONTEXT.md: "comprehensive monitoring
/// coverage is the current goal, not anomaly detection" — this must never contradict that, and
/// must never be labeled "threat"/"malicious" anywhere above this type). It is a pure, stateless
/// visual-triage classifier: every rule below reads ONLY a field a real collector already writes
/// into its own JSONL schema (confirmed against real captured lines, not guessed), and reuses a
/// field the Application endpoint already computes (amsi_bypass/credential_access/
/// process_injection/pattern_hits) rather than re-deriving anything. A record this can't confidently
/// read always falls back to Routine — never guesses.
/// </summary>
public enum NotabilityLevel
{
    /// <summary>Nothing about this specific record's own fields stood out. The large majority of
    /// rows land here, by design — this is a highlight layer, not a classifier for every row.</summary>
    Routine,
    /// <summary>One concrete, named signal fired (e.g. unsigned executable, elevated process).</summary>
    Notable,
    /// <summary>A strong signal fired, or more than one signal stacked on the same record.</summary>
    StandsOut
}

public readonly record struct NotabilityResult(NotabilityLevel Level, string Reason)
{
    public static readonly NotabilityResult Routine = new(NotabilityLevel.Routine, "");
}

public static class EvidenceNotability
{
    public static NotabilityResult Classify(EndpointId endpoint, JsonRecord record) => endpoint switch
    {
        EndpointId.Process => ClassifyProcess(record),
        EndpointId.Application => ClassifyApplication(record),
        EndpointId.File => ClassifyFile(record),
        EndpointId.Network => ClassifyNetwork(record),
        EndpointId.Port => ClassifyPort(record),
        _ => NotabilityResult.Routine
    };

    /// <summary>One member of a Correlator-joined incident, as the Correlator's own output already
    /// carries it (CorrelationMemberViewModel.Endpoint / .RawSource) — kept separate from
    /// JsonRecord/EndpointId so this file's only dependency stays the raw strings the Correlator
    /// itself writes, not any particular GUI view-model's shape.</summary>
    public readonly record struct IncidentMember(string Endpoint, string RawSource);

    /// <summary>Santosh, 2026-11-21: "in this new copied incident graph it should need to show the
    /// proper incident... only the events that are suspicious" — the Flagged Incidents page's own
    /// filter rule, additive to (never replacing) <see cref="Classify"/> above, which stays exactly
    /// as the Overview page already uses it.
    ///
    /// Severity for a whole incident = the single highest severity among its own members, computed
    /// by re-running the SAME per-record Classify on each one — never a separate, looser rule for
    /// the same field. One extra rule exists ONLY at this incident level (not reused on the Overview
    /// feed, by design): a Process member whose own identity could not be resolved (process_name
    /// empty, not a process_stop — see ClassifyProcess's own comment on why that combination is
    /// where the native collector's check is actually meaningful) is left Routine on the Overview
    /// feed (an isolated blank row is usually nothing), but here it is Notable, because this method
    /// is only ever called for a group the Correlator already proved is a real, connected,
    /// cross-endpoint incident (see FlaggedIncidentsViewModel.Ingest's "connections" gate) — an
    /// unidentified process genuinely participating in real correlated activity is a stronger,
    /// more specific context than a lone unresolved snapshot, and is exactly the gap a real test run
    /// (FlickDrop.exe, 2026-11-21) exposed: every one of its own member records read Routine
    /// individually, yet the Correlator still proved they were one real, connected incident.</summary>
    public static NotabilityResult ClassifyIncident(IEnumerable<IncidentMember> members)
    {
        var best = NotabilityResult.Routine;
        foreach (var member in members)
        {
            var endpoint = MapEndpointString(member.Endpoint);
            if (endpoint is null) continue;
            var record = JsonRecord.TryParse(member.RawSource, DateTimeOffset.UtcNow);
            if (record is null) continue;

            var perRecord = Classify(endpoint.Value, record);
            if (perRecord.Level > best.Level) best = perRecord;

            if (endpoint == EndpointId.Process
                && NotabilityLevel.Notable > best.Level
                && string.IsNullOrEmpty(record.GetString("process_name"))
                && !string.Equals(record.GetString("event_subtype"), "process_stop", StringComparison.OrdinalIgnoreCase))
            {
                best = new NotabilityResult(NotabilityLevel.Notable,
                    "A process in this incident could not be identified by name");
            }
        }
        return best;
    }

    /// <summary>Correlator's own "endpoint" field spelling (CORRELATOR\correlation_engine.h: "port",
    /// "process", "file_integrity", "network", "application") -- a small, deliberately duplicated
    /// mapping (this codebase's own established convention; see EvidenceResolver.FindDefinition and
    /// CorrelationMemberViewModel.DisplayEndpoint for the other two independent copies of the same
    /// handful of strings) rather than a new shared dependency for five lines.</summary>
    private static EndpointId? MapEndpointString(string endpoint) => endpoint switch
    {
        "process" => EndpointId.Process,
        "network" => EndpointId.Network,
        "application" => EndpointId.Application,
        "file" or "file_integrity" => EndpointId.File,
        "port" or "usb" => EndpointId.Port,
        _ => null
    };

    // Process endpoint: signature_valid, elevation, image_path_raw, location_type are all real
    // fields written by PROCESS ENDPOINT\titan_fixed\event.cpp. signature_valid is NOT trustworthy
    // on its own — confirmed live against a real captured log (2026-11-18) that it reads 100%
    // false (35/35) for BOTH conhost.exe and powershell.exe, two genuine signed Microsoft binaries
    // running from C:\Windows\System32, while svchost.exe/explorer.exe correctly read true; a
    // native-collector signature-check limitation (System32's catalog-signed binaries, most likely
    // — out of scope for this GUI-side classifier to fix), not evidence of anything. "elevation
    // full" was tested the same way and dropped entirely: TITAN's own sensors require Administrator,
    // so every single child process observed in a normal session legitimately reports full
    // elevation — it is not a signal here at all, just how this product always runs.
    //
    // What's left, deliberately conservative: StandsOut only when THREE independent fields agree
    // — unsigned, a non-system location_type, AND a path under a user-writable Temp/Downloads
    // folder. No real signed system binary observed in testing (System32, Program Files) matches
    // all three; a one-off test program dropped in Downloads (FlickDrop.exe, 2026-11-18) did.
    private static NotabilityResult ClassifyProcess(JsonRecord r)
    {
        var hasIdentity = !string.IsNullOrEmpty(r.GetString("process_name"));
        var isExitEvent = string.Equals(r.GetString("event_subtype"), "process_stop", StringComparison.OrdinalIgnoreCase);
        var unsigned = hasIdentity && !isExitEvent && r.GetBool("signature_valid") == false;
        var notSystemLocation = !string.Equals(r.GetString("location_type"), "SYSTEM", StringComparison.OrdinalIgnoreCase);
        var path = r.GetString("image_path_raw") ?? "";
        var fromWritablePath = ContainsAny(path, @"\Temp\", @"\Downloads\", @"\AppData\Local\Temp");

        if (unsigned && notSystemLocation && fromWritablePath)
            return new NotabilityResult(NotabilityLevel.StandsOut, "Unsigned executable, run from Downloads/Temp");

        return NotabilityResult.Routine;
    }

    // Application endpoint: amsi_bypass / credential_access / process_injection / pattern_hits are
    // the sensor's OWN existing heuristic fields (APP\src\applog_monitor.cpp) — reused as-is, never
    // re-derived here.
    private static NotabilityResult ClassifyApplication(JsonRecord r)
    {
        var flags = new List<string>();
        if (r.GetBool("amsi_bypass") == true) flags.Add("possible AMSI bypass pattern");
        if (r.GetBool("credential_access") == true) flags.Add("credential-access pattern");
        if (r.GetBool("process_injection") == true) flags.Add("process-injection pattern");

        if (flags.Count > 1)
            return new NotabilityResult(NotabilityLevel.StandsOut, string.Join(" + ", flags));
        if (flags.Count == 1)
            return new NotabilityResult(NotabilityLevel.StandsOut, flags[0]);
        if ((r.GetLong("pattern_hits") ?? 0) > 0)
            return new NotabilityResult(NotabilityLevel.Notable, "Matched a watched behavioral pattern");

        return NotabilityResult.Routine;
    }

    // File endpoint (FIM): protected / executable / content_changed are real fields written by
    // FILEEE\file_processor.cpp (confirmed against captured fim_events.json lines).
    private static NotabilityResult ClassifyFile(JsonRecord r)
    {
        var isProtected = r.GetBool("protected") == true;
        var isExecutable = r.GetBool("executable") == true;
        var contentChanged = r.GetBool("content_changed") == true;
        var action = r.GetString("action") ?? "";

        if (isProtected && contentChanged)
            return new NotabilityResult(NotabilityLevel.StandsOut, "Protected file's content changed");
        if (isExecutable && string.Equals(action, "write", StringComparison.OrdinalIgnoreCase))
            return new NotabilityResult(NotabilityLevel.Notable, "Executable file written to disk");

        return NotabilityResult.Routine;
    }

    // Network endpoint: protocol is a real field written by NETOWRK ENDPOINT\protocol_decoder.cpp.
    // Deliberately conservative — "decoder could not classify this traffic" is the only signal
    // available without over-claiming (no signature/reputation data exists per-packet).
    private static NotabilityResult ClassifyNetwork(JsonRecord r)
    {
        var protocol = r.GetString("protocol") ?? r.GetString("record_type") ?? "";
        if (string.Equals(protocol, "UNKNOWN", StringComparison.OrdinalIgnoreCase))
            return new NotabilityResult(NotabilityLevel.Notable, "Decoder could not classify this traffic");

        return NotabilityResult.Routine;
    }

    // Port/USB endpoint: mount_point + duration_seconds are real fields documented in
    // CORRELATOR\correlation_engine.h as the only ones a USB_SESSION_END record carries.
    private static NotabilityResult ClassifyPort(JsonRecord r)
    {
        var type = r.GetString("type") ?? "";
        var duration = r.GetLong("duration_seconds");
        if (string.Equals(type, "USB_SESSION_END", StringComparison.OrdinalIgnoreCase) && duration is >= 0 and < 3)
            return new NotabilityResult(NotabilityLevel.Notable, "USB device mounted and removed within seconds");

        return NotabilityResult.Routine;
    }

    private static bool ContainsAny(string haystack, params string[] needles)
    {
        foreach (var n in needles)
            if (haystack.Contains(n, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}
