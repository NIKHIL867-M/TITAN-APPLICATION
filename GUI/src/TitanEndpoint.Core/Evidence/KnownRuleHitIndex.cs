using System.Text;
using System.Text.Json;

namespace TitanEndpoint.Core.Evidence;

/// <summary>One known community rule (Sigma / Wazuh / imported pack) that matched one native record.</summary>
public sealed record KnownRuleHit(string RuleId, string Source, string Title, string Level, string Severity,
    IReadOnlyList<string> Tags, string Process, bool RescuedFromDrop)
{
    public string SourceLabel => Source switch { "sigma" => "Sigma", "wazuh" => "Wazuh", "titan" => "Imported", _ => Source };
    public string Mitre => string.Join(", ", Tags.Where(t => t.StartsWith("attack.t", StringComparison.OrdinalIgnoreCase))
        .Select(t => t[7..].ToUpperInvariant()).Take(3));
}

/// <summary>Tails CUSTOM RULE\data\known_rule_hits.jsonl (written by the watcher's knownrules engine) and
/// answers "did a known rule match this exact native record?". The key is the record's own identity
/// (session_id + record_id, or its content_hash) -- the same identity Correlator incident members carry --
/// so the join is exact, never a guess by time or PID. Bounded: oldest keys are forgotten first.</summary>
public sealed class KnownRuleHitIndex
{
    private const int MaxKeys = 20000;
    private readonly string _path;
    private readonly Dictionary<string, List<KnownRuleHit>> _byKey = new(StringComparer.Ordinal);
    private readonly Queue<string> _order = new();
    private long _offset;
    private long _lastLength = -1;

    public KnownRuleHitIndex(string customRuleDataDirectory)
        => _path = Path.Combine(customRuleDataDirectory ?? "", "known_rule_hits.jsonl");

    public static string Key(string? sessionId, long recordId) =>
        string.IsNullOrEmpty(sessionId) || recordId <= 0 ? "" : $"{sessionId}|{recordId}";

    public static string HashKey(string? contentHash) => string.IsNullOrEmpty(contentHash) ? "" : $"h|{contentHash}";

    public IReadOnlyList<KnownRuleHit> For(string? sessionId, long recordId, string? contentHash)
    {
        if (_byKey.TryGetValue(Key(sessionId, recordId), out var a)) return a;
        if (_byKey.TryGetValue(HashKey(contentHash), out var b)) return b;
        return Array.Empty<KnownRuleHit>();
    }

    /// <summary>Reads lines appended since the last call; returns the keys that gained a hit.</summary>
    public IReadOnlyList<string> Poll()
    {
        var added = new List<string>();
        try
        {
            if (!File.Exists(_path)) return added;
            using var fs = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < _offset || fs.Length < _lastLength) _offset = 0;      // rotated
            _lastLength = fs.Length;
            if (fs.Length == _offset) return added;
            fs.Seek(_offset, SeekOrigin.Begin);
            var buffer = new byte[(int)Math.Min(fs.Length - _offset, 4 * 1024 * 1024)];
            var read = 0;
            while (read < buffer.Length)
            {
                var n = fs.Read(buffer, read, buffer.Length - read);
                if (n == 0) break;
                read += n;
            }
            // Only whole lines: a line still being written waits for the next poll.
            var end = Array.LastIndexOf(buffer, (byte)'\n', Math.Max(0, read - 1));
            if (end < 0) return added;
            foreach (var raw in Encoding.UTF8.GetString(buffer, 0, end + 1).Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.Length == 0) continue;
                if (TryParse(line, out var keys, out var hit))
                    foreach (var k in keys) { Add(k, hit!); added.Add(k); }
            }
            _offset += end + 1;
        }
        catch (IOException) { /* file being rotated or written: next poll picks it up */ }
        catch (UnauthorizedAccessException) { }
        return added;
    }

    private void Add(string key, KnownRuleHit hit)
    {
        if (!_byKey.TryGetValue(key, out var list))
        {
            _byKey[key] = list = new List<KnownRuleHit>(1);
            _order.Enqueue(key);
            while (_order.Count > MaxKeys) _byKey.Remove(_order.Dequeue());
        }
        if (!list.Any(h => h.RuleId == hit.RuleId)) list.Add(hit);
    }

    private static bool TryParse(string line, out List<string> keys, out KnownRuleHit? hit)
    {
        keys = new List<string>(2);
        hit = null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            if (!r.TryGetProperty("match_key", out var mk) || mk.ValueKind != JsonValueKind.Object) return false;
            var session = Str(mk, "session_id");
            // record_id is a number in native records, but tolerate a numeric string too.
            var record = !mk.TryGetProperty("record_id", out var rid) ? 0
                : rid.ValueKind == JsonValueKind.Number && rid.TryGetInt64(out var rv) ? rv
                : rid.ValueKind == JsonValueKind.String && long.TryParse(rid.GetString(), out var rs) ? rs : 0;
            var k1 = Key(session, record);
            var k2 = HashKey(Str(mk, "content_hash"));
            if (k1.Length > 0) keys.Add(k1);
            if (k2.Length > 0) keys.Add(k2);
            if (keys.Count == 0) return false;
            var tags = r.TryGetProperty("tags", out var t) && t.ValueKind == JsonValueKind.Array
                ? t.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList()
                : new List<string>();
            hit = new KnownRuleHit(Str(r, "rule_id"), Str(r, "source"), Str(r, "title"), Str(r, "level"),
                Str(r, "severity"), tags, Str(mk, "process"),
                r.TryGetProperty("rescued_from_drop", out var rd) && rd.ValueKind == JsonValueKind.True);
            return true;
        }
        catch (JsonException) { return false; }
    }

    // Sigma levels are words ("high"), Wazuh levels are numbers (12): both are shown as text.
    private static string Str(JsonElement e, string name) =>
        !e.TryGetProperty(name, out var v) ? ""
        : v.ValueKind == JsonValueKind.String ? v.GetString() ?? ""
        : v.ValueKind == JsonValueKind.Number ? v.GetRawText() : "";
}
