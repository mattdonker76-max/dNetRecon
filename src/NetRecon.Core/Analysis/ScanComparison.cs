using System.Globalization;
using System.Net;
using System.Text;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Vendors;

namespace NetRecon.Core.Analysis;

/// <summary>One scan, as offered in the compare drop-downs.</summary>
public sealed record ScanRunSummary(string Id, string SourceType, string? ToolVersion, string? Scope, DateTimeOffset StartedAt, int DeviceCount)
{
    public string Display =>
        $"{StartedAt.ToLocalTime():yyyy-MM-dd HH:mm}  ·  {(SourceType == SourceType_Arp ? "Quick scan" : SourceType)}  ·  {Scope ?? "unknown scope"}  ·  {DeviceCount} device{(DeviceCount == 1 ? "" : "s")}";

    private const string SourceType_Arp = Model.SourceType.Arp;
}

public enum ChangeKind
{
    New,
    Missing,
    Changed,
}

public sealed record DeviceChange(ChangeKind Kind, string DeviceId, string? Ip, string? Name, string Detail);

public sealed record ScanComparisonResult(
    ScanRunSummary Baseline,
    ScanRunSummary Later,
    IReadOnlyList<DeviceChange> Changes,
    int Unchanged,
    bool ScopesKnown)
{
    public int Count(ChangeKind kind) => Changes.Count(c => c.Kind == kind);
}

/// <summary>
/// Compares what two scans of the same network saw: devices that appeared,
/// devices that went missing, and devices whose address, name, OS, MAC or
/// open ports changed.
/// </summary>
/// <remarks>
/// Only devices inside BOTH scans' targets are judged new or missing, so
/// comparing a /24 with a single-address scan does not report 253 missing
/// devices. Ports are compared only when both scans checked ports.
/// Facts come from each scan's own observations (append-only), so the
/// comparison is exactly what each scan recorded, not today's projection.
/// </remarks>
public static class ScanComparer
{
    /// <summary>Every scan of a network (manual edits excluded), newest first.</summary>
    public static IReadOnlyList<ScanRunSummary> Runs(Database db, string network)
    {
        var list = new List<ScanRunSummary>();
        using var cmd = db.Command("""
            SELECT s.scan_run_id, s.source_type, s.tool_version, s.target_scope, s.started_at,
                   (SELECT COUNT(DISTINCT o.device_id) FROM observation o WHERE o.scan_run_id = s.scan_run_id)
            FROM scan_run s
            WHERE s.network = $net AND s.source_type <> 'manual'
            ORDER BY s.started_at DESC
            """);
        cmd.Parameters.AddWithValue("$net", network);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new ScanRunSummary(r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2),
                r.IsDBNull(3) ? null : r.GetString(3), Database.ParseTimestamp(r.GetString(4)), r.GetInt32(5)));
        return list;
    }

    private sealed class Facts
    {
        public string? Ip;
        public string? Mac;
        public string? Hostname;
        public string? Os;
        public SortedSet<string> Ports = new(StringComparer.Ordinal);
    }

    public static ScanComparisonResult Compare(Database db, string baselineRunId, string laterRunId)
    {
        var baselineRun = Find(db, baselineRunId);
        var laterRun = Find(db, laterRunId);
        if (baselineRun.StartedAt > laterRun.StartedAt)
            (baselineRun, laterRun) = (laterRun, baselineRun);

        var before = LoadFacts(db, baselineRun.Id);
        var after = LoadFacts(db, laterRun.Id);
        var beforePorts = RecordedPorts(db, baselineRun.Id);
        var afterPorts = RecordedPorts(db, laterRun.Id);

        var beforeKnown = ScanTarget.TryGetRanges(baselineRun.Scope, out var beforeRanges);
        var afterKnown = ScanTarget.TryGetRanges(laterRun.Scope, out var afterRanges);
        bool InScope(bool known, IReadOnlyList<(uint, uint)> ranges, string? ip) =>
            !known || (ip is not null && IPAddress.TryParse(ip, out var a) && ScanTarget.Covers(ranges, a));

        var names = DeviceNames(db, before.Keys.Concat(after.Keys));

        // Scans recorded before 0.3 have no per-scan address: fall back to the device's current one.
        foreach (var (id, f) in before.Concat(after))
            f.Ip ??= db.Scalar("SELECT best_primary_ip FROM device WHERE device_id = $id", null, ("$id", id)) as string;
        var changes = new List<DeviceChange>();
        var unchanged = 0;

        foreach (var (id, f) in after)
        {
            if (before.TryGetValue(id, out var b))
            {
                var details = new List<string>();
                if (b.Ip != f.Ip && b.Ip is not null && f.Ip is not null)
                    details.Add($"IP {b.Ip} → {f.Ip}" + (b.Mac is not null && b.Mac == f.Mac ? " (same MAC, so the same device)" : ""));
                if (b.Mac != f.Mac && b.Mac is not null && f.Mac is not null)
                    details.Add($"MAC {b.Mac} → {f.Mac}");
                if (b.Hostname != f.Hostname && b.Hostname is not null && f.Hostname is not null)
                    details.Add($"Name {b.Hostname} → {f.Hostname}");
                if (b.Os != f.Os && b.Os is not null && f.Os is not null)
                    details.Add($"OS {b.Os} → {f.Os}");
                if (beforePorts && afterPorts)
                {
                    var added = f.Ports.Except(b.Ports).ToList();
                    var removed = b.Ports.Except(f.Ports).ToList();
                    if (added.Count + removed.Count > 0)
                        details.Add("Ports: " + string.Join(", ", added.Select(p => "+" + p).Concat(removed.Select(p => "−" + p))));
                }

                if (details.Count > 0)
                    changes.Add(new DeviceChange(ChangeKind.Changed, id, f.Ip, names.GetValueOrDefault(id), string.Join(".  ", details) + "."));
                else
                    unchanged++;
            }
            else if (InScope(beforeKnown, beforeRanges, f.Ip))
            {
                changes.Add(new DeviceChange(ChangeKind.New, id, f.Ip, names.GetValueOrDefault(id),
                    "Not in the baseline scan." + (f.Mac is not null ? $" MAC {f.Mac}." : "")));
            }
        }

        foreach (var (id, b) in before)
        {
            if (after.ContainsKey(id) || !InScope(afterKnown, afterRanges, b.Ip))
                continue;
            changes.Add(new DeviceChange(ChangeKind.Missing, id, b.Ip, names.GetValueOrDefault(id),
                $"In the baseline scan, did not answer in the later one. Seen {baselineRun.StartedAt.ToLocalTime():yyyy-MM-dd HH:mm}."));
        }

        var ordered = changes
            .OrderBy(c => c.Kind)
            .ThenBy(c => IdentifierNormalizer.IpSortKey(c.Ip))
            .ToList();
        return new ScanComparisonResult(baselineRun, laterRun, ordered, unchanged, beforeKnown && afterKnown);
    }

    /// <summary>Writes the comparison as CSV (formula-injection safe).</summary>
    public static void WriteCsv(ScanComparisonResult result, string path)
    {
        var sb = new StringBuilder();
        sb.Append("change,ip_address,name,detail,device_id,baseline_scan,later_scan\r\n");
        foreach (var c in result.Changes)
        {
            sb.Append(string.Join(",", new[]
            {
                c.Kind.ToString().ToLowerInvariant(), c.Ip, c.Name, c.Detail, c.DeviceId,
                result.Baseline.StartedAt.ToString("O", CultureInfo.InvariantCulture),
                result.Later.StartedAt.ToString("O", CultureInfo.InvariantCulture),
            }.Select(Csv.Escape)));
            sb.Append("\r\n");
        }
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
    }

    private static ScanRunSummary Find(Database db, string runId)
    {
        using var cmd = db.Command("""
            SELECT s.scan_run_id, s.source_type, s.tool_version, s.target_scope, s.started_at,
                   (SELECT COUNT(DISTINCT o.device_id) FROM observation o WHERE o.scan_run_id = s.scan_run_id)
            FROM scan_run s WHERE s.scan_run_id = $id
            """);
        cmd.Parameters.AddWithValue("$id", runId);
        using var r = cmd.ExecuteReader();
        if (!r.Read())
            throw new InvalidOperationException("That scan no longer exists.");
        return new ScanRunSummary(r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2),
            r.IsDBNull(3) ? null : r.GetString(3), Database.ParseTimestamp(r.GetString(4)), r.GetInt32(5));
    }

    private static Dictionary<string, Facts> LoadFacts(Database db, string runId)
    {
        var facts = new Dictionary<string, Facts>();
        Facts For(string id) => facts.TryGetValue(id, out var f) ? f : facts[id] = new Facts();

        using (var cmd = db.Command("SELECT device_id, attribute, value FROM observation WHERE scan_run_id = $run"))
        {
            cmd.Parameters.AddWithValue("$run", runId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var f = For(r.GetString(0));
                var value = r.IsDBNull(2) ? null : r.GetString(2);
                switch (r.GetString(1))
                {
                    case Attr.Ipv4: f.Ip ??= value; break;
                    case Attr.Mac: f.Mac ??= value; break;
                    case Attr.Hostname: f.Hostname ??= value; break;
                    case Attr.Os: f.Os ??= value; break;
                }
            }
        }

        using (var cmd = db.Command("""
            SELECT device_id, port, protocol, COALESCE(service_name, '') FROM port_service
            WHERE scan_run_id = $run AND state = 'open'
            """))
        {
            cmd.Parameters.AddWithValue("$run", runId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                For(r.GetString(0)).Ports.Add($"{r.GetInt32(1)}/{r.GetString(2)}" + (r.GetString(3).Length > 0 ? " " + r.GetString(3) : ""));
        }
        return facts;
    }

    private static bool RecordedPorts(Database db, string runId) =>
        Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM port_service WHERE scan_run_id = $run", null, ("$run", runId))) > 0;

    private static Dictionary<string, string> DeviceNames(Database db, IEnumerable<string> ids)
    {
        var result = new Dictionary<string, string>();
        foreach (var id in ids.Distinct())
            if (db.Scalar("SELECT COALESCE(asset_name, best_hostname, best_fqdn) FROM device WHERE device_id = $id", null, ("$id", id)) is string n)
                result[id] = n;
        return result;
    }
}
