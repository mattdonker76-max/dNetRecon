using System.Net;
using NetRecon.Core.Data;
using NetRecon.Core.Model;

namespace NetRecon.Core.Inventory;

public enum FreshnessStatus
{
    /// <summary>First appeared in the latest scan that covered its address (and an earlier scan covered it too).</summary>
    New,

    /// <summary>Seen within the freshness window.</summary>
    Active,

    /// <summary>Not seen within the freshness window.</summary>
    Stale,

    /// <summary>Seen in the previous scan that covered its address, but not in the latest one.</summary>
    Missing,
}

/// <summary>A device's freshness, and the scan counts behind it.</summary>
public sealed record FreshnessInfo(FreshnessStatus Status, int ScansSeen, int ScansCovering, DateTimeOffset? LatestCoveringScan)
{
    public string Label => Status switch
    {
        FreshnessStatus.New => "new",
        FreshnessStatus.Active => "active",
        FreshnessStatus.Stale => "stale",
        _ => "missing",
    };
}

/// <summary>
/// Works out New / Active / Stale / Missing for every device in a network.
/// </summary>
/// <remarks>
/// New and Missing are judged from scans, never from the clock: a scan
/// "covers" a device when the device's address is inside the scan's target
/// (or the scan saw the device). So a smaller scan, or a day without
/// scanning, never makes devices look missing. Active and Stale are judged
/// from the clock: last seen within the window or not. The window is the
/// user's choice: 7 days (CISA BOD 23-01 discovery cadence), 30 or 90.
/// </remarks>
public static class FreshnessCalculator
{
    public static readonly IReadOnlyList<int> WindowChoices = [7, 30, 90];
    public const int DefaultWindowDays = 30;

    private sealed record Scan(string Id, DateTimeOffset StartedAt, IReadOnlyList<(uint First, uint Last)>? Ranges);

    public static IReadOnlyDictionary<string, FreshnessInfo> Compute(
        Database db, string network, IEnumerable<DeviceSummary> devices, TimeSpan window, DateTimeOffset now)
    {
        var scans = new List<Scan>();
        using (var cmd = db.Command("""
            SELECT scan_run_id, started_at, target_scope FROM scan_run
            WHERE network = $net AND source_type <> 'manual'
            ORDER BY started_at, scan_run_id
            """))
        {
            cmd.Parameters.AddWithValue("$net", network);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var scope = r.IsDBNull(2) ? null : r.GetString(2);
                scans.Add(new Scan(r.GetString(0), Database.ParseTimestamp(r.GetString(1)),
                    ScanTarget.TryGetRanges(scope, out var ranges) ? ranges : null));
            }
        }

        var seen = new Dictionary<string, HashSet<string>>();
        using (var cmd = db.Command("""
            SELECT DISTINCT o.device_id, o.scan_run_id
            FROM observation o JOIN scan_run s ON s.scan_run_id = o.scan_run_id
            WHERE s.network = $net AND s.source_type <> 'manual'
            """))
        {
            cmd.Parameters.AddWithValue("$net", network);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                if (!seen.TryGetValue(r.GetString(0), out var set))
                    seen[r.GetString(0)] = set = [];
                set.Add(r.GetString(1));
            }
        }

        var result = new Dictionary<string, FreshnessInfo>();
        foreach (var d in devices)
        {
            var seenIn = seen.GetValueOrDefault(d.DeviceId) ?? [];
            IPAddress? ip = d.BestPrimaryIp is { } text && IPAddress.TryParse(text, out var parsed) ? parsed : null;

            var covering = scans
                .Where(s => seenIn.Contains(s.Id) || (ip is not null && s.Ranges is not null && ScanTarget.Covers(s.Ranges, ip)))
                .ToList();

            var latest = covering.Count > 0 ? covering[^1] : null;
            var previous = covering.Count > 1 ? covering[^2] : null;

            FreshnessStatus status;
            if (latest is not null && seenIn.Contains(latest.Id) && previous is not null && seenIn.Count == 1)
                status = FreshnessStatus.New;
            else if (latest is not null && !seenIn.Contains(latest.Id) && previous is not null && seenIn.Contains(previous.Id))
                status = FreshnessStatus.Missing;
            else if (d.LastSeen is { } last && now - last <= window)
                status = FreshnessStatus.Active;
            else
                status = FreshnessStatus.Stale;

            result[d.DeviceId] = new FreshnessInfo(status, seenIn.Count, covering.Count, latest?.StartedAt);
        }
        return result;
    }
}
