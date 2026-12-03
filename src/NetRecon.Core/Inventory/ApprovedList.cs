using System.Text;
using Microsoft.Data.Sqlite;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Vendors;
using Serilog;

namespace NetRecon.Core.Inventory;

public enum ApprovalState
{
    /// <summary>The network has no approved list yet, so nothing is judged.</summary>
    NoList,

    /// <summary>Matched on serial, asset tag or MAC.</summary>
    Approved,

    /// <summary>Matched on hostname or FQDN only. Accepted (hostnames are controlled in most enterprises) but shown as such.</summary>
    ApprovedByHostname,

    NotApproved,
}

public sealed record ApprovalInfo(ApprovalState State, string? MatchedOn, string? MatchedValue, string? Label)
{
    public bool IsApproved => State is ApprovalState.Approved or ApprovalState.ApprovedByHostname;

    public string Display => State switch
    {
        ApprovalState.Approved => "Approved",
        ApprovalState.ApprovedByHostname => "Approved (hostname)",
        ApprovalState.NotApproved => "NOT APPROVED",
        _ => "",
    };
}

public sealed record BaselineEntry(string Id, string IdType, string Value, string? Label, string? Source, string? AddedBy, DateTimeOffset AddedAt);

public sealed record BaselineImportResult(int Added, int AlreadyListed, IReadOnlyList<string> Problems)
{
    public string Describe() =>
        $"Added {Added} approved device{(Added == 1 ? "" : "s")}" +
        (AlreadyListed > 0 ? $", {AlreadyListed} already listed" : "") +
        (Problems.Count > 0 ? $", {Problems.Count} row{(Problems.Count == 1 ? "" : "s")} skipped" : "") + ".";
}

/// <summary>
/// The approved (authorized) device list per network, and the check that
/// flags everything else NOT APPROVED (NIST SP 800-53 CM-8(3); the desired
/// state of NIST IR 8011-2 HWAM).
/// </summary>
/// <remarks>
/// A device matches on serial, asset tag, MAC, then FQDN or hostname,
/// strongest first. IP addresses are never used: DHCP hands them to other
/// machines. Every addition and removal is written to baseline_log with who
/// and when.
/// </remarks>
public static class ApprovedList
{
    public const string SourceApprovedHere = "approved here";
    public const string SourceCsv = "CSV import";
    public const string SourceEmass = "eMASS hardware list";

    /// <summary>Identifier types an entry may use, strongest first.</summary>
    public static readonly IReadOnlyList<string> MatchTypes = [IdType.Serial, IdType.AssetTag, IdType.Mac, IdType.Fqdn, IdType.Hostname];

    private static bool IsHostnameType(string t) => t is IdType.Fqdn or IdType.Hostname;

    public static IReadOnlyList<BaselineEntry> List(Database db, string network)
    {
        var list = new List<BaselineEntry>();
        using var cmd = db.Command("""
            SELECT baseline_id, id_type, value, label, source, added_by, added_at
            FROM authorized_baseline WHERE network = $net
            ORDER BY CASE id_type WHEN 'serial' THEN 0 WHEN 'asset_tag' THEN 1 WHEN 'mac' THEN 2 WHEN 'fqdn' THEN 3 ELSE 4 END, value
            """);
        cmd.Parameters.AddWithValue("$net", network);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new BaselineEntry(r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3),
                r.IsDBNull(4) ? null : r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5), Database.ParseTimestamp(r.GetString(6))));
        return list;
    }

    /// <summary>Approval state of every device in the network.</summary>
    public static IReadOnlyDictionary<string, ApprovalInfo> Evaluate(Database db, string network)
    {
        var entries = List(db, network);
        var result = new Dictionary<string, ApprovalInfo>();
        var byKey = entries.GroupBy(e => (e.IdType, e.Value)).ToDictionary(g => g.Key, g => g.First());

        var ids = new Dictionary<string, List<(string Type, string Value)>>();
        using (var cmd = db.Command("""
            SELECT d.device_id, i.id_type, i.value
            FROM device d LEFT JOIN identifier i ON i.device_id = d.device_id
            WHERE d.network = $net
            """))
        {
            cmd.Parameters.AddWithValue("$net", network);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                if (!ids.TryGetValue(r.GetString(0), out var list))
                    ids[r.GetString(0)] = list = [];
                if (!r.IsDBNull(1))
                    list.Add((r.GetString(1), r.GetString(2)));
            }
        }

        foreach (var (deviceId, deviceIds) in ids)
        {
            if (entries.Count == 0)
            {
                result[deviceId] = new ApprovalInfo(ApprovalState.NoList, null, null, null);
                continue;
            }

            BaselineEntry? hit = null;
            foreach (var type in MatchTypes)
            {
                foreach (var (t, v) in deviceIds)
                {
                    // A listed hostname also matches the short name of a device's FQDN.
                    var candidates = type == IdType.Hostname && t == IdType.Fqdn ? [IdentifierNormalizer.ShortName(v)]
                        : t == type ? new[] { v } : [];
                    foreach (var c in candidates)
                        if (byKey.TryGetValue((type, c), out var e))
                        {
                            hit = e;
                            break;
                        }
                    if (hit is not null)
                        break;
                }
                if (hit is not null)
                    break;
            }

            result[deviceId] = hit is null
                ? new ApprovalInfo(ApprovalState.NotApproved, null, null, null)
                : new ApprovalInfo(IsHostnameType(hit.IdType) ? ApprovalState.ApprovedByHostname : ApprovalState.Approved,
                    hit.IdType, hit.Value, hit.Label);
        }
        return result;
    }

    /// <summary>
    /// Adds entries. Values are normalized; duplicates are counted, not
    /// re-added. Throws <see cref="ArgumentException"/> for an unusable type.
    /// </summary>
    public static BaselineImportResult Add(Database db, string network, IEnumerable<(string IdType, string Value, string? Label)> items,
        string source, string? by, DateTimeOffset? now = null)
    {
        int added = 0, already = 0;
        var problems = new List<string>();
        var stamp = Database.Timestamp(now ?? DateTimeOffset.UtcNow);

        using var tx = db.Connection.BeginTransaction();
        foreach (var (rawType, rawValue, label) in items)
        {
            var type = NormalizeType(rawType);
            if (type is null)
            {
                problems.Add($"\"{rawType}\" is not a type that can be approved (use serial, asset_tag, mac, fqdn or hostname).");
                continue;
            }
            var value = IdentifierNormalizer.Normalize(type, rawValue);
            if (value is null)
            {
                problems.Add($"\"{rawValue}\" is not a valid {type}.");
                continue;
            }

            var inserted = db.Execute("""
                INSERT OR IGNORE INTO authorized_baseline (baseline_id, network, id_type, value, label, source, added_at, added_by)
                VALUES ($id, $net, $type, $val, $label, $src, $at, $by)
                """, tx, ("$id", Database.NewId()), ("$net", network), ("$type", type), ("$val", value),
                ("$label", string.IsNullOrWhiteSpace(label) ? null : label.Trim()), ("$src", source), ("$at", stamp), ("$by", by));
            if (inserted == 0)
            {
                already++;
                continue;
            }
            added++;
            LogChange(db, network, "add", type, value, label, source, by, stamp, tx);
        }
        tx.Commit();

        Log.Information("Approved list {Network}: {Added} added, {Already} already listed, {Problems} problems (source {Source}, by {By})",
            network, added, already, problems.Count, source, by);
        return new BaselineImportResult(added, already, problems);
    }

    public static int Remove(Database db, string network, IEnumerable<string> baselineIds, string? by, DateTimeOffset? now = null)
    {
        var stamp = Database.Timestamp(now ?? DateTimeOffset.UtcNow);
        var removed = 0;
        using var tx = db.Connection.BeginTransaction();
        foreach (var id in baselineIds)
        {
            using var cmd = db.Command("SELECT id_type, value, label, source FROM authorized_baseline WHERE baseline_id = $id AND network = $net", tx);
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$net", network);
            string type, value;
            string? label, source;
            using (var r = cmd.ExecuteReader())
            {
                if (!r.Read())
                    continue;
                (type, value) = (r.GetString(0), r.GetString(1));
                label = r.IsDBNull(2) ? null : r.GetString(2);
                source = r.IsDBNull(3) ? null : r.GetString(3);
            }
            db.Execute("DELETE FROM authorized_baseline WHERE baseline_id = $id", tx, ("$id", id));
            LogChange(db, network, "remove", type, value, label, source, by, stamp, tx);
            removed++;
        }
        tx.Commit();
        return removed;
    }

    /// <summary>
    /// Approves devices by their strongest identifier: serial, asset tag, a
    /// MAC that is not randomized, FQDN, then hostname. A device with none of
    /// those is reported, not approved.
    /// </summary>
    public static BaselineImportResult ApproveDevices(Database db, string network, IEnumerable<string> deviceIds, string? by,
        DateTimeOffset? now = null)
    {
        var items = new List<(string, string, string?)>();
        var problems = new List<string>();
        foreach (var deviceId in deviceIds)
        {
            var detail = DeviceQueries.Detail(db, deviceId);
            if (detail is null)
                continue;
            var d = detail.Device;
            var label = d.AssetName ?? d.BestHostname ?? d.BestFqdn ?? d.BestPrimaryIp;
            (string Type, string Value)? pick = null;
            foreach (var type in MatchTypes)
            {
                var candidate = detail.Identifiers
                    .Where(i => i.IdType == type && !(type == IdType.Mac && IdentifierNormalizer.IsLocallyAdministered(i.Value)))
                    .OrderByDescending(i => i.LastSeen)
                    .FirstOrDefault();
                if (candidate is not null)
                {
                    pick = (type, candidate.Value);
                    break;
                }
            }
            if (pick is null)
                problems.Add($"{label ?? deviceId}: no serial, asset tag, fixed MAC or name to approve it by. Add a serial or asset tag under Edit.");
            else
                items.Add((pick.Value.Type, pick.Value.Value, label));
        }

        var result = Add(db, network, items, SourceApprovedHere, by, now);
        return result with { Problems = [.. problems, .. result.Problems] };
    }

    /// <summary>Imports a CSV with a type,value,label header (label optional).</summary>
    public static BaselineImportResult ImportCsv(Database db, string network, string path, string? by)
    {
        List<List<string>> rows;
        using (var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
            rows = Csv.ReadRecords(reader).ToList();
        if (rows.Count == 0)
            return new BaselineImportResult(0, 0, ["The file is empty."]);

        var header = rows[0].Select(h => h.Trim().ToLowerInvariant()).ToList();
        int ti = header.IndexOf("type"), vi = header.IndexOf("value"), li = header.IndexOf("label");
        if (ti < 0 || vi < 0)
            throw new InvalidDataException("The CSV needs a header row with at least \"type\" and \"value\" columns (and optionally \"label\").");

        var items = rows.Skip(1)
            .Where(r => r.Count > Math.Max(ti, vi) && !string.IsNullOrWhiteSpace(r[vi]))
            .Select(r => (r[ti], r[vi], li >= 0 && r.Count > li ? r[li] : null));
        return Add(db, network, items, SourceCsv, by);
    }

    /// <summary>
    /// Imports an eMASS hardware list (.xlsx): one entry per row, by its serial
    /// number when it has a real one, else its MAC, else its asset name.
    /// </summary>
    public static BaselineImportResult ImportEmassHardware(Database db, string network, string path, string? by)
    {
        using var wb = new ClosedXML.Excel.XLWorkbook(path);
        var ws = wb.Worksheets.First();
        var header = ws.Row(1).CellsUsed().ToDictionary(c => c.GetString().Trim(), c => c.Address.ColumnNumber, StringComparer.OrdinalIgnoreCase);
        if (!header.ContainsKey("Asset Name") && !header.ContainsKey("MAC Address") && !header.ContainsKey("Serial Number"))
            throw new InvalidDataException("That workbook's first sheet has no Asset Name, MAC Address or Serial Number column, so it does not look like an eMASS hardware list.");

        string Get(ClosedXML.Excel.IXLRow row, string col) => header.TryGetValue(col, out var c) ? row.Cell(c).GetString().Trim() : "";
        static bool Real(string v) => v.Length > 0 && v.ToUpperInvariant() is not ("VIRTUAL" or "N/A" or "NA" or "TBD" or "UNKNOWN" or "-");

        var items = new List<(string, string, string?)>();
        var problems = new List<string>();
        foreach (var row in ws.RowsUsed().Skip(1))
        {
            var name = Get(row, "Asset Name");
            var serial = Get(row, "Serial Number");
            var mac = Get(row, "MAC Address");
            if (Real(serial)) items.Add((IdType.Serial, serial, name));
            else if (Real(mac)) items.Add((IdType.Mac, mac, name));
            else if (Real(name)) items.Add((IdType.Hostname, name, name));
            else problems.Add($"Row {row.RowNumber()}: no serial number, MAC address or asset name.");
        }

        var result = Add(db, network, items, SourceEmass, by);
        return result with { Problems = [.. problems, .. result.Problems] };
    }

    private static string? NormalizeType(string raw) => raw.Trim().ToLowerInvariant().Replace(" ", "_").Replace("-", "_") switch
    {
        "serial" or "serial_number" or "sn" => IdType.Serial,
        "asset_tag" or "assettag" or "tag" => IdType.AssetTag,
        "mac" or "mac_address" => IdType.Mac,
        "fqdn" or "dns" or "dns_name" => IdType.Fqdn,
        "hostname" or "host" or "name" or "asset_name" => IdType.Hostname,
        _ => null,
    };

    private static void LogChange(Database db, string network, string action, string type, string value, string? label,
        string? source, string? by, string stamp, SqliteTransaction tx) =>
        db.Execute("""
            INSERT INTO baseline_log (log_id, network, action, id_type, value, label, source, changed_by, changed_at)
            VALUES ($id, $net, $act, $type, $val, $label, $src, $by, $at)
            """, tx, ("$id", Database.NewId()), ("$net", network), ("$act", action), ("$type", type), ("$val", value),
            ("$label", label), ("$src", source), ("$by", by), ("$at", stamp));
}
