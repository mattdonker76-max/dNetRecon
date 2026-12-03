using Microsoft.Data.Sqlite;
using NetRecon.Core.Classification;
using NetRecon.Core.Data;
using NetRecon.Core.Inventory;
using NetRecon.Core.Model;

namespace NetRecon.Core.Reconciliation;

/// <summary>
/// Recomputes a device's current-best projection (the best_* columns, role,
/// virtual flag and status) from its identifiers and observations.
/// </summary>
/// <remarks>
/// Always rederivable: nothing here is a source of truth. If these rules
/// change, run <see cref="RecomputeAll"/> and every device is re-projected
/// from the evidence without losing anything.
///
/// Source authority (schema doc section 4):
///   hostname / fqdn : AD, then DNS, then nmap, then NetBIOS, then anything else
///   primary ip      : most recent, DHCP lease preferred on a tie
///   mac             : most recently confirmed
///   os              : high-confidence nmap osmatch, then Nessus/ACAS, then AD, then the rest
///   open ports      : latest nmap run, else the latest run that checked ports
///
/// A manual value (an analyst's edit) outranks every scanner for role, OS,
/// virtual, manufacturer and the inventory-only fields; reverting it falls
/// back to the rules above.
/// </remarks>
public sealed class ProjectionBuilder(Database db, TimeSpan freshnessWindow)
{
    private sealed record IdRow(string Type, string Value, string Source, int Confidence, string LastSeen);

    public void RecomputeAll(DateTimeOffset now)
    {
        using var tx = db.Connection.BeginTransaction();
        var ids = new List<string>();
        using (var cmd = db.Command("SELECT device_id FROM device", tx))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                ids.Add(r.GetString(0));

        foreach (var id in ids)
            Recompute(id, now, tx);
        tx.Commit();
    }

    public void Recompute(string deviceId, DateTimeOffset now, SqliteTransaction tx)
    {
        var ids = LoadIdentifiers(deviceId, tx);

        var fqdn = Best(ids.Where(i => i.Type is IdType.Fqdn), NameRank);
        var hostname = Best(ids.Where(i => i.Type is IdType.Hostname or IdType.Netbios), NameRank)
                       ?? (fqdn is null ? null : IdentifierNormalizer.ShortName(fqdn));

        var ip = ids.Where(i => i.Type == IdType.Ipv4)
            .OrderByDescending(i => i.LastSeen, StringComparer.Ordinal)
            .ThenBy(i => i.Source == SourceType.Dhcp ? 0 : 1)
            .FirstOrDefault()?.Value;

        var mac = ids.Where(i => i.Type == IdType.Mac)
            .OrderByDescending(i => i.LastSeen, StringComparer.Ordinal)
            .FirstOrDefault()?.Value;

        var manual = DeviceEditor.Current(db, deviceId, tx);
        string? Manual(string key) => manual.GetValueOrDefault(key)?.Value;

        var (os, osConfidence) = Manual(InventoryFields.Os) is { } manualOs ? (manualOs, 100) : BestOs(deviceId, tx);
        var vendor = LatestObservation(deviceId, Attr.MacVendor, tx);
        var isGateway = LatestObservation(deviceId, Attr.IsGateway, tx) == "true";
        var ports = DeviceQueries.LatestOpenPorts(db, deviceId, tx)
            .Where(p => p.Protocol == "tcp").Select(p => p.Port).ToHashSet();

        var role = Manual(InventoryFields.Role) ?? RoleClassifier.Classify(new RoleEvidence(ports, os, vendor, isGateway));
        var isVirtual = Manual(InventoryFields.Virtual) is { } v ? v == "Yes" : RoleClassifier.LooksVirtual(mac, vendor);

        var lastSeen = db.Scalar("SELECT last_seen FROM device WHERE device_id = $id", tx, ("$id", deviceId)) as string;
        var fresh = lastSeen is not null && now - Database.ParseTimestamp(lastSeen) <= freshnessWindow;

        db.Execute("""
            UPDATE device SET
                best_hostname = $host, best_fqdn = $fqdn, best_primary_ip = $ip, best_mac = $mac,
                best_os = $os, best_os_confidence = $osconf, device_role = $role, is_virtual = $virt,
                is_public_facing = $public, authorization_boundary = $boundary, notes = $notes,
                asset_name = $asset, manufacturer = $maker, model = $model, edited_fields = $edited,
                status = CASE WHEN status IN ('retired','decommissioned') THEN status
                              WHEN $fresh = 1 THEN 'active' ELSE 'stale' END
            WHERE device_id = $id
            """, tx,
            ("$id", deviceId), ("$host", hostname), ("$fqdn", fqdn), ("$ip", ip), ("$mac", mac),
            ("$os", os), ("$osconf", osConfidence), ("$role", role), ("$virt", isVirtual ? 1 : 0),
            ("$fresh", fresh ? 1 : 0),
            ("$public", Manual(InventoryFields.PublicFacing) == "Yes" ? 1 : 0),
            ("$boundary", Manual(InventoryFields.SystemBoundary)), ("$notes", Manual(InventoryFields.Notes)),
            ("$asset", Manual(InventoryFields.AssetName)), ("$maker", Manual(InventoryFields.Manufacturer) ?? vendor),
            ("$model", Manual(InventoryFields.Model)),
            ("$edited", manual.Count == 0 ? null : string.Join(",", manual.Keys.Order(StringComparer.Ordinal))));
    }

    private static int NameRank(IdRow i) =>
        i.Type == IdType.Netbios ? 4 : i.Source switch
        {
            SourceType.Ad => 0,
            SourceType.Dns => 1,
            SourceType.Nmap => 2,
            _ => 3,
        };

    private static string? Best(IEnumerable<IdRow> rows, Func<IdRow, int> rank) =>
        rows.OrderBy(rank)
            .ThenByDescending(i => i.LastSeen, StringComparer.Ordinal)
            .FirstOrDefault()?.Value;

    private List<IdRow> LoadIdentifiers(string deviceId, SqliteTransaction tx)
    {
        var list = new List<IdRow>();
        using var cmd = db.Command(
            "SELECT id_type, value, source_type, confidence, last_seen FROM identifier WHERE device_id = $id", tx);
        cmd.Parameters.AddWithValue("$id", deviceId);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new IdRow(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3), r.GetString(4)));
        return list;
    }

    private (string? Os, int? Confidence) BestOs(string deviceId, SqliteTransaction tx)
    {
        using var cmd = db.Command("""
            SELECT o.value, COALESCE(o.confidence, 0) AS conf, s.source_type, o.observed_at
            FROM observation o JOIN scan_run s ON s.scan_run_id = o.scan_run_id
            WHERE o.device_id = $id AND o.attribute = 'os' AND o.value IS NOT NULL AND s.source_type <> 'manual'
            """, tx);
        cmd.Parameters.AddWithValue("$id", deviceId);

        var rows = new List<(string Value, int Conf, string Source, string At)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                rows.Add((r.GetString(0), r.GetInt32(1), r.GetString(2), r.GetString(3)));

        var best = rows
            .OrderBy(x => x.Source switch
            {
                SourceType.Nmap when x.Conf >= 85 => 0,
                SourceType.Nessus or SourceType.Acas => 1,
                SourceType.Ad => 2,
                _ => 3,
            })
            .ThenByDescending(x => x.At, StringComparer.Ordinal)
            .ThenByDescending(x => x.Conf)
            .FirstOrDefault();

        return best.Value is null ? (null, null) : (best.Value, best.Conf);
    }

    private string? LatestObservation(string deviceId, string attribute, SqliteTransaction tx) =>
        db.Scalar("""
            SELECT value FROM observation
            WHERE device_id = $id AND attribute = $attr
            ORDER BY observed_at DESC LIMIT 1
            """, tx, ("$id", deviceId), ("$attr", attribute)) as string;
}
