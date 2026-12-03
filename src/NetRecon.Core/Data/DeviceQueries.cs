using Microsoft.Data.Sqlite;
using NetRecon.Core.Inventory;
using NetRecon.Core.Model;

namespace NetRecon.Core.Data;

public sealed record DeviceSummary(
    string DeviceId,
    string Network,
    string Status,
    string? BestHostname,
    string? BestFqdn,
    string? BestPrimaryIp,
    string? BestMac,
    string? BestOs,
    string DeviceRole,
    bool IsVirtual,
    string? Vendor,
    int OpenPortCount,
    DateTimeOffset? FirstSeen,
    DateTimeOffset? LastSeen,
    string? AssetName = null,
    string? Model = null,
    bool IsPublicFacing = false,
    bool IsThisHost = false,
    string? EditedFields = null)
{
    public long IpSortKey => IdentifierNormalizer.IpSortKey(BestPrimaryIp);

    /// <summary>True when an analyst has set <paramref name="key"/> by hand.</summary>
    public bool IsEdited(string key) =>
        EditedFields is not null && EditedFields.Split(',').Contains(key, StringComparer.Ordinal);

    public bool HasEdits => !string.IsNullOrEmpty(EditedFields);
}

public sealed record PortRow(string Protocol, int Port, string State, string? ServiceName, string? Product, string? Version, string ScanRunId, string Source);

public sealed record IdentifierRow(string IdType, string Value, string SourceType, int Confidence, DateTimeOffset FirstSeen, DateTimeOffset LastSeen);

public sealed record ObservationRow(DateTimeOffset ObservedAt, string Attribute, string? Value, int? Confidence, string Source);

public sealed record ScanHistoryRow(string ScanRunId, string SourceType, string? ToolVersion, string? TargetScope, DateTimeOffset StartedAt, string? Operator);

public sealed record MergeLogRow(string Action, string? MatchedOn, string? MergedDeviceId, DateTimeOffset DecidedAt, string DecidedBy, string? Rationale);

public sealed record DeviceDetail(
    DeviceSummary Device,
    IReadOnlyList<IdentifierRow> Identifiers,
    IReadOnlyList<PortRow> Ports,
    IReadOnlyList<ObservationRow> Observations,
    IReadOnlyList<ScanHistoryRow> ScanHistory,
    IReadOnlyList<MergeLogRow> Decisions,
    IReadOnlyDictionary<string, ManualValue> Manual);

/// <summary>Read-only queries behind the device list and detail pane.</summary>
public static class DeviceQueries
{
    /// <summary>Networks (enclaves) that have any devices or scans.</summary>
    public static IReadOnlyList<string> Networks(Database db)
    {
        var list = new List<string>();
        using var cmd = db.Command("SELECT network FROM device UNION SELECT network FROM scan_run ORDER BY 1");
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(r.GetString(0));
        return list;
    }

    public static IReadOnlyList<DeviceSummary> List(Database db, string network)
    {
        var devices = new List<DeviceSummary>();
        using (var cmd = db.Command(SummarySelect + " WHERE d.network = $net"))
        {
            cmd.Parameters.AddWithValue("$net", network);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                devices.Add(ReadSummary(r, openPorts: 0));
        }

        return devices
            .Select(d => d with { OpenPortCount = LatestOpenPorts(db, d.DeviceId).Count(p => p.State == "open") })
            .OrderBy(d => d.IpSortKey)
            .ToList();
    }

    public static DeviceDetail? Detail(Database db, string deviceId)
    {
        DeviceSummary? summary = null;
        using (var cmd = db.Command(SummarySelect + " WHERE d.device_id = $id"))
        {
            cmd.Parameters.AddWithValue("$id", deviceId);
            using var r = cmd.ExecuteReader();
            if (r.Read())
                summary = ReadSummary(r, 0);
        }

        if (summary is null)
            return null;

        var ports = LatestOpenPorts(db, deviceId);
        summary = summary with { OpenPortCount = ports.Count(p => p.State == "open") };

        var identifiers = new List<IdentifierRow>();
        using (var cmd = db.Command("""
            SELECT id_type, value, source_type, confidence, first_seen, last_seen
            FROM identifier WHERE device_id = $id ORDER BY id_type, last_seen DESC
            """))
        {
            cmd.Parameters.AddWithValue("$id", deviceId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                identifiers.Add(new IdentifierRow(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3),
                    Database.ParseTimestamp(r.GetString(4)), Database.ParseTimestamp(r.GetString(5))));
        }

        var observations = new List<ObservationRow>();
        using (var cmd = db.Command("""
            SELECT o.observed_at, o.attribute, o.value, o.confidence, s.source_type
            FROM observation o JOIN scan_run s ON s.scan_run_id = o.scan_run_id
            WHERE o.device_id = $id ORDER BY o.observed_at DESC, o.attribute LIMIT 300
            """))
        {
            cmd.Parameters.AddWithValue("$id", deviceId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                observations.Add(new ObservationRow(Database.ParseTimestamp(r.GetString(0)), r.GetString(1),
                    r.IsDBNull(2) ? null : r.GetString(2), r.IsDBNull(3) ? null : r.GetInt32(3), r.GetString(4)));
        }

        var history = new List<ScanHistoryRow>();
        using (var cmd = db.Command("""
            SELECT DISTINCT s.scan_run_id, s.source_type, s.tool_version, s.target_scope, s.started_at, s.operator
            FROM scan_run s
            WHERE s.scan_run_id IN (SELECT scan_run_id FROM observation WHERE device_id = $id
                                    UNION SELECT scan_run_id FROM port_service WHERE device_id = $id)
            ORDER BY s.started_at DESC
            """))
        {
            cmd.Parameters.AddWithValue("$id", deviceId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                history.Add(new ScanHistoryRow(r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2),
                    r.IsDBNull(3) ? null : r.GetString(3), Database.ParseTimestamp(r.GetString(4)),
                    r.IsDBNull(5) ? null : r.GetString(5)));
        }

        var decisions = new List<MergeLogRow>();
        using (var cmd = db.Command("""
            SELECT action, matched_on, merged_device_id, decided_at, decided_by, rationale
            FROM merge_log WHERE surviving_device_id = $id ORDER BY decided_at DESC LIMIT 100
            """))
        {
            cmd.Parameters.AddWithValue("$id", deviceId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                decisions.Add(new MergeLogRow(r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1),
                    r.IsDBNull(2) ? null : r.GetString(2), Database.ParseTimestamp(r.GetString(3)), r.GetString(4),
                    r.IsDBNull(5) ? null : r.GetString(5)));
        }

        return new DeviceDetail(summary, identifiers, ports, observations, history, decisions,
            DeviceEditor.Current(db, deviceId));
    }

    /// <summary>
    /// Ports from the device's latest nmap run, or failing that its latest
    /// run of any kind that recorded ports. Open ports are authoritative only
    /// from the most recent scan, never accumulated across scans.
    /// </summary>
    public static IReadOnlyList<PortRow> LatestOpenPorts(Database db, string deviceId, SqliteTransaction? tx = null)
    {
        var runId = db.Scalar("""
            SELECT p.scan_run_id
            FROM port_service p JOIN scan_run s ON s.scan_run_id = p.scan_run_id
            WHERE p.device_id = $id
            ORDER BY CASE s.source_type WHEN 'nmap' THEN 0 ELSE 1 END, s.started_at DESC
            LIMIT 1
            """, tx, ("$id", deviceId)) as string;

        if (runId is null)
            return [];

        var list = new List<PortRow>();
        using var cmd = db.Command("""
            SELECT p.protocol, p.port, p.state, p.service_name, p.product, p.version, p.scan_run_id, s.source_type
            FROM port_service p JOIN scan_run s ON s.scan_run_id = p.scan_run_id
            WHERE p.device_id = $id AND p.scan_run_id = $run
            ORDER BY p.protocol, p.port
            """, tx);
        cmd.Parameters.AddWithValue("$id", deviceId);
        cmd.Parameters.AddWithValue("$run", runId);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new PortRow(r.GetString(0), r.GetInt32(1), r.GetString(2),
                r.IsDBNull(3) ? null : r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4),
                r.IsDBNull(5) ? null : r.GetString(5), r.GetString(6), r.GetString(7)));
        return list;
    }

    // The manufacturer column holds the manual value or the MAC vendor once a
    // device has been re-projected; the subquery covers devices that have not.
    private const string SummarySelect = """
        SELECT d.device_id, d.network, d.status, d.best_hostname, d.best_fqdn, d.best_primary_ip, d.best_mac,
               d.best_os, d.device_role, d.is_virtual, d.first_seen, d.last_seen,
               COALESCE(d.manufacturer,
                   (SELECT o.value FROM observation o
                     WHERE o.device_id = d.device_id AND o.attribute = 'mac_vendor'
                     ORDER BY o.observed_at DESC LIMIT 1)) AS vendor,
               d.asset_name, d.model, d.is_public_facing,
               EXISTS (SELECT 1 FROM observation o
                        WHERE o.device_id = d.device_id AND o.attribute = 'is_this_host' AND o.value = 'true') AS this_host,
               d.edited_fields
        FROM device d
        """;

    private static DeviceSummary ReadSummary(SqliteDataReader r, int openPorts) => new(
        DeviceId: r.GetString(0),
        Network: r.GetString(1),
        Status: r.GetString(2),
        BestHostname: r.IsDBNull(3) ? null : r.GetString(3),
        BestFqdn: r.IsDBNull(4) ? null : r.GetString(4),
        BestPrimaryIp: r.IsDBNull(5) ? null : r.GetString(5),
        BestMac: r.IsDBNull(6) ? null : r.GetString(6),
        BestOs: r.IsDBNull(7) ? null : r.GetString(7),
        DeviceRole: r.GetString(8),
        IsVirtual: r.GetInt32(9) != 0,
        Vendor: r.IsDBNull(12) ? null : r.GetString(12),
        OpenPortCount: openPorts,
        FirstSeen: r.IsDBNull(10) ? null : Database.ParseTimestamp(r.GetString(10)),
        LastSeen: r.IsDBNull(11) ? null : Database.ParseTimestamp(r.GetString(11)),
        AssetName: r.IsDBNull(13) ? null : r.GetString(13),
        Model: r.IsDBNull(14) ? null : r.GetString(14),
        IsPublicFacing: r.GetInt32(15) != 0,
        IsThisHost: r.GetInt32(16) != 0,
        EditedFields: r.IsDBNull(17) ? null : r.GetString(17));
}
