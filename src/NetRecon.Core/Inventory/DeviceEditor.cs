using Microsoft.Data.Sqlite;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Reconciliation;
using Serilog;

namespace NetRecon.Core.Inventory;

/// <summary>A field's current manual value, and who set it when.</summary>
public sealed record ManualValue(string Key, string Value, string? SetBy, DateTimeOffset SetAt);

/// <summary>
/// Saves analyst edits. Every edit is an append-only observation under a
/// scan_run of source "manual", so the history of who changed what, and when,
/// is never lost. A manual value outranks every scanner in the projection.
/// </summary>
/// <remarks>
/// Reverting a field appends an observation with no value: the field then
/// falls back to what the scanners report, and the old manual value stays in
/// the history. Asset tag and serial are also written as identifiers so
/// future imports can match on them.
/// </remarks>
public sealed class DeviceEditor(Database db, Func<DateTimeOffset>? now = null)
{
    public const string ToolVersion = "dNetRecon editor 0.2";

    private readonly Func<DateTimeOffset> _now = now ?? (() => DateTimeOffset.UtcNow);

    /// <summary>The latest manual value of each field that has one (reverted fields are omitted).</summary>
    public static IReadOnlyDictionary<string, ManualValue> Current(Database db, string deviceId, SqliteTransaction? tx = null)
    {
        var result = new Dictionary<string, ManualValue>();
        using var cmd = db.Command("""
            SELECT attribute, value, operator, observed_at FROM (
                SELECT o.attribute, o.value, s.operator, o.observed_at,
                       ROW_NUMBER() OVER (PARTITION BY o.attribute ORDER BY o.observed_at DESC, o.rowid DESC) AS rn
                FROM observation o JOIN scan_run s ON s.scan_run_id = o.scan_run_id
                WHERE o.device_id = $id AND s.source_type = 'manual')
            WHERE rn = 1 AND value IS NOT NULL
            """, tx);
        cmd.Parameters.AddWithValue("$id", deviceId);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            result[r.GetString(0)] = new ManualValue(r.GetString(0), r.GetString(1),
                r.IsDBNull(2) ? null : r.GetString(2), Database.ParseTimestamp(r.GetString(3)));
        return result;
    }

    /// <summary>
    /// Applies <paramref name="changes"/> (field key to new value; null or
    /// empty reverts the field). Unchanged fields are ignored. Returns the
    /// number of fields that actually changed.
    /// </summary>
    /// <exception cref="ArgumentException">A key is unknown or a value is invalid.</exception>
    /// <exception cref="InvalidOperationException">The device is missing, or a serial or asset tag belongs to another device.</exception>
    public int Save(string deviceId, IReadOnlyDictionary<string, string?> changes, string? operatorName)
    {
        var errors = new List<string>();
        var normalized = new Dictionary<string, string?>();
        foreach (var (key, value) in changes)
        {
            var field = InventoryFields.Find(key) ?? throw new ArgumentException($"Unknown field \"{key}\".", nameof(changes));
            if (field.Validate(value) is { } error)
                errors.Add(error);
            else
                normalized[key] = field.Normalize(value);
        }
        if (errors.Count > 0)
            throw new ArgumentException(string.Join("\n", errors), nameof(changes));

        using var tx = db.Connection.BeginTransaction();

        var network = db.Scalar("SELECT network FROM device WHERE device_id = $id", tx, ("$id", deviceId)) as string
                      ?? throw new InvalidOperationException("That device no longer exists.");

        var current = Current(db, deviceId, tx);
        var effective = normalized
            .Where(kv => kv.Value != current.GetValueOrDefault(kv.Key)?.Value)
            .ToList();
        if (effective.Count == 0)
            return 0;

        var at = _now();
        var stamp = Database.Timestamp(at);
        var runId = Database.NewId();
        db.Execute("""
            INSERT INTO scan_run (scan_run_id, source_type, tool_version, operator, network, target_scope, started_at, completed_at)
            VALUES ($id, 'manual', $tool, $op, $net, $scope, $at, $at)
            """, tx, ("$id", runId), ("$tool", ToolVersion), ("$op", operatorName), ("$net", network),
            ("$scope", $"device {deviceId}"), ("$at", stamp));

        foreach (var (key, value) in effective)
        {
            db.Execute("""
                INSERT INTO observation (observation_id, scan_run_id, device_id, observed_at, attribute, value, confidence)
                VALUES ($oid, $run, $dev, $at, $attr, $val, 100)
                """, tx, ("$oid", Database.NewId()), ("$run", runId), ("$dev", deviceId), ("$at", stamp),
                ("$attr", key), ("$val", value));

            if (InventoryFields.IdentifierType(key) is { } idType)
                ReplaceManualIdentifier(deviceId, network, idType, value, stamp, tx);
        }

        var labels = effective.Select(kv => (InventoryFields.Find(kv.Key)!.Label, Reverted: kv.Value is null)).ToList();
        var edited = labels.Where(l => !l.Reverted).Select(l => l.Label).ToList();
        var reverted = labels.Where(l => l.Reverted).Select(l => l.Label).ToList();
        var rationale = string.Join("; ", new[]
        {
            edited.Count > 0 ? "Set " + string.Join(", ", edited) : null,
            reverted.Count > 0 ? "Reverted " + string.Join(", ", reverted) + " to scanner values" : null,
        }.Where(s => s is not null));

        db.Execute("""
            INSERT INTO merge_log (merge_log_id, action, surviving_device_id, matched_on, scan_run_id, decided_by, decided_at, rationale)
            VALUES ($id, 'manual_override', $dev, $on, $run, $by, $at, $why)
            """, tx, ("$id", Database.NewId()), ("$dev", deviceId), ("$on", string.Join(",", effective.Select(e => e.Key))),
            ("$run", runId), ("$by", operatorName ?? "unknown"), ("$at", stamp), ("$why", rationale));

        new ProjectionBuilder(db, TimeSpan.FromDays(30)).Recompute(deviceId, at, tx);
        tx.Commit();

        Log.Information("Manual edit of device {DeviceId} by {Operator}: {Rationale}", deviceId, operatorName, rationale);
        return effective.Count;
    }

    private void ReplaceManualIdentifier(string deviceId, string network, string idType, string? value, string stamp, SqliteTransaction tx)
    {
        db.Execute("DELETE FROM identifier WHERE device_id = $dev AND id_type = $type AND source_type = 'manual'", tx,
            ("$dev", deviceId), ("$type", idType));

        var canonical = IdentifierNormalizer.Normalize(idType, value);
        if (canonical is null)
            return;

        // A serial or asset tag identifies exactly one box (CM-8: no duplicate accounting).
        var owner = db.Scalar("""
            SELECT COALESCE(d.asset_name, d.best_hostname, d.best_primary_ip, d.device_id)
            FROM identifier i JOIN device d ON d.device_id = i.device_id
            WHERE i.id_type = $type AND i.value = $val AND d.network = $net AND i.device_id <> $dev
            LIMIT 1
            """, tx, ("$type", idType), ("$val", canonical), ("$net", network), ("$dev", deviceId)) as string;
        if (owner is not null)
            throw new InvalidOperationException(
                $"{(idType == IdType.Serial ? "Serial number" : "Asset tag")} {canonical} is already recorded on {owner}. " +
                "One physical device can only appear once in the inventory.");

        db.Execute("""
            INSERT INTO identifier (identifier_id, device_id, id_type, value, source_type, confidence, first_seen, last_seen)
            VALUES ($id, $dev, $type, $val, 'manual', 100, $at, $at)
            """, tx, ("$id", Database.NewId()), ("$dev", deviceId), ("$type", idType), ("$val", canonical), ("$at", stamp));
    }
}
