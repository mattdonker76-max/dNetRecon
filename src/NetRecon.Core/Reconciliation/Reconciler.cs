using Microsoft.Data.Sqlite;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using Serilog;

namespace NetRecon.Core.Reconciliation;

/// <summary>The outcome of reconciling one ingest.</summary>
public sealed record ReconcileSummary(
    string ScanRunId,
    int HostsReceived,
    int DevicesCreated,
    int DevicesAttached,
    int Ambiguous,
    IReadOnlyList<SkippedRecord> Skipped)
{
    public string Describe()
    {
        var text = $"Imported {DevicesCreated + DevicesAttached} hosts ({DevicesCreated} new, {DevicesAttached} matched)";
        if (Ambiguous > 0)
            text += $", {Ambiguous} ambiguous match{(Ambiguous == 1 ? "" : "es")} logged for review";
        if (Skipped.Count > 0)
            text += $", {Skipped.Count} skipped - see log";
        return text + ".";
    }
}

/// <summary>
/// Reconciliation engine v1: turns normalized sightings into canonical
/// devices (schema doc section 4).
/// </summary>
/// <remarks>
/// For each sighting:
///   1. Normalize its identifiers.
///   2. Walk the precedence tiers (serial, mac, fqdn/ad_dn, hostname/netbios,
///      ip) looking for existing devices in the same network. The first tier
///      with a match decides.
///   3. Discard candidates whose hardware identifiers contradict the sighting
///      (a different MAC means a different box, however well the name or IP
///      matches). This is what stops a DHCP-reused IP from merging two devices.
///   4. One candidate: attach. Several: attach to the oldest and log it as
///      ambiguous for an analyst. None: create a device.
///   5. Append observations, ports, vulns and context. Nothing is updated in
///      place except identifier last_seen and the device projection.
///   6. Recompute the projection for every device touched.
///
/// Every decision writes a merge_log row. Each host runs inside a savepoint,
/// so one bad record is rolled back and reported without aborting the run.
/// </remarks>
public sealed class Reconciler
{
    public const string RuleEngine = "rule-engine";

    private readonly Database _db;
    private readonly Func<DateTimeOffset> _now;

    public TimeSpan FreshnessWindow { get; init; } = TimeSpan.FromDays(30);

    public Reconciler(Database db, Func<DateTimeOffset>? now = null)
    {
        _db = db;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    public ReconcileSummary Ingest(
        IngestResult result,
        string network,
        string? operatorName = null,
        string? rawArtifactRef = null,
        string? rawArtifactSha256 = null)
    {
        if (string.IsNullOrWhiteSpace(network))
            throw new ArgumentException("A network (enclave) is required: reconciliation never crosses networks.", nameof(network));
        network = network.Trim();

        var runId = Database.NewId();
        var skipped = new List<SkippedRecord>(result.Skipped);
        var touched = new HashSet<string>();
        int created = 0, attached = 0, ambiguous = 0;

        Log.Information("scan_run {ScanRunId} start: {Source} {Scope} on {Network}, {Hosts} hosts",
            runId, result.Run.SourceType, result.Run.TargetScope, network, result.Hosts.Count);

        using var tx = _db.Connection.BeginTransaction();

        _db.Execute("""
            INSERT INTO scan_run (scan_run_id, source_type, tool_version, operator, network, target_scope,
                                  started_at, completed_at, raw_artifact_ref, raw_artifact_sha256, authorization_attested)
            VALUES ($id, $source, $tool, $op, $net, $scope, $start, $end, $ref, $sha, $auth)
            """, tx,
            ("$id", runId), ("$source", result.Run.SourceType), ("$tool", result.Run.ToolVersion),
            ("$op", operatorName), ("$net", network), ("$scope", result.Run.TargetScope),
            ("$start", Database.Timestamp(result.Run.StartedAt)),
            ("$end", result.Run.CompletedAt is { } end ? Database.Timestamp(end) : null),
            ("$ref", rawArtifactRef), ("$sha", rawArtifactSha256),
            ("$auth", result.Run.AuthorizationAttested ? 1 : 0));

        var index = 0;
        foreach (var host in result.Hosts)
        {
            index++;
            var savepoint = $"host{index}";
            tx.Save(savepoint);
            try
            {
                var outcome = ReconcileHost(host, runId, network, result.Run, tx);
                if (outcome is null)
                {
                    skipped.Add(new SkippedRecord(host.Describe(), "No usable identifiers."));
                    tx.Rollback(savepoint);
                    continue;
                }

                touched.Add(outcome.Value.DeviceId);
                switch (outcome.Value.Action)
                {
                    case MergeAction.Create: created++; break;
                    case MergeAction.Ambiguous: ambiguous++; attached++; break;
                    default: attached++; break;
                }
                tx.Release(savepoint);
            }
            catch (Exception ex) when (ex is SqliteException or FormatException or ArgumentException or InvalidOperationException)
            {
                tx.Rollback(savepoint);
                Log.Warning(ex, "scan_run {ScanRunId}: host {Host} skipped during reconciliation", runId, host.Describe());
                skipped.Add(new SkippedRecord(host.Describe(), ex.Message));
            }
        }

        var projection = new ProjectionBuilder(_db, FreshnessWindow);
        foreach (var deviceId in touched)
            projection.Recompute(deviceId, _now(), tx);

        tx.Commit();

        var summary = new ReconcileSummary(runId, result.Hosts.Count, created, attached, ambiguous, skipped);
        Log.Information("scan_run {ScanRunId} finished: {Created} created, {Attached} attached, {Ambiguous} ambiguous, {Skipped} skipped",
            runId, created, attached, ambiguous, skipped.Count);
        foreach (var s in skipped)
            Log.Warning("scan_run {ScanRunId} skipped {Context}: {Reason}", runId, s.Context, s.Reason);
        return summary;
    }

    private readonly record struct HostOutcome(string DeviceId, string Action);

    private HostOutcome? ReconcileHost(NormalizedHost host, string runId, string network, ScanRunInfo run, SqliteTransaction tx)
    {
        var ids = host.Identifiers
            .Select(i => (i, value: IdentifierNormalizer.Normalize(i.IdType, i.Value)))
            .Where(x => x.value is not null && IdType.All.Contains(x.i.IdType))
            .Select(x => x.i with { Value = x.value! })
            .DistinctBy(i => (i.IdType, i.Value, i.SourceType))
            .ToList();

        if (ids.Count == 0)
            return null;

        var observedAt = host.ObservedAt ?? run.CompletedAt ?? run.StartedAt;
        var at = Database.Timestamp(observedAt);

        var match = FindMatch(ids, network, tx);
        string deviceId;
        string action;

        if (match is null)
        {
            deviceId = Database.NewId();
            action = MergeAction.Create;
            _db.Execute("""
                INSERT INTO device (device_id, network, status, first_seen, last_seen)
                VALUES ($id, $net, 'active', $at, $at)
                """, tx, ("$id", deviceId), ("$net", network), ("$at", at));

            WriteLog(action, deviceId, null, null, runId,
                "No existing device matched on " + string.Join(", ", ids.Select(i => $"{i.IdType}={i.Value}")), tx);
        }
        else
        {
            deviceId = match.DeviceId;
            action = match.Others.Count > 0 ? MergeAction.Ambiguous : MergeAction.Attach;

            var rationale = $"Matched on {match.MatchedOn}={match.MatchedValue}.";
            if (match.MatchedOn is IdType.Ipv4 or IdType.Ipv6)
                rationale += " Weak match: IP only, sighting carried no stronger identifier that matched; no hardware identifier conflicts.";
            if (match.Others.Count > 0)
                rationale += $" Also matched {string.Join(", ", match.Others)} at the same precedence; attached to the oldest. Needs analyst review.";

            WriteLog(action, deviceId, match.Others.Count > 0 ? string.Join(",", match.Others) : null,
                match.MatchedOn, runId, rationale, tx);

            _db.Execute("""
                UPDATE device SET
                    first_seen = CASE WHEN first_seen IS NULL OR first_seen > $at THEN $at ELSE first_seen END,
                    last_seen  = CASE WHEN last_seen  IS NULL OR last_seen  < $at THEN $at ELSE last_seen  END
                WHERE device_id = $id
                """, tx, ("$id", deviceId), ("$at", at));
        }

        foreach (var id in ids)
            UpsertIdentifier(deviceId, id, at, tx);

        foreach (var o in host.Observations)
        {
            _db.Execute("""
                INSERT INTO observation (observation_id, scan_run_id, device_id, observed_at, attribute, value, confidence)
                VALUES ($id, $run, $dev, $at, $attr, $val, $conf)
                """, tx,
                ("$id", Database.NewId()), ("$run", runId), ("$dev", deviceId), ("$at", at),
                ("$attr", o.Attribute), ("$val", o.Value), ("$conf", o.Confidence));
        }

        // The address and MAC this sighting carried, per scan: identifiers only keep the
        // latest, and scan comparison needs to know what each scan saw.
        foreach (var id in ids.Where(i => i.IdType is IdType.Ipv4 or IdType.Mac).DistinctBy(i => (i.IdType, i.Value)))
        {
            _db.Execute("""
                INSERT INTO observation (observation_id, scan_run_id, device_id, observed_at, attribute, value, confidence)
                VALUES ($id, $run, $dev, $at, $attr, $val, $conf)
                """, tx,
                ("$id", Database.NewId()), ("$run", runId), ("$dev", deviceId), ("$at", at),
                ("$attr", id.IdType == IdType.Ipv4 ? Attr.Ipv4 : Attr.Mac), ("$val", id.Value), ("$conf", id.Confidence));
        }

        foreach (var p in host.Ports)
        {
            _db.Execute("""
                INSERT INTO port_service (port_service_id, scan_run_id, device_id, protocol, port, state,
                                          service_name, product, version, cpe, banner)
                VALUES ($id, $run, $dev, $proto, $port, $state, $svc, $prod, $ver, $cpe, $banner)
                """, tx,
                ("$id", Database.NewId()), ("$run", runId), ("$dev", deviceId),
                ("$proto", p.Protocol.ToLowerInvariant()), ("$port", p.Port), ("$state", p.State.ToLowerInvariant()),
                ("$svc", p.ServiceName), ("$prod", p.Product), ("$ver", p.Version), ("$cpe", p.Cpe), ("$banner", p.Banner));
        }

        foreach (var v in host.Vulns)
        {
            _db.Execute("""
                INSERT INTO vulnerability (vuln_id, device_id, scan_run_id, plugin_id, cve, severity, cvss_base,
                                           title, first_detected, last_detected)
                VALUES ($id, $dev, $run, $plugin, $cve, $sev, $cvss, $title, $at, $at)
                """, tx,
                ("$id", Database.NewId()), ("$dev", deviceId), ("$run", runId), ("$plugin", v.PluginId),
                ("$cve", System.Text.Json.JsonSerializer.Serialize(v.Cves)), ("$sev", v.Severity),
                ("$cvss", v.CvssBase), ("$title", v.Title), ("$at", at));
        }

        if (host.NetworkContext is { } ctx)
        {
            _db.Execute("""
                INSERT INTO network_context (network_context_id, device_id, scan_run_id, fqdn, ad_distinguished_name,
                                             ad_ou, dns_records, dhcp_lease_expiry, owner_custodian)
                VALUES ($id, $dev, $run, $fqdn, $dn, $ou, $dns, $lease, $owner)
                """, tx,
                ("$id", Database.NewId()), ("$dev", deviceId), ("$run", runId), ("$fqdn", ctx.Fqdn),
                ("$dn", ctx.AdDistinguishedName), ("$ou", ctx.AdOu), ("$dns", ctx.DnsRecordsJson),
                ("$lease", ctx.DhcpLeaseExpiry is { } l ? Database.Timestamp(l) : null), ("$owner", ctx.OwnerCustodian));
        }

        return new HostOutcome(deviceId, action);
    }

    private sealed record Match(string DeviceId, string MatchedOn, string MatchedValue, IReadOnlyList<string> Others);

    private Match? FindMatch(IReadOnlyList<NormalizedIdentifier> ids, string network, SqliteTransaction tx)
    {
        var hardware = ids.Where(i => IdType.IsHardware(i.IdType)).ToList();

        foreach (var tier in IdType.PrecedenceTiers)
        {
            var found = new List<(string DeviceId, string Type, string Value, string FirstSeen)>();
            foreach (var id in ids.Where(i => tier.Contains(i.IdType)).DistinctBy(i => (i.IdType, i.Value)))
            {
                using var cmd = _db.Command("""
                    SELECT DISTINCT d.device_id, d.first_seen
                    FROM identifier i JOIN device d ON d.device_id = i.device_id
                    WHERE d.network = $net AND i.id_type = $type AND i.value = $value
                    """, tx);
                cmd.Parameters.AddWithValue("$net", network);
                cmd.Parameters.AddWithValue("$type", id.IdType);
                cmd.Parameters.AddWithValue("$value", id.Value);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                    found.Add((r.GetString(0), id.IdType, id.Value, r.IsDBNull(1) ? "" : r.GetString(1)));
            }

            var candidates = found
                .GroupBy(f => f.DeviceId)
                .Select(g => g.First())
                .Where(c => !ConflictsOnHardware(c.DeviceId, hardware, tier, tx))
                .OrderBy(c => c.FirstSeen, StringComparer.Ordinal)
                .ToList();

            if (candidates.Count == 0)
                continue;

            var chosen = candidates[0];
            return new Match(chosen.DeviceId, chosen.Type, chosen.Value,
                candidates.Skip(1).Select(c => c.DeviceId).ToList());
        }

        return null;
    }

    /// <summary>
    /// True when the device already holds a hardware identifier of a type the
    /// sighting also carries, but none of the device's values equal the
    /// sighting's. Two MACs that differ are two boxes.
    /// </summary>
    private bool ConflictsOnHardware(string deviceId, List<NormalizedIdentifier> sightingHardware, string[] tier, SqliteTransaction tx)
    {
        foreach (var group in sightingHardware.Where(h => !tier.Contains(h.IdType)).GroupBy(h => h.IdType))
        {
            using var cmd = _db.Command(
                "SELECT value FROM identifier WHERE device_id = $dev AND id_type = $type", tx);
            cmd.Parameters.AddWithValue("$dev", deviceId);
            cmd.Parameters.AddWithValue("$type", group.Key);
            var known = new List<string>();
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                    known.Add(r.GetString(0));

            if (known.Count > 0 && !known.Intersect(group.Select(g => g.Value)).Any())
                return true;
        }
        return false;
    }

    private void UpsertIdentifier(string deviceId, NormalizedIdentifier id, string at, SqliteTransaction tx)
    {
        var updated = _db.Execute("""
            UPDATE identifier SET
                last_seen  = CASE WHEN last_seen  < $at THEN $at ELSE last_seen  END,
                first_seen = CASE WHEN first_seen > $at THEN $at ELSE first_seen END,
                confidence = MAX(confidence, $conf)
            WHERE device_id = $dev AND id_type = $type AND value = $value AND source_type = $source
            """, tx,
            ("$dev", deviceId), ("$type", id.IdType), ("$value", id.Value), ("$source", id.SourceType),
            ("$at", at), ("$conf", id.Confidence));

        if (updated == 0)
        {
            _db.Execute("""
                INSERT INTO identifier (identifier_id, device_id, id_type, value, source_type, confidence, first_seen, last_seen)
                VALUES ($id, $dev, $type, $value, $source, $conf, $at, $at)
                """, tx,
                ("$id", Database.NewId()), ("$dev", deviceId), ("$type", id.IdType), ("$value", id.Value),
                ("$source", id.SourceType), ("$conf", id.Confidence), ("$at", at));
        }
    }

    private void WriteLog(string action, string survivingId, string? mergedId, string? matchedOn, string runId,
        string rationale, SqliteTransaction tx)
    {
        _db.Execute("""
            INSERT INTO merge_log (merge_log_id, action, surviving_device_id, merged_device_id, matched_on,
                                   scan_run_id, decided_by, decided_at, rationale)
            VALUES ($id, $action, $surv, $merged, $on, $run, $by, $at, $why)
            """, tx,
            ("$id", Database.NewId()), ("$action", action), ("$surv", survivingId), ("$merged", mergedId),
            ("$on", matchedOn), ("$run", runId), ("$by", RuleEngine), ("$at", Database.Timestamp(_now())),
            ("$why", rationale));
    }
}
