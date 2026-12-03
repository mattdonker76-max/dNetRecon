namespace NetRecon.Core.Model;

// The normalized structure every ingest source emits (CLAUDE.md section 4):
// (identifiers[], observations[], ports[], vulns[], networkContext).
// Parsers produce these; the reconciler consumes them. Nothing here knows
// which tool produced it, which is what keeps sources interchangeable.

public sealed record NormalizedIdentifier(string IdType, string Value, string SourceType, int Confidence);

public sealed record NormalizedObservation(string Attribute, string Value, int Confidence);

public sealed record NormalizedPort(
    string Protocol,
    int Port,
    string State,
    string? ServiceName = null,
    string? Product = null,
    string? Version = null,
    string? Cpe = null,
    string? Banner = null);

public sealed record NormalizedVuln(
    string? PluginId,
    IReadOnlyList<string> Cves,
    string? Severity,
    double? CvssBase,
    string? Title);

public sealed record NormalizedNetworkContext(
    string? Fqdn = null,
    string? AdDistinguishedName = null,
    string? AdOu = null,
    string? DnsRecordsJson = null,
    DateTimeOffset? DhcpLeaseExpiry = null,
    string? OwnerCustodian = null);

/// <summary>Everything one source said about one host in one run.</summary>
public sealed record NormalizedHost(
    IReadOnlyList<NormalizedIdentifier> Identifiers,
    IReadOnlyList<NormalizedObservation> Observations,
    IReadOnlyList<NormalizedPort> Ports,
    IReadOnlyList<NormalizedVuln> Vulns,
    NormalizedNetworkContext? NetworkContext = null,
    DateTimeOffset? ObservedAt = null)
{
    /// <summary>A short label for logs and error messages.</summary>
    public string Describe() =>
        Identifiers.FirstOrDefault(i => i.IdType == IdType.Ipv4)?.Value
        ?? Identifiers.FirstOrDefault()?.Value
        ?? "(no identifiers)";
}

/// <summary>Metadata for the scan_run row an ingest creates.</summary>
public sealed record ScanRunInfo(
    string SourceType,
    string? ToolVersion,
    string? TargetScope,
    DateTimeOffset StartedAt,
    DateTimeOffset? CompletedAt,
    bool AuthorizationAttested = false);

/// <summary>A record an ingest could not use, and why. Never silently dropped.</summary>
public sealed record SkippedRecord(string Context, string Reason);

/// <summary>The output of any ingest source.</summary>
public sealed record IngestResult(
    ScanRunInfo Run,
    IReadOnlyList<NormalizedHost> Hosts,
    IReadOnlyList<SkippedRecord> Skipped);
