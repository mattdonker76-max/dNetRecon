using System.Security.Cryptography;
using System.Text;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using Serilog;

namespace NetRecon.Core.Exports;

/// <summary>Which devices go into a scan target list.</summary>
public sealed record TargetListOptions(
    bool ActiveOnly = true,
    bool ExcludeThisPc = true,
    IReadOnlySet<string>? ExcludeRoles = null,
    bool WriteHostnames = false,
    string? ScopeDescription = null);

/// <summary>What an export wrote.</summary>
public sealed record TargetListResult(string Path, int AddressCount, string? HostnamePath, int HostnameCount, string Sha256)
{
    public string Describe() =>
        $"Exported {AddressCount} address{(AddressCount == 1 ? "" : "es")} to {System.IO.Path.GetFileName(Path)}" +
        (HostnamePath is null ? "" : $" and {HostnameCount} hostname{(HostnameCount == 1 ? "" : "s")} to {System.IO.Path.GetFileName(HostnamePath)}") + ".";
}

/// <summary>
/// Writes discovered addresses as a vulnerability-scanner target list: plain
/// text, one IPv4 address per line, numerically sorted, no duplicates. Nessus,
/// ACAS (Tenable.sc), OpenVAS and Qualys all import this format.
/// </summary>
/// <remarks>
/// UTF-8 without a byte-order mark, because some importers read a BOM as part
/// of the first address. Each export is written to export_log, so an assessor
/// can see what was handed to the vulnerability scanner and when (CM-8(2)).
/// </remarks>
public static class TargetListExport
{
    public const string Kind = "scan_targets";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>The devices that pass the filter, in numeric address order.</summary>
    public static IReadOnlyList<DeviceSummary> Select(IEnumerable<DeviceSummary> devices, TargetListOptions options) =>
        devices
            .Where(d => !string.IsNullOrEmpty(d.BestPrimaryIp))
            .Where(d => !options.ActiveOnly || d.Status == DeviceStatus.Active)
            .Where(d => !options.ExcludeThisPc || !d.IsThisHost)
            .Where(d => options.ExcludeRoles is null || !options.ExcludeRoles.Contains(d.DeviceRole))
            .OrderBy(d => d.IpSortKey)
            .ToList();

    public static TargetListResult Write(Database db, string network, IEnumerable<DeviceSummary> devices,
        TargetListOptions options, string path, string? operatorName, DateTimeOffset? now = null)
    {
        var chosen = Select(devices, options);
        var addresses = chosen.Select(d => d.BestPrimaryIp!).Distinct(StringComparer.Ordinal).ToList();
        File.WriteAllText(path, Lines(addresses), Utf8NoBom);

        string? hostPath = null;
        var hostCount = 0;
        if (options.WriteHostnames)
        {
            var names = chosen
                .Select(d => d.BestFqdn ?? d.BestHostname)
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Select(n => n!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            hostPath = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!,
                System.IO.Path.GetFileNameWithoutExtension(path) + "-hostnames" + System.IO.Path.GetExtension(path));
            File.WriteAllText(hostPath, Lines(names), Utf8NoBom);
            hostCount = names.Count;
        }

        string sha;
        using (var stream = File.OpenRead(path))
            sha = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();

        var filter = string.Join("; ", new[]
        {
            options.ScopeDescription,
            options.ActiveOnly ? "active only" : "all statuses",
            options.ExcludeThisPc ? "this PC excluded" : null,
            options.ExcludeRoles is { Count: > 0 } roles ? "excluded roles: " + string.Join(", ", roles.Order()) : null,
            hostPath is null ? null : $"hostnames: {hostPath}",
        }.Where(s => !string.IsNullOrEmpty(s)));

        db.Execute("""
            INSERT INTO export_log (export_id, kind, network, exported_by, exported_at, file_path, item_count, sha256, filter)
            VALUES ($id, $kind, $net, $by, $at, $path, $count, $sha, $filter)
            """, null, ("$id", Database.NewId()), ("$kind", Kind), ("$net", network), ("$by", operatorName),
            ("$at", Database.Timestamp(now ?? DateTimeOffset.UtcNow)), ("$path", System.IO.Path.GetFullPath(path)),
            ("$count", addresses.Count), ("$sha", sha), ("$filter", filter));

        Log.Information("Exported {Count} scan targets for {Network} to {Path} ({Filter})", addresses.Count, network, path, filter);
        return new TargetListResult(path, addresses.Count, hostPath, hostCount, sha);
    }

    private static string Lines(IEnumerable<string> values)
    {
        var sb = new StringBuilder();
        foreach (var v in values)
            sb.Append(v).Append("\r\n");
        return sb.ToString();
    }
}
