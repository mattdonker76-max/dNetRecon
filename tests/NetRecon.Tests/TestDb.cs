using NetRecon.Core.Data;
using NetRecon.Core.Model;

namespace NetRecon.Tests;

/// <summary>A throwaway database file, deleted on dispose.</summary>
internal sealed class TestDb : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netrecon-tests", Guid.NewGuid().ToString("N"));

    public Database Db { get; }

    public TestDb()
    {
        Directory.CreateDirectory(_dir);
        Db = Database.Open(Path.Combine(_dir, "test.db"));
    }

    public long Count(string table, string where = "1=1") =>
        (long)Db.Scalar($"SELECT COUNT(*) FROM {table} WHERE {where}")!;

    public void Dispose()
    {
        Db.Dispose();
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // Best effort; temp folders are cleaned by the OS eventually.
        }
    }
}

/// <summary>Builders for normalized sightings, so tests read as scenarios.</summary>
internal static class Sighting
{
    public static readonly DateTimeOffset T0 = new(2026, 11, 1, 12, 0, 0, TimeSpan.Zero);

    public static NormalizedHost Host(
        string? ip = null, string? mac = null, string? hostname = null, string? fqdn = null, string? serial = null,
        string source = SourceType.Nmap, int[]? openPorts = null, string? os = null, int osConf = 95,
        DateTimeOffset? at = null, string? nameSource = null)
    {
        var ids = new List<NormalizedIdentifier>();
        if (ip is not null) ids.Add(new(IdType.Ipv4, ip, source, 60));
        if (mac is not null) ids.Add(new(IdType.Mac, mac, source, 90));
        if (hostname is not null) ids.Add(new(IdType.Hostname, hostname, nameSource ?? source, 70));
        if (fqdn is not null) ids.Add(new(IdType.Fqdn, fqdn, nameSource ?? source, 70));
        if (serial is not null) ids.Add(new(IdType.Serial, serial, source, 100));

        var obs = new List<NormalizedObservation> { new(Attr.State, "up", 100) };
        if (os is not null) obs.Add(new(Attr.Os, os, osConf));

        var ports = (openPorts ?? []).Select(p => new NormalizedPort("tcp", p, "open")).ToList();
        return new NormalizedHost(ids, obs, ports, [], null, at ?? T0);
    }

    public static IngestResult Run(DateTimeOffset at, string source, params NormalizedHost[] hosts) =>
        new(new ScanRunInfo(source, "test", "10.0.0.0/24", at, at), hosts, []);

    public static IngestResult Run(params NormalizedHost[] hosts) => Run(T0, SourceType.Nmap, hosts);
}
