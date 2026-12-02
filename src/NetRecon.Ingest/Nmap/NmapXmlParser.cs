using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using NetRecon.Core.Model;
using Serilog;

namespace NetRecon.Ingest.Nmap;

/// <summary>
/// Parses nmap -oX output into the normalized ingest structure.
/// </summary>
/// <remarks>
/// Only hosts whose status is "up" become sightings. Parsing is fault
/// tolerant per host: a malformed host is recorded in Skipped with the reason
/// and the rest of the file still imports.
///
/// Security: nmap XML carries a DOCTYPE. DTD processing is set to Ignore and
/// no resolver is configured, so a hostile file cannot pull in external
/// entities (XXE) or expand entity bombs.
/// </remarks>
public static class NmapXmlParser
{
    public static IngestResult ParseFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Parse(stream, Path.GetFileName(path));
    }

    public static IngestResult Parse(Stream stream, string sourceName = "nmap.xml")
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Ignore,
            XmlResolver = null,
            IgnoreComments = true,
        };

        XDocument doc;
        try
        {
            using var reader = XmlReader.Create(stream, settings);
            doc = XDocument.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"{sourceName} is not valid XML: {ex.Message}", ex);
        }

        var root = doc.Root;
        if (root is null || root.Name.LocalName != "nmaprun")
            throw new InvalidDataException($"{sourceName} is not nmap XML output (expected an <nmaprun> root element). Run nmap with -oX.");

        var started = UnixTime(root.Attribute("start")?.Value) ?? DateTimeOffset.UtcNow;
        var finished = UnixTime(root.Element("runstats")?.Element("finished")?.Attribute("time")?.Value);
        var version = root.Attribute("version")?.Value;
        var args = root.Attribute("args")?.Value;

        var run = new ScanRunInfo(
            SourceType.Nmap,
            version is null ? "nmap" : $"nmap {version}",
            TargetScope(args),
            started,
            finished);

        var hosts = new List<NormalizedHost>();
        var skipped = new List<SkippedRecord>();
        var index = 0;

        foreach (var hostEl in root.Elements("host"))
        {
            index++;
            var label = hostEl.Elements("address").FirstOrDefault()?.Attribute("addr")?.Value ?? $"host #{index}";
            try
            {
                var state = hostEl.Element("status")?.Attribute("state")?.Value;
                if (state != "up")
                    continue;

                hosts.Add(ParseHost(hostEl, started));
            }
            catch (Exception ex) when (ex is FormatException or OverflowException or InvalidDataException or ArgumentException)
            {
                Log.Warning(ex, "nmap import {Source}: skipped {Host}", sourceName, label);
                skipped.Add(new SkippedRecord($"{sourceName}: {label}", ex.Message));
            }
        }

        return new IngestResult(run, hosts, skipped);
    }

    private static NormalizedHost ParseHost(XElement hostEl, DateTimeOffset runStart)
    {
        var ids = new List<NormalizedIdentifier>();
        var obs = new List<NormalizedObservation>
        {
            new(Attr.State, "up", 100),
        };

        foreach (var addr in hostEl.Elements("address"))
        {
            var value = addr.Attribute("addr")?.Value;
            switch (addr.Attribute("addrtype")?.Value)
            {
                case "ipv4":
                    Add(ids, IdType.Ipv4, value, 60);
                    break;
                case "ipv6":
                    Add(ids, IdType.Ipv6, value, 60);
                    break;
                case "mac":
                    Add(ids, IdType.Mac, value, 90);
                    var vendor = addr.Attribute("vendor")?.Value;
                    if (!string.IsNullOrWhiteSpace(vendor))
                        obs.Add(new(Attr.MacVendor, vendor, 90));
                    break;
            }
        }

        foreach (var hn in hostEl.Element("hostnames")?.Elements("hostname") ?? [])
        {
            var name = hn.Attribute("name")?.Value;
            if (string.IsNullOrWhiteSpace(name))
                continue;

            if (name.Contains('.'))
            {
                Add(ids, IdType.Fqdn, name, 70);
                Add(ids, IdType.Hostname, IdentifierNormalizer.ShortName(name), 70);
            }
            else
            {
                Add(ids, IdType.Hostname, name, 70);
            }
            obs.Add(new(Attr.Hostname, name.ToLowerInvariant(), 70));
        }

        var ports = new List<NormalizedPort>();
        foreach (var p in hostEl.Element("ports")?.Elements("port") ?? [])
        {
            var protocol = p.Attribute("protocol")?.Value ?? throw new InvalidDataException("port without protocol");
            var portText = p.Attribute("portid")?.Value ?? throw new InvalidDataException("port without portid");
            var port = int.Parse(portText, NumberStyles.None, CultureInfo.InvariantCulture);
            if (port is < 0 or > 65535)
                throw new InvalidDataException($"port {port} out of range");

            var state = p.Element("state")?.Attribute("state")?.Value ?? "open";
            var svc = p.Element("service");
            ports.Add(new NormalizedPort(
                protocol,
                port,
                state,
                svc?.Attribute("name")?.Value,
                svc?.Attribute("product")?.Value,
                JoinNonEmpty(svc?.Attribute("version")?.Value, svc?.Attribute("extrainfo")?.Value),
                svc?.Element("cpe")?.Value,
                null));
        }

        var osMatch = hostEl.Element("os")?.Elements("osmatch")
            .OrderByDescending(m => int.TryParse(m.Attribute("accuracy")?.Value, out var a) ? a : 0)
            .FirstOrDefault();
        if (osMatch?.Attribute("name")?.Value is { Length: > 0 } osName)
        {
            var accuracy = int.TryParse(osMatch.Attribute("accuracy")?.Value, out var a) ? a : 50;
            obs.Add(new(Attr.Os, osName, accuracy));
        }

        if (ids.Count == 0)
            throw new InvalidDataException("host has no address");

        var observedAt = UnixTime(hostEl.Attribute("endtime")?.Value) ?? UnixTime(hostEl.Attribute("starttime")?.Value) ?? runStart;
        return new NormalizedHost(ids, obs, ports, [], null, observedAt);
    }

    private static void Add(List<NormalizedIdentifier> ids, string type, string? value, int confidence)
    {
        if (IdentifierNormalizer.Normalize(type, value) is { } v)
            ids.Add(new NormalizedIdentifier(type, v, SourceType.Nmap, confidence));
    }

    private static string? JoinNonEmpty(string? a, string? b) =>
        (a, b) switch
        {
            ({ Length: > 0 }, { Length: > 0 }) => $"{a} ({b})",
            ({ Length: > 0 }, _) => a,
            (_, { Length: > 0 }) => b,
            _ => null,
        };

    private static DateTimeOffset? UnixTime(string? text) =>
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var s) && s > 0
            ? DateTimeOffset.FromUnixTimeSeconds(s)
            : null;

    /// <summary>The targets from nmap's args: everything that is not an option or an option's value.</summary>
    internal static string? TargetScope(string? args)
    {
        if (string.IsNullOrWhiteSpace(args))
            return null;

        string[] takesValue = ["-oX", "-oN", "-oG", "-oA", "-oS", "-p", "-iL", "-e", "-S", "--top-ports",
                               "--exclude", "--excludefile", "-g", "--source-port", "--max-retries",
                               "--host-timeout", "--scan-delay", "--min-rate", "--max-rate", "-D", "--script",
                               "--script-args", "--datadir", "--stylesheet", "--version-intensity", "-T"];
        var tokens = args.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).ToList();
        var targets = new List<string>();
        for (var i = 0; i < tokens.Count; i++)
        {
            var t = tokens[i];
            if (t.StartsWith('-'))
            {
                if (takesValue.Contains(t))
                    i++;
                continue;
            }
            targets.Add(t);
        }
        return targets.Count > 0 ? string.Join(' ', targets) : null;
    }
}
