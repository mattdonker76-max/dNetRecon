using System.Text;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Reconciliation;
using NetRecon.Ingest.Nmap;

namespace NetRecon.Tests;

public sealed class NmapXmlParserTests
{
    private static readonly string Fixture = Path.Combine(AppContext.BaseDirectory, "fixtures", "sample-nmap-scan.xml");

    [Fact]
    public void Parses_up_hosts_and_skips_the_down_host()
    {
        var result = NmapXmlParser.ParseFile(Fixture);

        Assert.Equal(3, result.Hosts.Count);
        Assert.DoesNotContain(result.Hosts, h => h.Identifiers.Any(i => i.Value == "10.10.20.99"));
        Assert.Empty(result.Skipped);
    }

    [Fact]
    public void Reads_run_metadata()
    {
        var run = NmapXmlParser.ParseFile(Fixture).Run;

        Assert.Equal(SourceType.Nmap, run.SourceType);
        Assert.Equal("nmap 7.94", run.ToolVersion);
        Assert.Equal("10.10.20.0/24", run.TargetScope);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1755000000), run.StartedAt);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1755000200), run.CompletedAt);
    }

    [Fact]
    public void Fully_detailed_host_has_identifiers_vendor_os_and_services()
    {
        var dc = NmapXmlParser.ParseFile(Fixture).Hosts[0];

        Assert.Contains(dc.Identifiers, i => i is { IdType: IdType.Ipv4, Value: "10.10.20.11" });
        Assert.Contains(dc.Identifiers, i => i is { IdType: IdType.Mac, Value: "00:1c:14:2a:3b:4c" });
        Assert.Contains(dc.Identifiers, i => i is { IdType: IdType.Fqdn, Value: "dc01.range.local" });
        Assert.Contains(dc.Identifiers, i => i is { IdType: IdType.Hostname, Value: "dc01" });
        Assert.Contains(dc.Observations, o => o is { Attribute: Attr.MacVendor, Value: "VMware" });
        Assert.Contains(dc.Observations, o => o is { Attribute: Attr.Os, Value: "Microsoft Windows Server 2019", Confidence: 98 });
        Assert.Equal([53, 88, 389, 445], dc.Ports.Select(p => p.Port));
        Assert.Equal("Domain: range.local", dc.Ports.Single(p => p.Port == 389).Version);
    }

    [Fact]
    public void Host_without_a_hostname_has_no_name_identifiers()
    {
        var pi = NmapXmlParser.ParseFile(Fixture).Hosts[1];

        Assert.DoesNotContain(pi.Identifiers, i => i.IdType is IdType.Hostname or IdType.Fqdn);
        Assert.Equal("cpe:/a:openbsd:openssh:8.4p1", pi.Ports.Single(p => p.Port == 22).Cpe);
    }

    [Fact]
    public void Filtered_ports_keep_their_state()
    {
        var ws = NmapXmlParser.ParseFile(Fixture).Hosts[2];

        Assert.Equal("filtered", ws.Ports.Single(p => p.Port == 135).State);
        Assert.DoesNotContain(ws.Observations, o => o.Attribute == Attr.Os);
    }

    [Fact]
    public void A_malformed_host_is_skipped_without_aborting_the_import()
    {
        const string xml = """
            <?xml version="1.0"?>
            <nmaprun scanner="nmap" args="nmap 10.0.0.0/24" start="1755000000" version="7.94">
              <host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>
                <ports><port protocol="tcp" portid="not-a-number"><state state="open"/></port></ports></host>
              <host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/></host>
            </nmaprun>
            """;

        var result = NmapXmlParser.Parse(new MemoryStream(Encoding.UTF8.GetBytes(xml)), "bad.xml");

        Assert.Single(result.Hosts);
        var skip = Assert.Single(result.Skipped);
        Assert.Contains("10.0.0.1", skip.Context);
    }

    [Fact]
    public void Rejects_xml_that_is_not_nmap_output()
    {
        var ex = Assert.Throws<InvalidDataException>(() =>
            NmapXmlParser.Parse(new MemoryStream(Encoding.UTF8.GetBytes("<root/>")), "other.xml"));
        Assert.Contains("-oX", ex.Message);
    }

    [Fact]
    public void External_entities_are_not_resolved()
    {
        var secret = Path.GetTempFileName();
        File.WriteAllText(secret, "TOP-SECRET");
        var xml = $"""
            <?xml version="1.0"?>
            <!DOCTYPE nmaprun [ <!ENTITY xxe SYSTEM "file:///{secret.Replace('\\', '/')}"> ]>
            <nmaprun scanner="nmap" args="nmap x" start="1755000000">
              <host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>
                <hostnames><hostname name="&xxe;" type="PTR"/></hostnames></host>
            </nmaprun>
            """;

        try
        {
            var result = NmapXmlParser.Parse(new MemoryStream(Encoding.UTF8.GetBytes(xml)));
            Assert.DoesNotContain(result.Hosts.SelectMany(h => h.Identifiers), i => i.Value.Contains("top-secret"));
        }
        catch (InvalidDataException)
        {
            // Refusing the file outright is also safe.
        }
        finally
        {
            File.Delete(secret);
        }
    }

    [Fact]
    public void Fixture_reconciles_end_to_end()
    {
        using var t = new TestDb();
        var summary = new Reconciler(t.Db, () => DateTimeOffset.FromUnixTimeSeconds(1755000300))
            .Ingest(NmapXmlParser.ParseFile(Fixture), "LAB");

        Assert.Equal(3, summary.DevicesCreated);
        var devices = DeviceQueries.List(t.Db, "LAB");
        Assert.Equal(["10.10.20.11", "10.10.20.24", "10.10.20.57"], devices.Select(d => d.BestPrimaryIp));

        var dc = devices[0];
        Assert.Equal("dc01", dc.BestHostname);
        Assert.Equal("dc01.range.local", dc.BestFqdn);
        Assert.Equal(DeviceRole.Server, dc.DeviceRole);
        Assert.True(dc.IsVirtual);
        Assert.Equal(4, dc.OpenPortCount);

        Assert.Equal(DeviceRole.Workstation, devices[2].DeviceRole);
        Assert.Equal(1, devices[2].OpenPortCount); // 3389 open; 135 filtered does not count
    }

    [Theory]
    [InlineData("nmap -sS -sV -O -oX out.xml 10.10.20.0/24", "10.10.20.0/24")]
    [InlineData("nmap -p 22,80 -T4 192.168.1.1 192.168.1.2", "192.168.1.1 192.168.1.2")]
    [InlineData("nmap --top-ports 100 -oX x.xml host.lan", "host.lan")]
    public void Target_scope_is_extracted_from_args(string args, string expected) =>
        Assert.Equal(expected, NmapXmlParser.TargetScope(args));
}
