using System.Net;
using NetRecon.Core.Classification;
using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Vendors;

namespace NetRecon.Tests;

public sealed class ModelTests
{
    [Theory]
    [InlineData("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff")]
    [InlineData("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff")]
    [InlineData("AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff")]
    [InlineData("00:00:00:00:00:00", null)]
    [InlineData("ff:ff:ff:ff:ff:ff", null)]
    [InlineData("aa:bb:cc", null)]
    public void Mac_addresses_normalize_to_one_form(string input, string? expected) =>
        Assert.Equal(expected, IdentifierNormalizer.NormalizeMac(input));

    [Fact]
    public void Names_normalize_case_and_trailing_dot() =>
        Assert.Equal("dc01.range.local", IdentifierNormalizer.Normalize(IdType.Fqdn, " DC01.Range.Local. "));

    [Fact]
    public void Invalid_ip_is_rejected() =>
        Assert.Null(IdentifierNormalizer.Normalize(IdType.Ipv4, "10.0.0.300"));

    [Theory]
    [InlineData("da:a1:19:00:00:01", true)]   // second hex digit 2/6/A/E = locally administered
    [InlineData("00:1c:14:2a:3b:4c", false)]
    public void Randomized_macs_are_detected(string mac, bool expected) =>
        Assert.Equal(expected, IdentifierNormalizer.IsLocallyAdministered(mac));

    [Fact]
    public void Network_math()
    {
        Assert.True(Ipv4Network.TryParse("192.168.1.77/24", out var n));
        Assert.Equal("192.168.1.0/24", n.ToString());
        Assert.Equal(254, n.HostCount);
        Assert.Equal(254, n.Hosts().Count());
        Assert.Equal(IPAddress.Parse("192.168.1.1"), n.Hosts().First());
        Assert.Equal(IPAddress.Parse("192.168.1.254"), n.Hosts().Last());
        Assert.True(n.Contains(IPAddress.Parse("192.168.1.200")));
        Assert.False(n.Contains(IPAddress.Parse("192.168.2.1")));
    }

    [Theory]
    [InlineData("10.0.0.0/24", true)]
    [InlineData("172.16.5.0/24", true)]
    [InlineData("172.32.0.0/24", false)]
    [InlineData("192.168.0.0/16", true)]
    [InlineData("8.8.8.0/24", false)]
    [InlineData("100.64.0.0/24", false)]
    public void Only_rfc1918_space_counts_as_private(string cidr, bool expected)
    {
        Assert.True(Ipv4Network.TryParse(cidr, out var n));
        Assert.Equal(expected, n.IsPrivate);
    }

    [Fact]
    public void Large_networks_are_narrowed_to_the_local_24()
    {
        Assert.True(Ipv4Network.TryParse("10.0.0.0/16", out var big));
        var clamped = big.ClampForSweep(IPAddress.Parse("10.0.42.7"));
        Assert.Equal("10.0.42.0/24", clamped.ToString());

        Assert.True(Ipv4Network.TryParse("10.0.0.0/22", out var ok));
        Assert.Equal(ok, ok.ClampForSweep(IPAddress.Parse("10.0.1.1")));
    }

    [Fact]
    public void Oui_csv_loads_and_looks_up_vendors()
    {
        const string csv = """
            Registry,Assignment,Organization Name,Organization Address
            MA-L,B827EB,Raspberry Pi Foundation,"Mitchell Wood House, Caldecote GB"
            MA-L,001C14,"VMware, Inc.",3401 Hillview Avenue Palo Alto CA US 94304
            MA-L,ZZZZZZ,Broken,nowhere
            """;
        var db = OuiDatabase.Load(new StringReader(csv));

        Assert.Equal(2, db.Count);
        Assert.Equal("Raspberry Pi Foundation", db.Lookup("b8:27:eb:11:22:33"));
        Assert.Equal("VMware, Inc.", db.Lookup("00:1c:14:2a:3b:4c"));
        Assert.Null(db.Lookup("de:ad:be:ef:00:01"));   // randomized MAC never has a vendor
    }

    [Fact]
    public void Csv_escaping_quotes_and_blocks_formula_injection()
    {
        Assert.Equal("plain", Csv.Escape("plain"));
        Assert.Equal("\"a,b\"", Csv.Escape("a,b"));
        Assert.Equal("\"say \"\"hi\"\"\"", Csv.Escape("say \"hi\""));
        Assert.Equal("'=HYPERLINK(1)", Csv.Escape("=HYPERLINK(1)"));
    }

    [Theory]
    [InlineData(new[] { 9100 }, null, null, false, DeviceRole.Printer)]
    [InlineData(new[] { 80, 443 }, null, "NETGEAR", false, DeviceRole.Network)]
    [InlineData(new int[0], null, null, true, DeviceRole.Network)]
    [InlineData(new[] { 53, 88, 389 }, null, null, false, DeviceRole.Server)]
    [InlineData(new[] { 3389, 445 }, "Microsoft Windows 11", null, false, DeviceRole.Workstation)]
    [InlineData(new[] { 554 }, null, null, false, DeviceRole.Appliance)]
    [InlineData(new int[0], null, "Roku, Inc.", false, DeviceRole.Appliance)]
    [InlineData(new int[0], null, null, false, DeviceRole.Unknown)]
    public void Roles_are_classified(int[] ports, string? os, string? vendor, bool gateway, string expected) =>
        Assert.Equal(expected, RoleClassifier.Classify(new RoleEvidence(ports, os, vendor, gateway)));

    [Fact]
    public void Schema_creates_every_table_and_reopens_cleanly()
    {
        var dir = Path.Combine(Path.GetTempPath(), "netrecon-tests", Guid.NewGuid().ToString("N"));
        var path = Path.Combine(dir, "schema.db");
        using (var db = Database.Open(path))
        {
            foreach (var table in new[] { "device", "scan_run", "identifier", "observation", "port_service",
                         "vulnerability", "network_context", "merge_log", "authorized_baseline" })
                Assert.Equal(1L, db.Scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=$n", null, ("$n", table)));
            Assert.Equal(1L, db.Scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='view' AND name='export_mapping'"));
        }

        using (var again = Database.Open(path))
            Assert.Equal((long)Database.SchemaVersion, again.Scalar("PRAGMA user_version"));

        Directory.Delete(dir, recursive: true);
    }

    [Fact]
    public void Portable_mode_keeps_data_next_to_the_exe()
    {
        var exeDir = Path.Combine(Path.GetTempPath(), "netrecon-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(exeDir);

        var portable = DataLocation.Resolve(exeDir);
        Assert.True(portable.IsPortable);
        Assert.Equal(Path.Combine(exeDir, "data"), portable.Root);

        File.WriteAllText(Path.Combine(exeDir, DataLocation.InstalledMarkerFile), "");
        Assert.False(DataLocation.Resolve(exeDir).IsPortable);

        Directory.Delete(exeDir, recursive: true);
    }
}
