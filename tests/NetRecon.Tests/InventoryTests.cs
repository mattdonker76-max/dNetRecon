using Microsoft.Data.Sqlite;
using NetRecon.Core.Data;
using NetRecon.Core.Exports;
using NetRecon.Core.Inventory;
using NetRecon.Core.Model;
using NetRecon.Core.Reconciliation;
using Xunit;

namespace NetRecon.Tests;

public class ScanTargetTests
{
    private static ScanTarget Parse(string text, int max = ScanTarget.SweepMaxAddresses)
    {
        Assert.True(ScanTarget.TryParse(text, max, out var t, out var error), error);
        return t!;
    }

    private static string Refuse(string text, int max = ScanTarget.SweepMaxAddresses)
    {
        Assert.False(ScanTarget.TryParse(text, max, out _, out var error));
        return error;
    }

    [Fact]
    public void Single_address() => Assert.Equal(["10.20.0.5"], Parse("10.20.0.5").Addresses.Select(a => a.ToString()));

    [Fact]
    public void Cidr_excludes_network_and_broadcast()
    {
        var t = Parse("10.20.0.0/24");
        Assert.Equal(254, t.Count);
        Assert.Equal("10.20.0.1", t.Addresses[0].ToString());
        Assert.Equal("10.20.0.254", t.Addresses[^1].ToString());
        Assert.Equal("10.20.0.0/24", t.Text);
    }

    [Fact]
    public void Cidr_host_bits_are_normalized() => Assert.Equal("10.20.0.0/24", Parse("10.20.0.77/24").Text);

    [Fact]
    public void Short_range_in_last_octet()
    {
        var t = Parse("10.20.0.1-50");
        Assert.Equal(50, t.Count);
        Assert.Equal("10.20.0.1-10.20.0.50", t.Text);
    }

    [Fact]
    public void Full_range_crosses_octets() => Assert.Equal(16, Parse("10.20.0.250-10.20.1.9").Count);

    [Fact]
    public void Several_specs_are_merged_sorted_and_deduplicated()
    {
        var t = Parse("10.0.0.9, 10.0.0.1-3; 10.0.0.2");
        Assert.Equal(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"], t.Addresses.Select(a => a.ToString()));
        Assert.Equal(3, t.Specs.Count);
    }

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("172.16.4.0/24")]
    [InlineData("192.168.1.1-20")]
    public void Private_targets_are_not_public(string text) => Assert.False(Parse(text).HasPublic);

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("100.64.0.1")]        // carrier-grade NAT is not RFC 1918
    [InlineData("172.32.0.1")]        // just outside 172.16.0.0/12
    [InlineData("10.0.0.1, 1.1.1.1")]
    public void Public_targets_are_flagged(string text) => Assert.True(Parse(text).HasPublic);

    [Theory]
    [InlineData("")]
    [InlineData("10.0.0")]            // IPAddress.TryParse would accept this shorthand
    [InlineData("10.0.0.300")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.50-10")]      // backwards
    [InlineData("10.0.0.1-abc")]
    [InlineData("fe80::1")]
    public void Malformed_targets_are_refused(string text) => Assert.NotEmpty(Refuse(text));

    [Theory]
    [InlineData("127.0.0.1", "loopback")]
    [InlineData("224.0.0.1", "multicast")]
    [InlineData("169.254.1.1", "link-local")]
    [InlineData("0.0.0.0", "this network")]
    [InlineData("255.255.255.255", "reserved")]
    public void Unscannable_space_is_refused_with_a_reason(string text, string reason) =>
        Assert.Contains(reason, Refuse(text));

    [Fact]
    public void Sweep_cap_is_enforced_but_nmap_allows_more()
    {
        Assert.Contains("1,024", Refuse("10.0.0.0/21"));
        Assert.Equal(2046, Parse("10.0.0.0/21", ScanTarget.NmapMaxAddresses).Count);
        Assert.Contains("/16", Refuse("10.0.0.0/15", ScanTarget.NmapMaxAddresses));
    }
}

public class SchemaMigrationTests
{
    [Fact]
    public void Version_1_database_upgrades_in_place_and_keeps_its_data()
    {
        var dir = Path.Combine(Path.GetTempPath(), "netrecon-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "v1.db");
        try
        {
            using (var conn = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = Database.SchemaV1 + """
                    INSERT INTO device (device_id, network, best_primary_ip) VALUES ('d1', 'LAB', '10.0.0.5');
                    PRAGMA user_version = 1;
                    """;
                cmd.ExecuteNonQuery();
            }

            using var db = Database.Open(path);
            Assert.Equal((long)Database.SchemaVersion, db.Scalar("PRAGMA user_version"));
            Assert.Equal("10.0.0.5", db.Scalar("SELECT best_primary_ip FROM device WHERE device_id = 'd1'"));
            Assert.Equal(0L, db.Scalar("SELECT COUNT(*) FROM export_log"));
            Assert.Equal("10.0.0.5", db.Scalar("SELECT asset_name FROM export_mapping WHERE device_id = 'd1'"));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Authorization_attestation_is_recorded_with_the_scan()
    {
        using var t = new TestDb();
        var run = Sighting.Run(Sighting.Host(ip: "8.8.8.8"));
        new Reconciler(t.Db).Ingest(run with { Run = run.Run with { AuthorizationAttested = true } }, "LAB", "analyst");
        new Reconciler(t.Db).Ingest(Sighting.Run(Sighting.Host(ip: "10.0.0.1")), "LAB", "analyst");

        Assert.Equal(1, t.Count("scan_run", "authorization_attested = 1"));
        Assert.Equal(1, t.Count("scan_run", "authorization_attested = 0"));
    }
}

public class DeviceEditorTests
{
    private static (TestDb Db, string DeviceId) OneDevice(string ip = "10.0.0.5", string? mac = "00:1c:14:2a:3b:4c",
        int[]? ports = null, string? os = "Linux 5.x")
    {
        var t = new TestDb();
        new Reconciler(t.Db, () => Sighting.T0).Ingest(
            Sighting.Run(Sighting.Host(ip: ip, mac: mac, openPorts: ports ?? [22, 80], os: os)), "LAB");
        var id = (string)t.Db.Scalar("SELECT device_id FROM device WHERE best_primary_ip = $ip", null, ("$ip", ip))!;
        return (t, id);
    }

    private static DeviceSummary Summary(TestDb t, string id) => DeviceQueries.Detail(t.Db, id)!.Device;

    [Fact]
    public void Manual_values_outrank_scanners_and_are_marked()
    {
        var (t, id) = OneDevice();
        using var _ = t;
        new DeviceEditor(t.Db).Save(id, new Dictionary<string, string?>
        {
            [InventoryFields.Role] = "printer",
            [InventoryFields.Os] = "Windows Server 2022",
            [InventoryFields.Manufacturer] = "Dell Inc.",
            [InventoryFields.AssetName] = "dns01",
        }, "analyst");

        var d = Summary(t, id);
        Assert.Equal("printer", d.DeviceRole);
        Assert.Equal("Windows Server 2022", d.BestOs);
        Assert.Equal("Dell Inc.", d.Vendor);
        Assert.Equal("dns01", d.AssetName);
        Assert.True(d.IsEdited(InventoryFields.Role));
        Assert.False(d.IsEdited(InventoryFields.Model));
    }

    [Fact]
    public void Manual_values_survive_a_rescan()
    {
        var (t, id) = OneDevice();
        using var _ = t;
        new DeviceEditor(t.Db).Save(id, new Dictionary<string, string?> { [InventoryFields.Role] = "appliance" }, "analyst");
        new Reconciler(t.Db, () => Sighting.T0.AddDays(1)).Ingest(
            Sighting.Run(Sighting.T0.AddDays(1), SourceType.Nmap,
                Sighting.Host(ip: "10.0.0.5", mac: "00:1c:14:2a:3b:4c", openPorts: [3389, 445], os: "Windows 10", at: Sighting.T0.AddDays(1))),
            "LAB");

        Assert.Equal("appliance", Summary(t, id).DeviceRole);
    }

    [Fact]
    public void Revert_falls_back_to_scanners_and_keeps_history()
    {
        var (t, id) = OneDevice(os: "Linux 5.x");
        using var _ = t;
        var editor = new DeviceEditor(t.Db);
        editor.Save(id, new Dictionary<string, string?> { [InventoryFields.Os] = "First" }, "a");
        editor.Save(id, new Dictionary<string, string?> { [InventoryFields.Os] = "Second" }, "b");
        editor.Save(id, new Dictionary<string, string?> { [InventoryFields.Os] = "" }, "c");

        var d = Summary(t, id);
        Assert.Equal("Linux 5.x", d.BestOs);
        Assert.False(d.HasEdits);
        Assert.Empty(DeviceEditor.Current(t.Db, id));
        Assert.Equal(3, t.Count("observation", "attribute = 'os' AND scan_run_id IN (SELECT scan_run_id FROM scan_run WHERE source_type = 'manual')"));
        Assert.Equal(3, t.Count("merge_log", "action = 'manual_override'"));
    }

    [Fact]
    public void Unchanged_values_write_nothing()
    {
        var (t, id) = OneDevice();
        using var _ = t;
        var editor = new DeviceEditor(t.Db);
        Assert.Equal(1, editor.Save(id, new Dictionary<string, string?> { [InventoryFields.Building] = "B12" }, "a"));
        Assert.Equal(0, editor.Save(id, new Dictionary<string, string?> { [InventoryFields.Building] = " B12 ", [InventoryFields.Room] = "" }, "a"));
        Assert.Equal(1, t.Count("scan_run", "source_type = 'manual'"));
    }

    [Fact]
    public void Who_and_when_are_recorded()
    {
        var (t, id) = OneDevice();
        using var _ = t;
        var at = new DateTimeOffset(2026, 12, 2, 15, 0, 0, TimeSpan.Zero);
        new DeviceEditor(t.Db, () => at).Save(id, new Dictionary<string, string?> { [InventoryFields.SystemOwner] = "J. Doe" }, "analyst");

        var v = DeviceEditor.Current(t.Db, id)[InventoryFields.SystemOwner];
        Assert.Equal("J. Doe", v.Value);
        Assert.Equal("analyst", v.SetBy);
        Assert.Equal(at, v.SetAt);
    }

    [Fact]
    public void Values_are_normalized_and_validated()
    {
        var (t, id) = OneDevice();
        using var _ = t;
        var editor = new DeviceEditor(t.Db);
        editor.Save(id, new Dictionary<string, string?>
        {
            [InventoryFields.Virtual] = "y",
            [InventoryFields.EndOfLife] = "6/30/2027",
            [InventoryFields.Role] = "Server",
        }, "a");
        var current = DeviceEditor.Current(t.Db, id);
        Assert.Equal("Yes", current[InventoryFields.Virtual].Value);
        Assert.Equal("2027-06-30", current[InventoryFields.EndOfLife].Value);
        Assert.Equal("server", current[InventoryFields.Role].Value);
        Assert.True(Summary(t, id).IsVirtual);

        var ex = Assert.Throws<ArgumentException>(() => editor.Save(id, new Dictionary<string, string?>
        {
            [InventoryFields.Cost] = "a lot",
            [InventoryFields.PublicFacing] = "maybe",
        }, "a"));
        Assert.Contains("Cost", ex.Message);
        Assert.Contains("Public facing", ex.Message);
        Assert.Throws<ArgumentException>(() => editor.Save(id, new Dictionary<string, string?> { ["nonsense"] = "x" }, "a"));
    }

    [Fact]
    public void Serial_becomes_an_identifier_and_a_duplicate_is_refused()
    {
        using var t = new TestDb();
        new Reconciler(t.Db, () => Sighting.T0).Ingest(Sighting.Run(
            Sighting.Host(ip: "10.0.0.5", mac: "00:1c:14:00:00:01"),
            Sighting.Host(ip: "10.0.0.6", mac: "00:1c:14:00:00:02")), "LAB");
        var a = (string)t.Db.Scalar("SELECT device_id FROM device WHERE best_primary_ip = '10.0.0.5'")!;
        var b = (string)t.Db.Scalar("SELECT device_id FROM device WHERE best_primary_ip = '10.0.0.6'")!;
        var editor = new DeviceEditor(t.Db);

        editor.Save(a, new Dictionary<string, string?> { [InventoryFields.Serial] = "SN123" }, "x");
        Assert.Equal(1, t.Count("identifier", $"device_id = '{a}' AND id_type = 'serial' AND value = 'SN123'"));

        var ex = Assert.Throws<InvalidOperationException>(() =>
            editor.Save(b, new Dictionary<string, string?> { [InventoryFields.Serial] = "SN123" }, "x"));
        Assert.Contains("already recorded", ex.Message);
        Assert.Equal(0, t.Count("observation", $"device_id = '{b}' AND attribute = 'serial'")); // rolled back

        editor.Save(a, new Dictionary<string, string?> { [InventoryFields.Serial] = "SN999" }, "x");
        Assert.Equal(0, t.Count("identifier", "value = 'SN123'"));
        editor.Save(a, new Dictionary<string, string?> { [InventoryFields.Serial] = null }, "x");
        Assert.Equal(0, t.Count("identifier", "id_type = 'serial'"));
    }

    [Fact]
    public void Every_field_key_is_unique_and_grouped()
    {
        Assert.Equal(InventoryFields.All.Count, InventoryFields.All.Select(f => f.Key).Distinct().Count());
        Assert.All(InventoryFields.All, f => Assert.False(string.IsNullOrWhiteSpace(f.Group)));
        Assert.Contains(InventoryFields.All, f => f.Key == InventoryFields.NationalStockNumber);
    }
}

public class TargetListExportTests
{
    private static DeviceSummary Device(string ip, string status = DeviceStatus.Active, string role = DeviceRole.Server,
        bool thisHost = false, string? fqdn = null) =>
        new(Guid.NewGuid().ToString(), "LAB", status, null, fqdn, ip, null, null, role, false, null, 0, null, null,
            IsThisHost: thisHost);

    [Fact]
    public void Writes_one_sorted_unique_address_per_line_without_a_bom()
    {
        using var t = new TestDb();
        var path = Path.Combine(Path.GetTempPath(), $"targets-{Guid.NewGuid():N}.txt");
        try
        {
            var devices = new[]
            {
                Device("10.0.0.10"), Device("10.0.0.9"), Device("10.0.0.100"), Device("10.0.0.9"),
                Device("10.0.0.50", status: DeviceStatus.Stale),
                Device("10.0.0.2", thisHost: true),
                Device("10.0.0.3", role: DeviceRole.Printer),
            };
            var result = TargetListExport.Write(t.Db, "LAB", devices,
                new TargetListOptions(ExcludeRoles: new HashSet<string> { DeviceRole.Printer }), path, "analyst");

            var bytes = File.ReadAllBytes(path);
            Assert.NotEqual(0xEF, bytes[0]);
            Assert.Equal("10.0.0.9\r\n10.0.0.10\r\n10.0.0.100\r\n", File.ReadAllText(path));
            Assert.Equal(3, result.AddressCount);
            Assert.Equal(1, t.Count("export_log", "kind = 'scan_targets' AND item_count = 3 AND exported_by = 'analyst'"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Optional_hostname_file_lists_names()
    {
        using var t = new TestDb();
        var path = Path.Combine(Path.GetTempPath(), $"targets-{Guid.NewGuid():N}.txt");
        try
        {
            var result = TargetListExport.Write(t.Db, "LAB",
                [Device("10.0.0.1", fqdn: "dc01.range.local"), Device("10.0.0.2")],
                new TargetListOptions(WriteHostnames: true), path, null);

            Assert.NotNull(result.HostnamePath);
            Assert.Equal("dc01.range.local\r\n", File.ReadAllText(result.HostnamePath!));
            File.Delete(result.HostnamePath!);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Filters_can_include_everything()
    {
        var all = TargetListExport.Select(
            [Device("10.0.0.1", status: DeviceStatus.Stale), Device("10.0.0.2", thisHost: true)],
            new TargetListOptions(ActiveOnly: false, ExcludeThisPc: false));
        Assert.Equal(2, all.Count);
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class SweepGuardRailTests
{
    // These send no network traffic: the refusals happen before any probe. The public address is
    // 192.0.2.10 (RFC 5737 documentation space), so even a broken check could not reach a real host.

    [Fact]
    public async Task Public_target_without_attestation_is_refused()
    {
        Assert.True(ScanTarget.TryParse("192.0.2.10", ScanTarget.SweepMaxAddresses, out var target, out _));
        var scanner = new NetRecon.Ingest.Sweep.SweepScanner(NetRecon.Core.Vendors.OuiDatabase.Empty);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scanner.ScanTargetAsync(target!, [], checkPorts: false, authorizationAttested: false, null, CancellationToken.None));
        Assert.Contains("authorized", ex.Message);
    }

    [Fact]
    public async Task Target_over_the_sweep_cap_is_refused()
    {
        Assert.True(ScanTarget.TryParse("10.0.0.0/21", ScanTarget.NmapMaxAddresses, out var target, out _));
        var scanner = new NetRecon.Ingest.Sweep.SweepScanner(NetRecon.Core.Vendors.OuiDatabase.Empty);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scanner.ScanTargetAsync(target!, [], checkPorts: false, authorizationAttested: true, null, CancellationToken.None));
    }
}
