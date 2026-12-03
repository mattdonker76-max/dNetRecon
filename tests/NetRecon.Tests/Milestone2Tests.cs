using ClosedXML.Excel;
using NetRecon.Core.Analysis;
using NetRecon.Core.Data;
using NetRecon.Core.Exports;
using NetRecon.Core.Inventory;
using NetRecon.Core.Model;
using NetRecon.Core.Reconciliation;
using Xunit;

namespace NetRecon.Tests;

/// <summary>Scans of a fictional LAB network, built step by step.</summary>
internal sealed class Lab : IDisposable
{
    public TestDb T { get; } = new();
    public Database Db => T.Db;

    public string Scan(DateTimeOffset at, string scope, params NormalizedHost[] hosts)
    {
        var result = new IngestResult(new ScanRunInfo(SourceType.Nmap, "test", scope, at, at),
            hosts.Select(h => h with { ObservedAt = at }).ToList(), []);
        return new Reconciler(Db, () => at).Ingest(result, "LAB", "analyst").ScanRunId;
    }

    public string Id(string ip) => (string)Db.Scalar("SELECT device_id FROM device WHERE best_primary_ip = $ip", null, ("$ip", ip))!;

    public IReadOnlyDictionary<string, FreshnessInfo> Freshness(DateTimeOffset now, int days = 30) =>
        FreshnessCalculator.Compute(Db, "LAB", DeviceQueries.List(Db, "LAB"), TimeSpan.FromDays(days), now);

    public void Dispose() => T.Dispose();
}

public class FreshnessTests
{
    private static readonly DateTimeOffset T0 = Sighting.T0, T1 = Sighting.T0.AddDays(7), T2 = Sighting.T0.AddDays(14);

    private static NormalizedHost H(string ip, string mac) => Sighting.Host(ip: ip, mac: mac);

    [Fact]
    public void New_active_and_missing_come_from_scans()
    {
        using var lab = new Lab();
        lab.Scan(T0, "10.0.0.0/24", H("10.0.0.1", "00:00:00:00:00:01"), H("10.0.0.2", "00:00:00:00:00:02"));
        lab.Scan(T1, "10.0.0.0/24", H("10.0.0.1", "00:00:00:00:00:01"), H("10.0.0.3", "00:00:00:00:00:03"));

        var f = lab.Freshness(T1);
        Assert.Equal(FreshnessStatus.Active, f[lab.Id("10.0.0.1")].Status);
        Assert.Equal(FreshnessStatus.Missing, f[lab.Id("10.0.0.2")].Status);
        Assert.Equal(FreshnessStatus.New, f[lab.Id("10.0.0.3")].Status);
        Assert.Equal(2, f[lab.Id("10.0.0.1")].ScansSeen);
    }

    [Fact]
    public void A_scan_that_did_not_cover_the_device_never_makes_it_missing()
    {
        using var lab = new Lab();
        lab.Scan(T0, "10.0.0.0/24", H("10.0.0.2", "00:00:00:00:00:02"));
        lab.Scan(T1, "10.0.1.0/24", H("10.0.1.5", "00:00:00:00:01:05"));
        lab.Scan(T2, "10.0.0.9", H("10.0.0.9", "00:00:00:00:00:09"));

        var f = lab.Freshness(T2);
        Assert.Equal(FreshnessStatus.Active, f[lab.Id("10.0.0.2")].Status);
    }

    [Fact]
    public void The_first_scan_of_a_network_does_not_mark_everything_new()
    {
        using var lab = new Lab();
        lab.Scan(T0, "10.0.0.0/24", H("10.0.0.1", "00:00:00:00:00:01"));
        Assert.Equal(FreshnessStatus.Active, lab.Freshness(T0)[lab.Id("10.0.0.1")].Status);
    }

    [Fact]
    public void Missing_lasts_one_scan_then_the_clock_decides()
    {
        using var lab = new Lab();
        lab.Scan(T0, "10.0.0.0/24", H("10.0.0.2", "00:00:00:00:00:02"));
        lab.Scan(T1, "10.0.0.0/24", H("10.0.0.1", "00:00:00:00:00:01"));
        lab.Scan(T2, "10.0.0.0/24", H("10.0.0.1", "00:00:00:00:00:01"));

        Assert.Equal(FreshnessStatus.Stale, lab.Freshness(T2, days: 7)[lab.Id("10.0.0.2")].Status);
        Assert.Equal(FreshnessStatus.Active, lab.Freshness(T2, days: 30)[lab.Id("10.0.0.2")].Status);
    }

    [Fact]
    public void Each_scan_records_the_address_and_mac_it_saw()
    {
        using var lab = new Lab();
        var run = lab.Scan(T0, "10.0.0.0/24", H("10.0.0.1", "00:00:00:00:00:01"));
        Assert.Equal(1, lab.T.Count("observation", $"scan_run_id = '{run}' AND attribute = 'ipv4' AND value = '10.0.0.1'"));
        Assert.Equal(1, lab.T.Count("observation", $"scan_run_id = '{run}' AND attribute = 'mac' AND value = '00:00:00:00:00:01'"));
    }

    [Fact]
    public void Scope_ranges_cover_what_the_target_named()
    {
        Assert.True(ScanTarget.TryGetRanges("10.0.0.0/8", out var big));
        Assert.True(ScanTarget.Covers(big, System.Net.IPAddress.Parse("10.200.1.1")));
        Assert.True(ScanTarget.TryGetRanges("10.0.0.1-10.0.0.5, 10.0.1.7", out var list));
        Assert.True(ScanTarget.Covers(list, System.Net.IPAddress.Parse("10.0.1.7")));
        Assert.False(ScanTarget.Covers(list, System.Net.IPAddress.Parse("10.0.0.6")));
        Assert.False(ScanTarget.TryGetRanges("-iL targets.txt", out _));
        Assert.False(ScanTarget.TryGetRanges(null, out _));
    }
}

public class ApprovedListTests
{
    private static Lab Setup()
    {
        var lab = new Lab();
        lab.Scan(Sighting.T0, "10.0.0.0/24",
            Sighting.Host(ip: "10.0.0.1", mac: "00:1c:14:00:00:01"),
            Sighting.Host(ip: "10.0.0.2", mac: "00:1c:14:00:00:02", fqdn: "ws-002.range.local"),
            Sighting.Host(ip: "10.0.0.3", mac: "00:1c:14:00:00:03"));
        return lab;
    }

    [Fact]
    public void Without_a_list_nothing_is_judged()
    {
        using var lab = Setup();
        Assert.All(ApprovedList.Evaluate(lab.Db, "LAB").Values, a => Assert.Equal(ApprovalState.NoList, a.State));
    }

    [Fact]
    public void Matches_on_mac_and_on_hostname_and_flags_the_rest()
    {
        using var lab = Setup();
        ApprovedList.Add(lab.Db, "LAB", [("mac", "00-1C-14-00-00-01", "router"), ("hostname", "WS-002", null)], ApprovedList.SourceCsv, "analyst");

        var a = ApprovedList.Evaluate(lab.Db, "LAB");
        Assert.Equal(ApprovalState.Approved, a[lab.Id("10.0.0.1")].State);
        Assert.Equal(ApprovalState.ApprovedByHostname, a[lab.Id("10.0.0.2")].State);
        Assert.Equal(ApprovalState.NotApproved, a[lab.Id("10.0.0.3")].State);
        Assert.Equal("NOT APPROVED", a[lab.Id("10.0.0.3")].Display);
    }

    [Fact]
    public void Approving_devices_uses_the_strongest_identifier_and_skips_randomized_macs()
    {
        using var lab = new Lab();
        lab.Scan(Sighting.T0, "10.0.0.0/24",
            Sighting.Host(ip: "10.0.0.1", mac: "00:1c:14:00:00:01", serial: "SN1"),
            Sighting.Host(ip: "10.0.0.2", mac: "da:a1:19:5e:77:40"),
            Sighting.Host(ip: "10.0.0.3", mac: "da:a1:19:5e:77:41", hostname: "phone-3"));

        var result = ApprovedList.ApproveDevices(lab.Db, "LAB", [lab.Id("10.0.0.1"), lab.Id("10.0.0.2"), lab.Id("10.0.0.3")], "analyst");

        Assert.Equal(2, result.Added);
        Assert.Single(result.Problems);
        var entries = ApprovedList.List(lab.Db, "LAB");
        Assert.Contains(entries, e => e.IdType == IdType.Serial && e.Value == "SN1" && e.AddedBy == "analyst");
        Assert.Contains(entries, e => e.IdType == IdType.Hostname && e.Value == "phone-3");
        Assert.DoesNotContain(entries, e => e.IdType == IdType.Mac);
    }

    [Fact]
    public void Every_addition_and_removal_is_logged()
    {
        using var lab = Setup();
        ApprovedList.Add(lab.Db, "LAB", [("mac", "00:1c:14:00:00:01", null)], ApprovedList.SourceApprovedHere, "a");
        var again = ApprovedList.Add(lab.Db, "LAB", [("mac", "00:1c:14:00:00:01", null)], ApprovedList.SourceApprovedHere, "a");
        Assert.Equal(1, again.AlreadyListed);

        var id = ApprovedList.List(lab.Db, "LAB").Single().Id;
        Assert.Equal(1, ApprovedList.Remove(lab.Db, "LAB", [id], "b"));
        Assert.Equal(1, lab.T.Count("baseline_log", "action = 'add' AND changed_by = 'a'"));
        Assert.Equal(1, lab.T.Count("baseline_log", "action = 'remove' AND changed_by = 'b'"));
    }

    [Fact]
    public void Csv_import_reads_a_header_and_refuses_ip_addresses()
    {
        using var lab = Setup();
        var path = Path.Combine(Path.GetTempPath(), $"approved-{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllText(path, "Type,Value,Label\r\nmac,00:1c:14:00:00:03,third\r\nipv4,10.0.0.1,nope\r\nserial,,blank\r\nmac,not-a-mac,bad\r\n");
            var result = ApprovedList.ImportCsv(lab.Db, "LAB", path, "analyst");
            Assert.Equal(1, result.Added);
            Assert.Equal(2, result.Problems.Count);
            Assert.Equal(ApprovalState.Approved, ApprovedList.Evaluate(lab.Db, "LAB")[lab.Id("10.0.0.3")].State);

            File.WriteAllText(path, "mac\r\n00:1c:14:00:00:03\r\n");
            Assert.Throws<InvalidDataException>(() => ApprovedList.ImportCsv(lab.Db, "LAB", path, "analyst"));
        }
        finally
        {
            File.Delete(path);
        }
    }
}

public class ScanComparisonTests
{
    [Fact]
    public void Reports_new_missing_and_changed_devices()
    {
        using var lab = new Lab();
        var before = lab.Scan(Sighting.T0, "10.0.0.0/24",
            Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01", openPorts: [22, 80], os: "Linux 4.x"),
            Sighting.Host(ip: "10.0.0.31", mac: "00:00:00:00:00:57"),
            Sighting.Host(ip: "10.0.0.12", mac: "00:00:00:00:00:12"),
            Sighting.Host(ip: "10.0.0.20", mac: "00:00:00:00:00:20"));
        var after = lab.Scan(Sighting.T0.AddDays(7), "10.0.0.0/24",
            Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01", openPorts: [22, 443], os: "Linux 5.x"),
            Sighting.Host(ip: "10.0.0.57", mac: "00:00:00:00:00:57"),
            Sighting.Host(ip: "10.0.0.24", mac: "b8:27:eb:11:22:33"),
            Sighting.Host(ip: "10.0.0.20", mac: "00:00:00:00:00:20"));

        var r = ScanComparer.Compare(lab.Db, before, after);

        Assert.Equal(1, r.Count(ChangeKind.New));
        Assert.Equal(1, r.Count(ChangeKind.Missing));
        Assert.Equal(2, r.Count(ChangeKind.Changed));
        Assert.Equal(1, r.Unchanged);
        var host1 = r.Changes.Single(c => c.Ip == "10.0.0.1");
        Assert.Contains("+443/tcp", host1.Detail);
        Assert.Contains("−80/tcp", host1.Detail);
        Assert.Contains("OS Linux 4.x → Linux 5.x", host1.Detail);
        Assert.Contains("IP 10.0.0.31 → 10.0.0.57 (same MAC", r.Changes.Single(c => c.Ip == "10.0.0.57").Detail);
        Assert.Equal("10.0.0.12", r.Changes.Single(c => c.Kind == ChangeKind.Missing).Ip);
    }

    [Fact]
    public void Devices_outside_the_later_scan_are_not_missing_and_order_does_not_matter()
    {
        using var lab = new Lab();
        var wide = lab.Scan(Sighting.T0, "10.0.0.0/24",
            Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01"),
            Sighting.Host(ip: "10.0.0.2", mac: "00:00:00:00:00:02"));
        var narrow = lab.Scan(Sighting.T0.AddDays(1), "10.0.0.1", Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01"));

        var r = ScanComparer.Compare(lab.Db, narrow, wide);   // arguments reversed on purpose
        Assert.Equal(wide, r.Baseline.Id);
        Assert.Empty(r.Changes);
        Assert.Equal(1, r.Unchanged);
    }

    [Fact]
    public void Ports_are_not_compared_when_a_scan_did_not_check_them()
    {
        using var lab = new Lab();
        var before = lab.Scan(Sighting.T0, "10.0.0.0/24", Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01", openPorts: [22]));
        var after = lab.Scan(Sighting.T0.AddDays(1), "10.0.0.0/24", Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01"));
        Assert.Equal(1, ScanComparer.Compare(lab.Db, before, after).Unchanged);
    }

    [Fact]
    public void Csv_output_neutralizes_formulas()
    {
        using var lab = new Lab();
        var before = lab.Scan(Sighting.T0, "10.0.0.0/24", Sighting.Host(ip: "10.0.0.1", mac: "00:00:00:00:00:01", hostname: "=cmd"));
        var after = lab.Scan(Sighting.T0.AddDays(1), "10.0.0.0/24", Sighting.Host(ip: "10.0.0.2", mac: "00:00:00:00:00:02"));
        var path = Path.Combine(Path.GetTempPath(), $"compare-{Guid.NewGuid():N}.csv");
        try
        {
            ScanComparer.WriteCsv(ScanComparer.Compare(lab.Db, before, after), path);
            var text = File.ReadAllText(path);
            Assert.StartsWith("change,ip_address", text);
            Assert.DoesNotContain(",=cmd", text);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

public class InventoryExportTests
{
    private static (Lab Lab, IReadOnlyList<InventoryRow> Rows) Setup()
    {
        var lab = new Lab();
        lab.Scan(Sighting.T0, "10.0.0.0/24",
            Sighting.Host(ip: "10.0.0.11", mac: "00:1c:14:2a:3b:4c", fqdn: "dc01.range.local", os: "Microsoft Windows Server 2019"),
            Sighting.Host(ip: "10.0.0.24", mac: "b8:27:eb:11:22:33", hostname: "<script>alert(1)</script>", os: "Linux 5.x"));
        new DeviceEditor(lab.Db).Save(lab.Id("10.0.0.11"), new Dictionary<string, string?>
        {
            [InventoryFields.AssetName] = "dc01-primary",
            [InventoryFields.Virtual] = "Yes",
            [InventoryFields.Building] = "B12",
            [InventoryFields.SystemOwner] = "J. Doe",
            [InventoryFields.Serial] = "SN-1",
        }, "analyst");
        ApprovedList.Add(lab.Db, "LAB", [("mac", "00:1c:14:2a:3b:4c", "dc01")], ApprovedList.SourceApprovedHere, "analyst");
        var rows = InventoryExports.Load(lab.Db, "LAB", new InventoryExportOptions(), Sighting.T0.AddDays(1));
        return (lab, rows);
    }

    private static ExportContext Ctx => new("LAB", "analyst", Sighting.T0.AddDays(1), "0.3.0");

    private static string Temp(string ext) => Path.Combine(Path.GetTempPath(), $"export-{Guid.NewGuid():N}{ext}");

    [Fact]
    public void FedRamp_workbook_has_the_25_columns_and_one_row_per_device()
    {
        var (lab, rows) = Setup();
        using var _ = lab;
        var path = Temp(".xlsx");
        try
        {
            InventoryExports.Export(lab.Db, InventoryFormat.FedRampWorkbook, rows, Ctx, new InventoryExportOptions(), path);
            using var wb = new XLWorkbook(path);
            var ws = wb.Worksheet("Inventory");
            Assert.Equal("Unique Asset Identifier", ws.Cell(1, 1).GetString());
            Assert.Equal("End-of-Life", ws.Cell(1, 25).GetString());
            Assert.Equal("dc01-primary", ws.Cell(2, 1).GetString());
            Assert.Equal("Yes", ws.Cell(2, 3).GetString());
            Assert.Equal("J. Doe", ws.Cell(2, 22).GetString());
            Assert.Equal(3, ws.LastRowUsed()!.RowNumber());
            Assert.Equal(1, lab.T.Count("export_log", "kind = 'fedramp_iiw' AND item_count = 2"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Emass_hardware_list_fills_the_template_columns()
    {
        var (lab, rows) = Setup();
        using var _ = lab;
        var path = Temp(".xlsx");
        try
        {
            InventoryExports.Export(lab.Db, InventoryFormat.EmassHardware, rows, Ctx, new InventoryExportOptions(), path);
            using var wb = new XLWorkbook(path);
            var ws = wb.Worksheets.First();
            Assert.Equal("HW Baseline", ws.Name);
            var col = ws.Row(1).CellsUsed().ToDictionary(c => c.GetString(), c => c.Address.ColumnNumber);
            Assert.Equal(21, col.Count);
            Assert.Equal("dc01-primary", ws.Cell(2, col["Asset Name"]).GetString());
            Assert.Equal("Virtual", ws.Cell(2, col["Serial Number"]).GetString());   // virtual assets, as the template's sample does
            Assert.Equal("Approved", ws.Cell(2, col["Approval Status"]).GetString());
            Assert.Equal("Not Approved", ws.Cell(3, col["Approval Status"]).GetString());
            Assert.Equal("N/A", ws.Cell(2, col["Public Facing FQDN"]).GetString());
            Assert.Equal(3, ws.Tables.First().RangeAddress.LastAddress.RowNumber);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Emass_software_list_has_one_row_per_operating_system()
    {
        var (lab, rows) = Setup();
        using var _ = lab;
        var path = Temp(".xlsx");
        try
        {
            InventoryExports.Export(lab.Db, InventoryFormat.EmassSoftware, rows, Ctx, new InventoryExportOptions(), path);
            using var wb = new XLWorkbook(path);
            var ws = wb.Worksheets.First();
            var col = ws.Row(1).CellsUsed().ToDictionary(c => c.GetString(), c => c.Address.ColumnNumber);
            Assert.Equal(34, col.Count);
            var names = new[] { ws.Cell(2, col["Software Name"]).GetString(), ws.Cell(3, col["Software Name"]).GetString() };
            Assert.Contains("Microsoft Windows Server 2019", names);
            Assert.Equal("Microsoft", ws.Cell(Array.IndexOf(names, "Microsoft Windows Server 2019") + 2, col["Software Vendor"]).GetString());
            Assert.Equal("2019", InventoryExports.OsVersion("Microsoft Windows Server 2019"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Html_report_escapes_device_text_and_shows_the_footer()
    {
        var (lab, rows) = Setup();
        using var _ = lab;
        var path = Temp(".html");
        try
        {
            InventoryExports.Export(lab.Db, InventoryFormat.HtmlReport, rows, Ctx, new InventoryExportOptions(), path);
            var html = File.ReadAllText(path);
            Assert.DoesNotContain("<script>alert(1)</script>", html);
            Assert.Contains("&lt;script&gt;", html);
            Assert.Contains("NOT APPROVED", html);
            Assert.Contains("Donker Cyber Works", html);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Filters_leave_out_what_was_not_asked_for()
    {
        var (lab, _) = Setup();
        using var __ = lab;
        Assert.Single(InventoryExports.Load(lab.Db, "LAB", new InventoryExportOptions(IncludeNotApproved: false), Sighting.T0.AddDays(1)));
        Assert.Empty(InventoryExports.Load(lab.Db, "LAB", new InventoryExportOptions(Boundary: "nope"), Sighting.T0.AddDays(1)));
        Assert.Empty(InventoryExports.Load(lab.Db, "LAB", new InventoryExportOptions(IncludeActive: false, IncludeStale: false), Sighting.T0.AddDays(1)));
    }
}
