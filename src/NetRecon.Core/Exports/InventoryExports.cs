using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using ClosedXML.Excel;
using NetRecon.Core.Data;
using NetRecon.Core.Inventory;
using NetRecon.Core.Model;
using Serilog;

namespace NetRecon.Core.Exports;

public enum InventoryFormat
{
    FedRampWorkbook,
    EmassHardware,
    EmassSoftware,
    HtmlReport,
}

/// <summary>Which devices an inventory export includes.</summary>
public sealed record InventoryExportOptions(
    bool IncludeActive = true,
    bool IncludeStale = true,
    bool IncludeMissing = false,
    bool IncludeNotApproved = true,
    string? Boundary = null,
    int WindowDays = FreshnessCalculator.DefaultWindowDays)
{
    public string Describe() => string.Join("; ", new[]
    {
        IncludeActive ? "active and new" : null,
        IncludeStale ? "stale" : null,
        IncludeMissing ? "missing" : null,
        IncludeNotApproved ? null : "approved only",
        string.IsNullOrWhiteSpace(Boundary) ? null : $"boundary \"{Boundary.Trim()}\"",
        $"{WindowDays}-day window",
    }.Where(s => s is not null));
}

/// <summary>Everything an export knows about one device.</summary>
public sealed record InventoryRow(
    DeviceSummary Device,
    IReadOnlyDictionary<string, string> Manual,
    FreshnessInfo Freshness,
    ApprovalInfo Approval,
    string? Netbios,
    string? Serial,
    string? AssetTag)
{
    public string? M(string key) => Manual.GetValueOrDefault(key);

    public string AssetName => M(InventoryFields.AssetName) ?? Device.BestHostname ?? Device.BestFqdn ?? Device.BestPrimaryIp ?? Device.DeviceId;

    public bool IsVirtual => Device.IsVirtual;

    public bool IsPublic => M(InventoryFields.PublicFacing) == "Yes";

    public string Location => string.Join(", ", new[]
    {
        M(InventoryFields.PostCampStation), M(InventoryFields.Building),
        M(InventoryFields.Room) is { } room ? "Room " + room : null,
        M(InventoryFields.Rack) is { } rack ? "Rack " + rack : null,
        M(InventoryFields.Location),
    }.Where(s => !string.IsNullOrWhiteSpace(s)));

    /// <summary>"In latest scan": seen in the most recent scan that covered this device.</summary>
    public bool InLatestScan => Freshness.Status is FreshnessStatus.New
                                || (Freshness.Status is FreshnessStatus.Active or FreshnessStatus.Stale
                                    && Freshness.LatestCoveringScan is not null && Device.LastSeen >= Freshness.LatestCoveringScan);
}

/// <summary>Who made an export and from what, for headers, footers and export_log.</summary>
public sealed record ExportContext(string Network, string? Operator, DateTimeOffset GeneratedAt, string ProductVersion);

/// <summary>The written file.</summary>
public sealed record InventoryExportResult(string Path, int DeviceCount, string Sha256)
{
    public string Describe() => $"Exported {DeviceCount} device{(DeviceCount == 1 ? "" : "s")} to {System.IO.Path.GetFileName(Path)}.";
}

/// <summary>
/// Inventory exports: the FedRAMP Integrated Inventory Workbook, the eMASS
/// hardware and software lists, and a printable HTML report. Column mapping
/// is documented in docs/inventory-requirements.md.
/// </summary>
/// <remarks>
/// Spreadsheet cells are written as text values, never formulas, so a
/// hostile hostname cannot become a formula. Every export goes to export_log
/// with its filter and SHA-256.
/// </remarks>
public static class InventoryExports
{
    public static string Kind(InventoryFormat f) => f switch
    {
        InventoryFormat.FedRampWorkbook => "fedramp_iiw",
        InventoryFormat.EmassHardware => "emass_hardware",
        InventoryFormat.EmassSoftware => "emass_software",
        _ => "html_report",
    };

    public static string Extension(InventoryFormat f) => f == InventoryFormat.HtmlReport ? ".html" : ".xlsx";

    public static IReadOnlyList<InventoryRow> Load(Database db, string network, InventoryExportOptions options, DateTimeOffset now)
    {
        var devices = DeviceQueries.List(db, network);
        var freshness = FreshnessCalculator.Compute(db, network, devices, TimeSpan.FromDays(options.WindowDays), now);
        var approval = ApprovedList.Evaluate(db, network);

        var rows = new List<InventoryRow>();
        foreach (var d in devices)
        {
            if (d.Status is DeviceStatus.Retired or DeviceStatus.Decommissioned)
                continue;
            var f = freshness[d.DeviceId];
            var a = approval.GetValueOrDefault(d.DeviceId) ?? new ApprovalInfo(ApprovalState.NoList, null, null, null);
            var include = f.Status switch
            {
                FreshnessStatus.New or FreshnessStatus.Active => options.IncludeActive,
                FreshnessStatus.Stale => options.IncludeStale,
                _ => options.IncludeMissing,
            };
            if (!include || (!options.IncludeNotApproved && a.State == ApprovalState.NotApproved))
                continue;

            var manual = DeviceEditor.Current(db, d.DeviceId).ToDictionary(kv => kv.Key, kv => kv.Value.Value);
            if (!string.IsNullOrWhiteSpace(options.Boundary)
                && !string.Equals(manual.GetValueOrDefault(InventoryFields.SystemBoundary), options.Boundary.Trim(), StringComparison.OrdinalIgnoreCase))
                continue;

            rows.Add(new InventoryRow(d, manual, f, a,
                Identifier(db, d.DeviceId, IdType.Netbios),
                manual.GetValueOrDefault(InventoryFields.Serial) ?? Identifier(db, d.DeviceId, IdType.Serial),
                manual.GetValueOrDefault(InventoryFields.AssetTag) ?? Identifier(db, d.DeviceId, IdType.AssetTag)));
        }
        return rows;
    }

    public static InventoryExportResult Export(Database db, InventoryFormat format, IReadOnlyList<InventoryRow> rows, ExportContext context,
        InventoryExportOptions options, string path)
    {
        switch (format)
        {
            case InventoryFormat.FedRampWorkbook: WriteFedRamp(rows, context, path); break;
            case InventoryFormat.EmassHardware: WriteEmassHardware(rows, path); break;
            case InventoryFormat.EmassSoftware: WriteEmassSoftware(rows, context, path); break;
            default: WriteHtmlReport(db, rows, context, options, path); break;
        }

        string sha;
        using (var stream = File.OpenRead(path))
            sha = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();

        db.Execute("""
            INSERT INTO export_log (export_id, kind, network, exported_by, exported_at, file_path, item_count, sha256, filter)
            VALUES ($id, $kind, $net, $by, $at, $path, $count, $sha, $filter)
            """, null, ("$id", Database.NewId()), ("$kind", Kind(format)), ("$net", context.Network), ("$by", context.Operator),
            ("$at", Database.Timestamp(context.GeneratedAt)), ("$path", System.IO.Path.GetFullPath(path)), ("$count", rows.Count),
            ("$sha", sha), ("$filter", options.Describe()));

        Log.Information("Exported {Format} for {Network}: {Count} devices to {Path}", format, context.Network, rows.Count, path);
        return new InventoryExportResult(path, rows.Count, sha);
    }

    // ----- FedRAMP Integrated Inventory Workbook (SSP Appendix M) -----

    public static readonly IReadOnlyList<string> FedRampColumns =
    [
        "Unique Asset Identifier", "IPv4 or IPv6 Address", "Virtual", "Public", "DNS Name or URL", "NetBIOS Name",
        "MAC Address", "Authenticated Scan", "Baseline Configuration Name", "OS Name and Version", "Location",
        "Asset Type", "Hardware Make/Model", "In Latest Scan", "Software/Database Vendor",
        "Software/Database Name & Version", "Patch Level", "Diagram Label", "Comments", "Serial #/Asset Tag#",
        "VLAN/Network ID", "System Administrator/Owner", "Application Administrator/Owner", "Function", "End-of-Life",
    ];

    private static void WriteFedRamp(IReadOnlyList<InventoryRow> rows, ExportContext context, string path)
    {
        using var wb = new XLWorkbook();
        var ws = wb.Worksheets.Add("Inventory");
        for (var c = 0; c < FedRampColumns.Count; c++)
            ws.Cell(1, c + 1).Value = FedRampColumns[c];

        var r = 2;
        foreach (var row in rows)
        {
            var d = row.Device;
            string?[] values =
            [
                row.AssetName, d.BestPrimaryIp, YesNo(row.IsVirtual), YesNo(row.IsPublic), d.BestFqdn,
                row.M(InventoryFields.Netbios) ?? row.Netbios, d.BestMac, row.M(InventoryFields.AuthenticatedScan),
                row.M(InventoryFields.BaselineConfig), d.BestOs, row.Location, Title(d.DeviceRole),
                Join(" ", d.Vendor, d.Model), YesNo(row.InLatestScan), null, null,
                row.M(InventoryFields.PatchLevel), row.M(InventoryFields.DiagramLabel), row.M(InventoryFields.Notes),
                Join(" / ", row.Serial, row.AssetTag), row.M(InventoryFields.Vlan), row.M(InventoryFields.SystemOwner),
                row.M(InventoryFields.ApplicationOwner), row.M(InventoryFields.Function), row.M(InventoryFields.EndOfLife),
            ];
            for (var c = 0; c < values.Length; c++)
                ws.Cell(r, c + 1).SetValue(values[c] ?? "");
            r++;
        }

        var table = ws.Range(1, 1, Math.Max(2, r - 1), FedRampColumns.Count).CreateTable("Inventory");
        table.Theme = XLTableTheme.TableStyleLight9;
        ws.Columns().AdjustToContents(1, Math.Min(r, 200), 8, 60);
        ws.SheetView.FreezeRows(1);
        wb.Properties.Author = "dNetRecon";
        wb.Properties.Title = $"Integrated Inventory Workbook - {context.Network}";
        wb.Properties.Comments = $"Generated {context.GeneratedAt.ToLocalTime():yyyy-MM-dd HH:mm} by dNetRecon {context.ProductVersion}";
        wb.SaveAs(path);
    }

    // ----- eMASS hardware list (the template in docs/templates/emass) -----

    private static void WriteEmassHardware(IReadOnlyList<InventoryRow> rows, string path)
    {
        using var wb = OpenTemplate("NetRecon.Core.Templates.emass-hardware.xlsx");
        var ws = wb.Worksheets.First();
        var columns = HeaderMap(ws);

        var r = 2;
        foreach (var row in rows)
        {
            var d = row.Device;
            var v = row.IsVirtual;
            var pub = row.IsPublic;
            Set(ws, columns, r, "#", d.DeviceId);
            Set(ws, columns, r, "Component Type", row.M(InventoryFields.Function) ?? Title(d.DeviceRole));
            Set(ws, columns, r, "Asset Name", row.AssetName);
            Set(ws, columns, r, "Nickname", row.M(InventoryFields.Nickname) ?? d.BestHostname);
            Set(ws, columns, r, "MAC Address", d.BestMac);
            Set(ws, columns, r, "Asset IP Address", d.BestPrimaryIp);
            Set(ws, columns, r, "Public Facing", YesNo(pub));
            Set(ws, columns, r, "Public Facing FQDN", pub ? d.BestFqdn : "N/A");
            Set(ws, columns, r, "Public Facing IP Address", pub ? d.BestPrimaryIp : "N/A");
            Set(ws, columns, r, "Public Facing URL(s)", pub ? row.M(InventoryFields.PublicUrls) : "N/A");
            Set(ws, columns, r, "Virtual Asset?", YesNo(v));
            Set(ws, columns, r, "Manufacturer", v ? "Virtual" : d.Vendor);
            Set(ws, columns, r, "Model Number", v ? "Virtual" : d.Model);
            Set(ws, columns, r, "Serial Number", v ? "Virtual" : row.Serial);
            Set(ws, columns, r, "Line Item Number", row.M(InventoryFields.LineItemNumber));
            Set(ws, columns, r, "National Stock Number", row.M(InventoryFields.NationalStockNumber));
            Set(ws, columns, r, "OS/iOS/FW Version", d.BestOs ?? row.M(InventoryFields.Firmware));
            Set(ws, columns, r, "Memory Size / Type", row.M(InventoryFields.Memory));
            Set(ws, columns, r, "Location (P/C/S & Building)", row.Location);
            Set(ws, columns, r, "Approval Status", row.Approval.State switch
            {
                ApprovalState.Approved or ApprovalState.ApprovedByHostname => "Approved",
                ApprovalState.NotApproved => "Not Approved",
                _ => "",
            });
            Set(ws, columns, r, "Critical Information System Asset?", row.M(InventoryFields.CriticalAsset));
            r++;
        }
        FitTable(ws, columns.Count, r - 1);
        wb.SaveAs(path);
    }

    // ----- eMASS software list: one row per operating system found -----

    private static void WriteEmassSoftware(IReadOnlyList<InventoryRow> rows, ExportContext context, string path)
    {
        using var wb = OpenTemplate("NetRecon.Core.Templates.emass-software.xlsx");
        var ws = wb.Worksheets.First();
        var columns = HeaderMap(ws);

        var systems = rows
            .Where(x => !string.IsNullOrWhiteSpace(x.Device.BestOs))
            .GroupBy(x => x.Device.BestOs!, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase);

        var r = 2;
        foreach (var g in systems)
        {
            var boundaries = g.Select(x => x.M(InventoryFields.SystemBoundary)).Where(b => b is not null).Distinct().ToList();
            Set(ws, columns, r, "#", Guid.NewGuid().ToString());
            Set(ws, columns, r, "Software Type", "Operating System");
            Set(ws, columns, r, "Software Vendor", OsVendor(g.Key));
            Set(ws, columns, r, "Software Name", g.Key);
            Set(ws, columns, r, "Version", OsVersion(g.Key));
            Set(ws, columns, r, "Parent System", boundaries.Count == 1 ? boundaries[0] : null);
            Set(ws, columns, r, "Network", context.Network);
            Set(ws, columns, r, "Purpose", $"Operating system on {g.Count()} device{(g.Count() == 1 ? "" : "s")}");
            r++;
        }
        FitTable(ws, columns.Count, r - 1);
        wb.SaveAs(path);
    }

    // ----- HTML report (prints to PDF from any browser) -----

    private static void WriteHtmlReport(Database db, IReadOnlyList<InventoryRow> rows, ExportContext context,
        InventoryExportOptions options, string path)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var count = (FreshnessStatus s) => rows.Count(x => x.Freshness.Status == s);
        var notApproved = rows.Where(x => x.Approval.State == ApprovalState.NotApproved).ToList();
        var missing = rows.Where(x => x.Freshness.Status == FreshnessStatus.Missing).ToList();
        var hasList = rows.Any(x => x.Approval.State != ApprovalState.NoList);

        var latest = db.Scalar("""
            SELECT started_at || '|' || COALESCE(raw_artifact_sha256, '') FROM scan_run
            WHERE network = $net AND source_type <> 'manual' ORDER BY started_at DESC LIMIT 1
            """, null, ("$net", context.Network)) as string;
        var latestParts = latest?.Split('|');
        var latestText = latestParts is null ? "no scans" :
            $"latest scan {Database.ParseTimestamp(latestParts[0]).ToLocalTime():yyyy-MM-dd HH:mm}" +
            (latestParts[1].Length >= 8 ? $", evidence SHA-256 {latestParts[1][..4]}…{latestParts[1][^4..]}" : "");

        var notApprovedText = hasList ? notApproved.Count.ToString(CultureInfo.InvariantCulture) : "-";
        var sb = new StringBuilder();
        sb.Append($$"""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8">
            <title>Inventory report - {{H(context.Network)}}</title>
            <style>
            body{font-family:'Segoe UI',system-ui,sans-serif;color:#222;margin:32px 40px;font-size:13px}
            h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px}
            .sub{color:#555;margin-bottom:18px}
            .cards{display:flex;gap:10px;flex-wrap:wrap}
            .card{border:1px solid #ccc;padding:8px 14px;min-width:90px;text-align:center}
            .card b{display:block;font-size:22px}.card span{font-size:11px;color:#555}
            table{border-collapse:collapse;width:100%;font-size:12px}
            th{text-align:left;border-bottom:2px solid #0A0A0A;padding:5px 6px;font-size:11px}
            td{border-bottom:1px solid #ddd;padding:4px 6px;vertical-align:top}
            td.mono{font-family:Consolas,monospace}
            .na{color:#B00020;font-weight:600}
            footer{border-top:2px solid #0A0A0A;margin-top:28px;padding-top:10px;display:flex;gap:14px;align-items:center;font-size:12px;color:#555}
            footer .brand{color:#0A0A0A}footer .brand b{font-weight:600}
            a{color:#003594}
            @media print{body{margin:12mm}a{color:#222;text-decoration:none}thead{display:table-header-group}tr{break-inside:avoid} }
            </style></head><body>
            <h1>Inventory report: {{H(context.Network)}}</h1>
            <div class="sub">{{rows.Count}} devices ({{H(options.Describe())}}). Generated {{context.GeneratedAt.ToLocalTime():yyyy-MM-dd HH:mm}} by {{H(context.Operator)}}.</div>
            <div class="cards">
            <div class="card"><b>{{count(FreshnessStatus.New)}}</b><span>NEW</span></div>
            <div class="card"><b>{{count(FreshnessStatus.Active)}}</b><span>ACTIVE</span></div>
            <div class="card"><b>{{count(FreshnessStatus.Stale)}}</b><span>STALE</span></div>
            <div class="card"><b>{{count(FreshnessStatus.Missing)}}</b><span>MISSING</span></div>
            <div class="card"><b>{{notApprovedText}}</b><span>NOT APPROVED</span></div>
            </div>
            """);

        if (hasList)
        {
            sb.Append("<h2>Not approved</h2>");
            sb.Append(notApproved.Count == 0 ? "<p>Every device in this report matches the approved device list.</p>" : DeviceTable(notApproved, H));
        }
        else
        {
            sb.Append("<h2>Not approved</h2><p>No approved device list has been set up for this network, so devices were not checked against one.</p>");
        }

        if (missing.Count > 0)
            sb.Append("<h2>Missing since the previous scan</h2>").Append(DeviceTable(missing, H));

        sb.Append("<h2>All devices</h2>").Append(DeviceTable(rows, H));
        sb.Append($"""
            <footer>
            <svg width="44" height="22" viewBox="560 596 210 104" role="img" aria-label="Donker Cyber Works eye"><path d="M575 648 C605 597 725 597 755 648 C725 699 605 699 575 648 Z" fill="#0A0A0A"></path><circle cx="665" cy="648" r="30" fill="#FFFFFF"></circle></svg>
            <div style="flex-grow:1"><div class="brand"><b>dNetRecon</b> {H(context.ProductVersion)} by Donker Cyber Works · <a href="https://donkercw.com">donkercw.com</a></div>
            <div>Generated {context.GeneratedAt.ToLocalTime():yyyy-MM-dd HH:mm} by {H(context.Operator)} · Network {H(context.Network)} · {H(latestText)}</div></div>
            </footer></body></html>
            """);
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
    }

    private static string DeviceTable(IEnumerable<InventoryRow> rows, Func<string?, string> h)
    {
        var sb = new StringBuilder("<table><thead><tr><th>IP ADDRESS</th><th>NAME</th><th>MAC</th><th>MANUFACTURER</th><th>ROLE</th><th>OS</th><th>STATUS</th><th>APPROVED</th><th>LAST SEEN</th></tr></thead><tbody>");
        foreach (var x in rows.OrderBy(x => x.Device.IpSortKey))
        {
            var d = x.Device;
            sb.Append("<tr>")
              .Append($"<td>{h(d.BestPrimaryIp)}</td><td>{h(x.AssetName == d.BestPrimaryIp ? "" : x.AssetName)}</td>")
              .Append($"<td class=\"mono\">{h(d.BestMac)}</td><td>{h(d.Vendor)}</td><td>{h(Title(d.DeviceRole))}</td><td>{h(d.BestOs)}</td>")
              .Append($"<td>{h(x.Freshness.Label)}</td>")
              .Append(x.Approval.State == ApprovalState.NotApproved ? "<td class=\"na\">NOT APPROVED</td>" : $"<td>{h(x.Approval.Display)}</td>")
              .Append($"<td>{(d.LastSeen is { } ls ? ls.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "")}</td>")
              .Append("</tr>");
        }
        return sb.Append("</tbody></table>").ToString();
    }

    // ----- Helpers -----

    private static XLWorkbook OpenTemplate(string resource)
    {
        var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource)
                     ?? throw new InvalidOperationException($"The template {resource} is missing from this build.");
        var copy = new MemoryStream();
        stream.CopyTo(copy);
        stream.Dispose();
        copy.Position = 0;
        return new XLWorkbook(copy);
    }

    private static Dictionary<string, int> HeaderMap(IXLWorksheet ws)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var cell in ws.Row(1).CellsUsed())
            map[cell.GetString().Trim()] = cell.Address.ColumnNumber;
        return map;
    }

    private static void Set(IXLWorksheet ws, Dictionary<string, int> columns, int row, string header, string? value)
    {
        if (columns.TryGetValue(header, out var col))
            ws.Cell(row, col).SetValue(value ?? "");
    }

    /// <summary>Stretches the template's Excel table over the rows written (at least one data row).</summary>
    private static void FitTable(IXLWorksheet ws, int columnCount, int lastRow)
    {
        var table = ws.Tables.FirstOrDefault();
        var lastCol = Math.Max(columnCount, table?.RangeAddress.LastAddress.ColumnNumber ?? columnCount);
        table?.Resize(ws.Range(1, 1, Math.Max(2, lastRow), lastCol));
        ws.Columns(1, lastCol).AdjustToContents(1, Math.Min(Math.Max(2, lastRow), 200), 8, 60);
    }

    private static string YesNo(bool value) => value ? "Yes" : "No";

    private static string Title(string role) => role.Length == 0 ? role : char.ToUpperInvariant(role[0]) + role[1..];

    private static string? Join(string sep, params string?[] parts)
    {
        var p = parts.Where(s => !string.IsNullOrWhiteSpace(s)).ToList();
        return p.Count == 0 ? null : string.Join(sep, p);
    }

    private static string? Identifier(Database db, string deviceId, string type) =>
        db.Scalar("SELECT value FROM identifier WHERE device_id = $id AND id_type = $t ORDER BY last_seen DESC LIMIT 1",
            null, ("$id", deviceId), ("$t", type)) as string;

    private static readonly (string Prefix, string Vendor)[] OsVendors =
    [
        ("Microsoft", "Microsoft"), ("Windows", "Microsoft"), ("Cisco", "Cisco"), ("Apple", "Apple"), ("macOS", "Apple"),
        ("iOS", "Apple"), ("Red Hat", "Red Hat"), ("RHEL", "Red Hat"), ("Ubuntu", "Canonical"), ("VMware", "VMware"),
        ("Juniper", "Juniper Networks"), ("Junos", "Juniper Networks"), ("HP", "HP"), ("Fortinet", "Fortinet"),
        ("FortiOS", "Fortinet"), ("Palo Alto", "Palo Alto Networks"), ("PAN-OS", "Palo Alto Networks"),
        ("Rocky", "Rocky Enterprise Software Foundation"), ("Debian", "Debian"), ("FreeBSD", "FreeBSD"), ("Android", "Google"),
    ];

    internal static string? OsVendor(string os) =>
        OsVendors.FirstOrDefault(v => os.StartsWith(v.Prefix, StringComparison.OrdinalIgnoreCase)).Vendor;

    /// <summary>The last token that starts with a digit, e.g. "2019" or "15.9".</summary>
    internal static string? OsVersion(string os) =>
        os.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault(t => t.Length > 0 && char.IsDigit(t[0]));
}
