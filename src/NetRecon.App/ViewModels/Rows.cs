using System.Globalization;
using NetRecon.Core.Data;
using NetRecon.Core.Inventory;

namespace NetRecon.App.ViewModels;

/// <summary>Display formatting shared by the rows.</summary>
internal static class Fmt
{
    public static string When(DateTimeOffset? value) =>
        value is { } v ? v.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture) : "";

    public static string Title(string value) =>
        value.Length == 0 ? value : char.ToUpperInvariant(value[0]) + value[1..];

    public static string Dash(string? value) => string.IsNullOrWhiteSpace(value) ? "-" : value;

    /// <summary>The marker shown beside a value an analyst set by hand.</summary>
    public const string Edited = " ✎";

    public static string Mark(string value, bool edited) => edited && value.Length > 0 ? value + Edited : value;
}

/// <summary>One row of the device grid.</summary>
public sealed class DeviceRow(DeviceSummary d, FreshnessInfo? freshness = null, ApprovalInfo? approval = null)
{
    public DeviceSummary Summary => d;
    public FreshnessInfo? Freshness => freshness;
    public ApprovalInfo Approval => approval ?? new ApprovalInfo(ApprovalState.NoList, null, null, null);

    /// <summary>new / active / stale / missing.</summary>
    public string Status => freshness?.Label ?? d.Status;
    public int StatusSort => freshness?.Status switch
    {
        FreshnessStatus.New => 0,
        FreshnessStatus.Missing => 1,
        FreshnessStatus.Stale => 2,
        _ => 3,
    };

    public string Approved => Approval.Display;
    public bool IsNotApproved => Approval.State == ApprovalState.NotApproved;

    /// <summary>The /24 the device's address sits in, for grouping.</summary>
    public string Subnet => System.Net.IPAddress.TryParse(d.BestPrimaryIp, out var ip)
                            && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
        ? Core.Model.Ipv4Network.FromAddress(ip, 24).ToString()
        : "No IPv4 address";
    public string DeviceId => d.DeviceId;
    public string Ip => d.BestPrimaryIp ?? "";
    public long IpSortKey => d.IpSortKey;

    /// <summary>The owner's asset name when one is set, otherwise the hostname.</summary>
    public string Name => d.AssetName is { } asset ? asset + Fmt.Edited : d.BestHostname ?? d.BestFqdn ?? "";
    public string Mac => d.BestMac ?? "";
    public string Vendor => Fmt.Mark(d.Vendor ?? "", d.IsEdited(InventoryFields.Manufacturer));
    public string Role => Fmt.Mark(Fmt.Title(d.DeviceRole), d.IsEdited(InventoryFields.Role));
    public bool HasEdits => d.HasEdits;
    public int OpenPorts => d.OpenPortCount;
    public string FirstSeen => Fmt.When(d.FirstSeen);
    public DateTimeOffset FirstSeenSort => d.FirstSeen ?? DateTimeOffset.MinValue;
    public string LastSeen => Fmt.When(d.LastSeen);
    public DateTimeOffset LastSeenSort => d.LastSeen ?? DateTimeOffset.MinValue;
    public bool IsVirtual => d.IsVirtual;

    public bool Matches(string search) =>
        Ip.Contains(search, StringComparison.OrdinalIgnoreCase)
        || Name.Contains(search, StringComparison.OrdinalIgnoreCase)
        || (d.BestFqdn ?? "").Contains(search, StringComparison.OrdinalIgnoreCase)
        || (d.BestHostname ?? "").Contains(search, StringComparison.OrdinalIgnoreCase)
        || Mac.Contains(search, StringComparison.OrdinalIgnoreCase)
        || Mac.Replace(":", "").Contains(search.Replace(":", "").Replace("-", ""), StringComparison.OrdinalIgnoreCase)
        || Vendor.Contains(search, StringComparison.OrdinalIgnoreCase)
        || Status.Equals(search, StringComparison.OrdinalIgnoreCase)
        || (IsNotApproved && "not approved".Contains(search, StringComparison.OrdinalIgnoreCase));
}

public sealed record Fact(string Label, string Value);

public sealed record PortItem(string Port, string State, string Service, string Detail, string Source);

public sealed record IdentifierItem(string Type, string Value, string Source, int Confidence, string FirstSeen, string LastSeen);

public sealed record ObservationItem(string When, string Attribute, string Value, string Source);

public sealed record DecisionItem(string When, string Action, string MatchedOn, string Rationale);

public sealed record InventoryItem(string Group, string Label, string Value, string SetBy);

public sealed record HistoryItem(string When, string Source, string Tool, string Scope, string Operator);

/// <summary>Everything the detail pane shows for the selected device.</summary>
public sealed class DeviceDetailView
{
    public DeviceDetailView(DeviceDetail detail, FreshnessInfo? freshness = null, ApprovalInfo? approval = null)
    {
        var d = detail.Device;
        var a = approval ?? new ApprovalInfo(ApprovalState.NoList, null, null, null);
        IsNotApproved = a.State == ApprovalState.NotApproved;
        ApprovalText = a.State switch
        {
            ApprovalState.Approved => $"Approved (matched on {a.MatchedOn} {a.MatchedValue})",
            ApprovalState.ApprovedByHostname => $"Approved by hostname ({a.MatchedValue})",
            ApprovalState.NotApproved => "Not on the approved device list",
            _ => "No approved list yet",
        };
        FreshnessText = freshness?.Status switch
        {
            FreshnessStatus.New => "New (first seen in the latest scan)",
            FreshnessStatus.Missing => "Missing (not in the latest scan)",
            FreshnessStatus.Stale => "Stale (not seen within the window)",
            FreshnessStatus.Active => "Active",
            _ => Fmt.Title(d.Status),
        };
        SeenText = freshness is null ? "" : $"{freshness.ScansSeen} of {freshness.ScansCovering} scans that covered it";
        Title = d.AssetName ?? d.BestHostname ?? d.BestFqdn ?? d.BestPrimaryIp ?? "Unnamed device";
        Subtitle = string.Join("  ·  ", new[] { d.BestHostname, d.BestPrimaryIp, d.BestFqdn }
            .Where(s => !string.IsNullOrEmpty(s) && s != Title).Distinct());

        Facts =
        [
            new("Role", Fmt.Mark(Fmt.Title(d.DeviceRole), d.IsEdited(InventoryFields.Role))
                        + (d.IsVirtual ? " (virtual" + (d.IsEdited(InventoryFields.Virtual) ? Fmt.Edited : "") + ")" : "")),
            new("MAC", Fmt.Dash(d.BestMac)),
            new("Vendor", Fmt.Mark(Fmt.Dash(d.Vendor), d.IsEdited(InventoryFields.Manufacturer))),
            new("Model", Fmt.Mark(Fmt.Dash(d.Model), d.IsEdited(InventoryFields.Model))),
            new("First seen", Fmt.When(d.FirstSeen)),
            new("Last seen", Fmt.When(d.LastSeen)),
            new("Network", d.Network),
        ];

        // Long values get a full-width row of their own.
        WideFacts =
        [
            new("Status", FreshnessText),
            new("Approved", ApprovalText),
            new("Seen in", SeenText),
            new("OS", Fmt.Mark(Fmt.Dash(d.BestOs), d.IsEdited(InventoryFields.Os))),
            new("Device ID", d.DeviceId),
        ];

        Ports = detail.Ports
            .Select(p => new PortItem($"{p.Port}/{p.Protocol}", p.State, p.ServiceName ?? "",
                string.Join(' ', new[] { p.Product, p.Version }.Where(s => !string.IsNullOrEmpty(s))), p.Source))
            .ToList();

        Identifiers = detail.Identifiers
            .Select(i => new IdentifierItem(i.IdType, i.Value, i.SourceType, i.Confidence, Fmt.When(i.FirstSeen), Fmt.When(i.LastSeen)))
            .ToList();

        Observations = detail.Observations
            .Select(o => new ObservationItem(Fmt.When(o.ObservedAt), o.Attribute, o.Value ?? "", o.Source))
            .ToList();

        Decisions = detail.Decisions
            .Select(m => new DecisionItem(Fmt.When(m.DecidedAt), m.Action, m.MatchedOn ?? "", m.Rationale ?? ""))
            .ToList();

        History = detail.ScanHistory
            .Select(s => new HistoryItem(Fmt.When(s.StartedAt), s.SourceType, s.ToolVersion ?? "", s.TargetScope ?? "", s.Operator ?? ""))
            .ToList();

        PortsHeader = $"Ports ({Ports.Count(p => p.State == "open")})";

        Inventory = InventoryFields.All
            .Where(f => detail.Manual.ContainsKey(f.Key))
            .Select(f => detail.Manual[f.Key] is var m
                ? new InventoryItem(f.Group, f.Label, m.Value, $"{m.SetBy ?? "unknown"}, {Fmt.When(m.SetAt)}")
                : null!)
            .ToList();
        InventoryHeader = $"Inventory ({Inventory.Count})";
    }

    public string Title { get; }
    public bool IsNotApproved { get; }
    public string ApprovalText { get; }
    public string FreshnessText { get; }
    public string SeenText { get; }
    public string Subtitle { get; }
    public IReadOnlyList<Fact> Facts { get; }
    public IReadOnlyList<Fact> WideFacts { get; }
    public IReadOnlyList<PortItem> Ports { get; }
    public string PortsHeader { get; }
    public IReadOnlyList<IdentifierItem> Identifiers { get; }
    public IReadOnlyList<ObservationItem> Observations { get; }
    public IReadOnlyList<DecisionItem> Decisions { get; }
    public IReadOnlyList<HistoryItem> History { get; }
    public IReadOnlyList<InventoryItem> Inventory { get; }
    public string InventoryHeader { get; }
    public bool HasInventory => Inventory.Count > 0;
}
