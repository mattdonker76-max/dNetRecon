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
public sealed class DeviceRow(DeviceSummary d)
{
    public DeviceSummary Summary => d;
    public string DeviceId => d.DeviceId;
    public string Ip => d.BestPrimaryIp ?? "";
    public long IpSortKey => d.IpSortKey;

    /// <summary>The owner's asset name when one is set, otherwise the hostname.</summary>
    public string Name => d.AssetName is { } asset ? asset + Fmt.Edited : d.BestHostname ?? d.BestFqdn ?? "";
    public string Mac => d.BestMac ?? "";
    public string Vendor => Fmt.Mark(d.Vendor ?? "", d.IsEdited(InventoryFields.Manufacturer));
    public string Role => Fmt.Mark(Fmt.Title(d.DeviceRole), d.IsEdited(InventoryFields.Role));
    public bool HasEdits => d.HasEdits;
    public string Status => d.Status;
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
        || Vendor.Contains(search, StringComparison.OrdinalIgnoreCase);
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
    public DeviceDetailView(DeviceDetail detail)
    {
        var d = detail.Device;
        Title = d.AssetName ?? d.BestHostname ?? d.BestFqdn ?? d.BestPrimaryIp ?? "Unnamed device";
        Subtitle = string.Join("  ·  ", new[] { d.BestHostname, d.BestPrimaryIp, d.BestFqdn }
            .Where(s => !string.IsNullOrEmpty(s) && s != Title).Distinct());

        Facts =
        [
            new("Status", Fmt.Title(d.Status)),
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
