using System.Globalization;
using NetRecon.Core.Model;

namespace NetRecon.Core.Inventory;

public enum FieldKind
{
    Text,
    MultiLine,
    YesNo,
    Date,
    Number,
    Choice,
}

/// <summary>
/// One field an analyst can set by hand. The key is the observation
/// attribute the value is stored under (source_type "manual").
/// </summary>
public sealed record InventoryField(
    string Key,
    string Label,
    string Group,
    FieldKind Kind = FieldKind.Text,
    IReadOnlyList<string>? Choices = null,
    string? Hint = null)
{
    public const int MaxLength = 2000;

    /// <summary>Canonical stored form: trimmed, empty becomes null, dates as yyyy-MM-dd.</summary>
    public string? Normalize(string? value)
    {
        var v = value?.Trim();
        if (string.IsNullOrEmpty(v))
            return null;

        return Kind switch
        {
            FieldKind.YesNo when v.Equals("yes", StringComparison.OrdinalIgnoreCase) || v.Equals("y", StringComparison.OrdinalIgnoreCase) => "Yes",
            FieldKind.YesNo when v.Equals("no", StringComparison.OrdinalIgnoreCase) || v.Equals("n", StringComparison.OrdinalIgnoreCase) => "No",
            FieldKind.Date when TryDate(v, out var d) => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            FieldKind.Choice => Choices?.FirstOrDefault(c => c.Equals(v, StringComparison.OrdinalIgnoreCase)) ?? v,
            _ => v,
        };
    }

    /// <summary>Why a value is not acceptable, or null when it is. Empty is always acceptable (it clears the field).</summary>
    public string? Validate(string? value)
    {
        var v = Normalize(value);
        if (v is null)
            return null;
        if (v.Length > MaxLength)
            return $"{Label} is longer than {MaxLength:N0} characters.";

        return Kind switch
        {
            FieldKind.YesNo when v is not ("Yes" or "No") => $"{Label} must be Yes or No.",
            FieldKind.Date when !TryDate(v, out _) => $"{Label} must be a date such as 2027-06-30.",
            FieldKind.Number when !decimal.TryParse(v.Replace("$", "").Replace(",", ""), NumberStyles.Number, CultureInfo.InvariantCulture, out _)
                => $"{Label} must be a number.",
            FieldKind.Choice when Choices is not null && !Choices.Contains(v) => $"{Label} must be one of: {string.Join(", ", Choices)}.",
            FieldKind.Text or FieldKind.Number or FieldKind.Choice or FieldKind.Date or FieldKind.YesNo when v.Contains('\n')
                => $"{Label} must be a single line.",
            _ => null,
        };
    }

    private static bool TryDate(string v, out DateTime date) =>
        DateTime.TryParseExact(v, ["yyyy-MM-dd", "yyyy-M-d", "M/d/yyyy", "MM/dd/yyyy"], CultureInfo.InvariantCulture,
            DateTimeStyles.None, out date);
}

/// <summary>
/// The manual inventory fields, grouped as on the edit screen. Drawn from the
/// FedRAMP Integrated Inventory Workbook, NIST SP 800-53 CM-8, NIST IR 8011-2
/// and the eMASS hardware list (docs/inventory-requirements.md).
/// </summary>
public static class InventoryFields
{
    // Keys. Those that also come from scanners (os, role, virtual,
    // manufacturer) are overridden by the manual value in the projection.
    public const string AssetName = "asset_name";
    public const string Nickname = "nickname";
    public const string AssetTag = "asset_tag";
    public const string Serial = "serial";
    public const string PropertyNumber = "property_number";
    public const string Netbios = "netbios";
    public const string Role = "role";
    public const string Manufacturer = "manufacturer";
    public const string Model = "model";
    public const string Virtual = "virtual";
    public const string Firmware = "firmware";
    public const string Memory = "memory";
    public const string CriticalAsset = "critical_asset";
    public const string LineItemNumber = "line_item_number";
    public const string NationalStockNumber = "national_stock_number";
    public const string Os = Attr.Os;
    public const string PatchLevel = "patch_level";
    public const string BaselineConfig = "baseline_config";
    public const string AuthenticatedScan = "authenticated_scan";
    public const string Vlan = "vlan";
    public const string PublicFacing = "public_facing";
    public const string PublicUrls = "public_urls";
    public const string ConnectionPoint = "connection_point";
    public const string SystemBoundary = "system_boundary";
    public const string SystemOwner = "system_owner";
    public const string ApplicationOwner = "application_owner";
    public const string Function = "function";
    public const string DiagramLabel = "diagram_label";
    public const string PostCampStation = "post_camp_station";
    public const string Building = "building";
    public const string Room = "room";
    public const string Rack = "rack";
    public const string Location = "location";
    public const string EndOfLife = "end_of_life";
    public const string DateReceived = "date_received";
    public const string Supplier = "supplier";
    public const string Cost = "cost";
    public const string Notes = "notes";

    public static readonly IReadOnlyList<string> Roles =
    [
        DeviceRole.Server, DeviceRole.Workstation, DeviceRole.Network,
        DeviceRole.Printer, DeviceRole.Appliance, DeviceRole.Unknown,
    ];

    public static readonly IReadOnlyList<InventoryField> All =
    [
        new(AssetName, "Asset name", "Identity", Hint: "The name the system owner uses; shown instead of the hostname"),
        new(Nickname, "Nickname", "Identity"),
        new(AssetTag, "Asset tag", "Identity", Hint: "Also used to match this device in future imports"),
        new(Serial, "Serial number", "Identity", Hint: "Also used to match this device in future imports"),
        new(PropertyNumber, "Property number", "Identity"),
        new(Netbios, "NetBIOS name", "Identity"),

        new(Role, "Role / asset type", "Hardware", FieldKind.Choice, Roles),
        new(Manufacturer, "Manufacturer", "Hardware"),
        new(Model, "Model", "Hardware"),
        new(Virtual, "Virtual", "Hardware", FieldKind.YesNo),
        new(Firmware, "Firmware version", "Hardware"),
        new(Memory, "Memory size / type", "Hardware"),
        new(CriticalAsset, "Critical information system asset", "Hardware", FieldKind.YesNo),

        new(LineItemNumber, "Line item number", "Procurement"),
        new(NationalStockNumber, "National stock number", "Procurement"),

        new(Os, "OS name and version", "Software"),
        new(PatchLevel, "Patch level", "Software"),
        new(BaselineConfig, "Baseline configuration", "Software", Hint: "STIG or CIS benchmark name"),
        new(AuthenticatedScan, "Authenticated scan", "Software", FieldKind.YesNo),

        new(Vlan, "VLAN / network ID", "Network"),
        new(PublicFacing, "Public facing", "Network", FieldKind.YesNo),
        new(PublicUrls, "Public-facing URL(s)", "Network"),
        new(ConnectionPoint, "Connection point", "Network", Hint: "Switch port or wireless access point"),

        new(SystemBoundary, "System / authorization boundary", "Accountability"),
        new(SystemOwner, "System administrator / owner", "Accountability"),
        new(ApplicationOwner, "Application administrator / owner", "Accountability"),
        new(Function, "Function", "Accountability", Hint: "e.g. DNS Server (Primary)"),
        new(DiagramLabel, "Diagram label", "Accountability"),

        new(PostCampStation, "Post / camp / station", "Location"),
        new(Building, "Building", "Location"),
        new(Room, "Room", "Location"),
        new(Rack, "Rack", "Location"),
        new(Location, "Location details", "Location"),

        new(EndOfLife, "End of life", "Lifecycle", FieldKind.Date),
        new(DateReceived, "Date received", "Lifecycle", FieldKind.Date),
        new(Supplier, "Supplier", "Lifecycle"),
        new(Cost, "Cost", "Lifecycle", FieldKind.Number),

        new(Notes, "Notes / comments", "Notes", FieldKind.MultiLine),
    ];

    private static readonly Dictionary<string, InventoryField> ByKey = All.ToDictionary(f => f.Key);

    public static InventoryField? Find(string key) => ByKey.GetValueOrDefault(key);

    /// <summary>Fields that are also identifiers, so they strengthen matching.</summary>
    public static string? IdentifierType(string key) => key switch
    {
        AssetTag => IdType.AssetTag,
        Serial => IdType.Serial,
        _ => null,
    };
}
