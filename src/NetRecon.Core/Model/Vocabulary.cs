namespace NetRecon.Core.Model;

/// <summary>Where a fact came from (scan_run.source_type, identifier.source_type).</summary>
public static class SourceType
{
    public const string Nmap = "nmap";
    public const string Arp = "arp";
    public const string Scapy = "scapy";
    public const string Nessus = "nessus";
    public const string Acas = "acas";
    public const string Ad = "ad";
    public const string Dns = "dns";
    public const string Dhcp = "dhcp";
    public const string Manual = "manual";

    public static readonly IReadOnlyList<string> All =
        [Nmap, Arp, Scapy, Nessus, Acas, Ad, Dns, Dhcp, Manual];
}

/// <summary>The kinds of identifier a device can present (identifier.id_type).</summary>
public static class IdType
{
    public const string Serial = "serial";
    public const string AssetTag = "asset_tag";
    public const string Mac = "mac";
    public const string AdDn = "ad_dn";
    public const string Fqdn = "fqdn";
    public const string Netbios = "netbios";
    public const string Hostname = "hostname";
    public const string Ipv4 = "ipv4";
    public const string Ipv6 = "ipv6";

    public static readonly IReadOnlyList<string> All =
        [Serial, AssetTag, Mac, AdDn, Fqdn, Netbios, Hostname, Ipv4, Ipv6];

    /// <summary>
    /// Identifier precedence for merging, strongest first (schema doc 3.3).
    /// Each inner array is one tier: a match in an earlier tier always wins.
    /// </summary>
    public static readonly IReadOnlyList<string[]> PrecedenceTiers =
    [
        [Serial, AssetTag],
        [Mac],
        [AdDn, Fqdn],
        [Netbios, Hostname],
        [Ipv4, Ipv6],
    ];

    /// <summary>Hardware-bound identifiers. Two different values mean two different boxes.</summary>
    public static bool IsHardware(string idType) => idType is Serial or AssetTag or Mac;
}

/// <summary>device.status values.</summary>
public static class DeviceStatus
{
    public const string Active = "active";
    public const string Stale = "stale";
    public const string Retired = "retired";
    public const string Decommissioned = "decommissioned";
}

/// <summary>device.device_role values.</summary>
public static class DeviceRole
{
    public const string Server = "server";
    public const string Workstation = "workstation";
    public const string Network = "network";
    public const string Printer = "printer";
    public const string Appliance = "appliance";
    public const string Unknown = "unknown";
}

/// <summary>merge_log.action values.</summary>
/// <remarks>
/// The schema doc lists merge / split / manual_override. Three more are added
/// so every identity decision the rule engine makes is auditable, not just
/// merges: create (no match, new device), attach (sighting matched an existing
/// device) and ambiguous (sighting matched more than one device and needs an
/// analyst).
/// </remarks>
public static class MergeAction
{
    public const string Merge = "merge";
    public const string Split = "split";
    public const string ManualOverride = "manual_override";
    public const string Create = "create";
    public const string Attach = "attach";
    public const string Ambiguous = "ambiguous";
}

/// <summary>Well-known observation.attribute names.</summary>
public static class Attr
{
    public const string State = "state";
    public const string Hostname = "hostname";
    public const string Os = "os";
    public const string MacVendor = "mac_vendor";
    public const string DiscoveredBy = "discovered_by";
    public const string IsGateway = "is_gateway";
    public const string IsThisHost = "is_this_host";

    /// <summary>The IPv4 address a device answered on in one scan (recorded per scan so scans can be compared).</summary>
    public const string Ipv4 = "ipv4";

    /// <summary>The MAC address seen in one scan.</summary>
    public const string Mac = "mac";
}
