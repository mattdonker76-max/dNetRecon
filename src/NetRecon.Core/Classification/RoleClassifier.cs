using NetRecon.Core.Model;

namespace NetRecon.Core.Classification;

/// <summary>What the classifier knows about a device.</summary>
public sealed record RoleEvidence(
    IReadOnlyCollection<int> OpenTcpPorts,
    string? Os,
    string? Vendor,
    bool IsGateway);

/// <summary>
/// Best-guess device_role from open ports, OS and MAC vendor. Rules are
/// ordered most specific first; the first rule that fires wins.
/// </summary>
/// <remarks>
/// This is a heuristic for triage, not an assertion. The role is part of the
/// recomputed projection, so improving these rules and rebuilding the
/// projection re-labels every device without losing data.
/// </remarks>
public static class RoleClassifier
{
    private static readonly int[] PrinterPorts = [9100, 631, 515];
    private static readonly int[] ServerPorts = [53, 88, 389, 636, 1433, 3306, 5432, 25, 110, 143, 993, 995];
    private static readonly int[] CameraPorts = [554, 8554];
    private static readonly int[] IotPorts = [1883, 8883, 5683];

    private static readonly string[] NetworkVendors =
        ["cisco", "juniper", "aruba", "ubiquiti", "netgear", "tp-link", "mikrotik", "fortinet",
         "palo alto", "sonicwall", "arris", "eero", "linksys", "d-link", "asustek", "zyxel",
         "technicolor", "sagemcom", "commscope", "ruckus", "meraki", "extreme networks"];

    private static readonly string[] PrinterVendors =
        ["brother", "epson", "canon", "lexmark", "xerox", "kyocera", "ricoh", "konica"];

    private static readonly string[] ApplianceVendors =
        ["hikvision", "dahua", "axis communications", "ring", "wyze", "reolink", "amcrest",
         "roku", "sonos", "amazon", "google", "nest", "ecobee", "philips", "signify", "espressif",
         "tuya", "shelly", "samsung electronics", "lg electronics", "vizio", "nintendo", "sony",
         "raspberry pi"];

    public static string Classify(RoleEvidence e)
    {
        var ports = e.OpenTcpPorts;
        var os = e.Os?.ToLowerInvariant() ?? "";
        var vendor = e.Vendor?.ToLowerInvariant() ?? "";

        if (e.IsGateway || VendorIn(vendor, NetworkVendors) && (ports.Count == 0 || ports.Overlaps([80, 443, 22, 23, 161])))
            return DeviceRole.Network;

        if (ports.Overlaps(PrinterPorts) || VendorIn(vendor, PrinterVendors))
            return DeviceRole.Printer;

        if (os.Contains("server") || ports.Overlaps(ServerPorts))
            return DeviceRole.Server;

        if (ports.Overlaps(CameraPorts) || ports.Overlaps(IotPorts) || VendorIn(vendor, ApplianceVendors))
            return DeviceRole.Appliance;

        if (ports.Contains(3389) || ports.Contains(445) || ports.Contains(135)
            || os.Contains("windows") || os.Contains("mac os") || os.Contains("macos"))
            return DeviceRole.Workstation;

        if (ports.Contains(22) && (ports.Contains(80) || ports.Contains(443)))
            return DeviceRole.Server;

        return DeviceRole.Unknown;
    }

    private static bool VendorIn(string vendor, string[] list) =>
        vendor.Length > 0 && list.Any(vendor.Contains);

    private static bool Overlaps(this IReadOnlyCollection<int> ports, int[] wanted) =>
        wanted.Any(ports.Contains);

    /// <summary>
    /// True for MAC prefixes and vendors that belong to hypervisors, which is
    /// what feeds the eMASS is_virtual field.
    /// </summary>
    public static bool LooksVirtual(string? mac, string? vendor)
    {
        if (mac is { Length: >= 8 })
        {
            var oui = mac[..8];
            if (oui is "00:50:56" or "00:0c:29" or "00:05:69" or "00:1c:14"   // VMware
                or "00:15:5d"                                                // Hyper-V
                or "08:00:27" or "0a:00:27"                                  // VirtualBox
                or "52:54:00"                                                // QEMU/KVM
                or "00:16:3e"                                                // Xen
                or "00:1c:42")                                               // Parallels
                return true;
        }

        var v = vendor?.ToLowerInvariant() ?? "";
        return v.Contains("vmware") || v.Contains("virtualbox") || v.Contains("qemu")
               || v.Contains("parallels") || v.Contains("xensource");
    }
}
