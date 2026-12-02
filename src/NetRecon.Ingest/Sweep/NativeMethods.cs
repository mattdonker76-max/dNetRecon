using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using NetRecon.Core.Model;

namespace NetRecon.Ingest.Sweep;

[SupportedOSPlatform("windows")]
internal static partial class NativeMethods
{
    private const int NoError = 0;

    /// <summary>
    /// Asks Windows to ARP-resolve an address on a directly attached network.
    /// Works as a normal user, needs no packet driver, and finds devices that
    /// ignore ping (phones, many IoT devices, firewalled PCs), because a device
    /// cannot ignore ARP and still be on the network.
    /// </summary>
    [LibraryImport("iphlpapi.dll")]
    private static partial int SendARP(uint destIp, uint srcIp, [Out] byte[] macAddr, ref uint physAddrLen);

    /// <summary>Returns the canonical MAC for <paramref name="ip"/>, or null if nothing answered.</summary>
    public static string? ResolveMac(IPAddress ip)
    {
        var mac = new byte[6];
        uint len = (uint)mac.Length;
        var dest = BitConverter.ToUInt32(ip.GetAddressBytes(), 0);
        var result = SendARP(dest, 0, mac, ref len);
        if (result != NoError || len < 6)
            return null;
        return IdentifierNormalizer.NormalizeMac(Convert.ToHexString(mac, 0, 6));
    }
}
