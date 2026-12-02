using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetRecon.Core.Model;

/// <summary>An IPv4 network in CIDR form, e.g. 192.168.1.0/24.</summary>
public readonly record struct Ipv4Network(uint NetworkAddress, int PrefixLength)
{
    /// <summary>The largest network the built-in sweep will cover (a /22 is 1,022 hosts).</summary>
    public const int SmallestAllowedPrefix = 22;

    public uint Mask => PrefixLength == 0 ? 0u : uint.MaxValue << (32 - PrefixLength);

    public uint Broadcast => NetworkAddress | ~Mask;

    /// <summary>Number of usable host addresses (excludes network and broadcast).</summary>
    public int HostCount => PrefixLength >= 31 ? (int)(Broadcast - NetworkAddress + 1) : (int)(Broadcast - NetworkAddress - 1);

    public static Ipv4Network FromAddress(IPAddress address, int prefixLength)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Not an IPv4 address.", nameof(address));
        if (prefixLength is < 0 or > 32)
            throw new ArgumentOutOfRangeException(nameof(prefixLength));

        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        return new Ipv4Network(ToUInt(address) & mask, prefixLength);
    }

    public static bool TryParse(string text, out Ipv4Network network)
    {
        network = default;
        var parts = text.Trim().Split('/');
        if (parts.Length != 2
            || !IPAddress.TryParse(parts[0], out var ip)
            || ip.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)
            || prefix is < 0 or > 32)
            return false;

        network = FromAddress(ip, prefix);
        return true;
    }

    public bool Contains(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork && (ToUInt(address) & Mask) == NetworkAddress;

    /// <summary>RFC 1918 private space. The built-in sweep refuses anything else.</summary>
    public bool IsPrivate =>
        Within(NetworkAddress, 0x0A000000, 8) && PrefixLength >= 8          // 10.0.0.0/8
        || Within(NetworkAddress, 0xAC100000, 12) && PrefixLength >= 12     // 172.16.0.0/12
        || Within(NetworkAddress, 0xC0A80000, 16) && PrefixLength >= 16;    // 192.168.0.0/16

    /// <summary>Every usable host address, in numeric order.</summary>
    public IEnumerable<IPAddress> Hosts()
    {
        if (PrefixLength >= 31)
        {
            for (var a = NetworkAddress; a <= Broadcast && a >= NetworkAddress; a++)
                yield return FromUInt(a);
            yield break;
        }

        for (var a = NetworkAddress + 1; a < Broadcast; a++)
            yield return FromUInt(a);
    }

    /// <summary>
    /// Narrows a network that is too large to sweep politely down to the /24
    /// containing <paramref name="anchor"/> (normally this PC's own address).
    /// </summary>
    public Ipv4Network ClampForSweep(IPAddress anchor) =>
        PrefixLength >= SmallestAllowedPrefix ? this : FromAddress(anchor, 24);

    public override string ToString() => $"{FromUInt(NetworkAddress)}/{PrefixLength}";

    public static uint ToUInt(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static IPAddress FromUInt(uint value) =>
        new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);

    private static bool Within(uint address, uint block, int prefix) =>
        (address & (uint.MaxValue << (32 - prefix))) == block;
}
