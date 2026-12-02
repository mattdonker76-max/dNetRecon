using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetRecon.Core.Model;

/// <summary>
/// Puts identifier values into one canonical form, so the same MAC written
/// three different ways by three tools still matches.
/// </summary>
public static class IdentifierNormalizer
{
    /// <summary>
    /// Returns the canonical form of a value, or null if it is not a valid
    /// value of that type (which the caller should treat as "skip it").
    /// </summary>
    public static string? Normalize(string idType, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        var v = value.Trim();
        return idType switch
        {
            IdType.Mac => NormalizeMac(v),
            IdType.Ipv4 => NormalizeIp(v, AddressFamily.InterNetwork),
            IdType.Ipv6 => NormalizeIp(v, AddressFamily.InterNetworkV6),
            IdType.Fqdn or IdType.Hostname or IdType.Netbios => v.TrimEnd('.').ToLowerInvariant(),
            IdType.AdDn => v.ToLowerInvariant(),
            _ => v,
        };
    }

    /// <summary>Canonical MAC: lowercase, colon separated, e.g. 00:1c:14:2a:3b:4c.</summary>
    public static string? NormalizeMac(string value)
    {
        var hex = new string(value.Where(Uri.IsHexDigit).ToArray());
        if (hex.Length != 12)
            return null;

        // All-zero and broadcast are not device identities.
        if (hex.All(c => c == '0') || hex.All(c => c is 'f' or 'F'))
            return null;

        hex = hex.ToLowerInvariant();
        return string.Join(':', Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }

    /// <summary>
    /// True when the MAC is locally administered: phones and laptops use
    /// these for Wi-Fi privacy, and they can change, so they are weaker
    /// evidence of identity than a burned-in address.
    /// </summary>
    public static bool IsLocallyAdministered(string canonicalMac)
    {
        if (canonicalMac.Length < 2)
            return false;
        var firstOctet = byte.Parse(canonicalMac.AsSpan(0, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        return (firstOctet & 0x02) != 0;
    }

    /// <summary>The 24-bit OUI prefix as six uppercase hex digits, for vendor lookup.</summary>
    public static string Oui(string canonicalMac) => canonicalMac.Replace(":", "")[..6].ToUpperInvariant();

    private static string? NormalizeIp(string value, AddressFamily family) =>
        IPAddress.TryParse(value, out var ip) && ip.AddressFamily == family ? ip.ToString() : null;

    /// <summary>The first DNS label of an FQDN: dc01.range.local -> dc01.</summary>
    public static string ShortName(string fqdn)
    {
        var dot = fqdn.IndexOf('.');
        return dot > 0 ? fqdn[..dot] : fqdn;
    }

    /// <summary>
    /// Sort key that orders IPv4 addresses numerically, so 10.10.20.9 comes
    /// before 10.10.20.100 (schema doc 7). Non-IPv4 values sort last.
    /// </summary>
    public static long IpSortKey(string? ip)
    {
        if (ip is null || !IPAddress.TryParse(ip, out var addr) || addr.AddressFamily != AddressFamily.InterNetwork)
            return long.MaxValue;
        var b = addr.GetAddressBytes();
        return ((long)b[0] << 24) | ((long)b[1] << 16) | ((long)b[2] << 8) | b[3];
    }
}
