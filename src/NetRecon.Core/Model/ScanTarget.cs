using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetRecon.Core.Model;

/// <summary>
/// A target the user typed: one or more single addresses, CIDR networks or
/// dash ranges, separated by commas, semicolons or spaces.
/// </summary>
/// <remarks>
/// Accepted forms:
///   10.20.0.5            one address
///   10.20.0.0/24         a network (network and broadcast addresses excluded, as nmap does)
///   10.20.0.1-50         a range in the last octet
///   10.20.0.1-10.20.1.9  a range between two full addresses
///
/// Refused outright, whoever asks: loopback, link-local, multicast,
/// reserved and "this network" space, since none of those can be assessed
/// meaningfully. Public (non-RFC 1918) addresses are allowed only when the
/// operator attests authorization; <see cref="HasPublic"/> tells the caller
/// to require that.
/// </remarks>
public sealed class ScanTarget
{
    /// <summary>The built-in sweep's limit, about a /22.</summary>
    public const int SweepMaxAddresses = 1024;

    /// <summary>The nmap limit, a /16. nmap is built for this; the sweep is not.</summary>
    public const int NmapMaxAddresses = 65536;

    private ScanTarget(string text, IReadOnlyList<IPAddress> addresses, IReadOnlyList<string> specs)
    {
        Text = text;
        Addresses = addresses;
        Specs = specs;
    }

    /// <summary>Canonical text, as recorded in scan_run.target_scope.</summary>
    public string Text { get; }

    /// <summary>Every address to probe, distinct and in numeric order.</summary>
    public IReadOnlyList<IPAddress> Addresses { get; }

    /// <summary>The individual specs in canonical form, one per line for an nmap -iL file.</summary>
    public IReadOnlyList<string> Specs { get; }

    public int Count => Addresses.Count;

    /// <summary>True when any address is outside RFC 1918 private space.</summary>
    public bool HasPublic => Addresses.Any(a => !IsPrivate(a));

    public override string ToString() => Text;

    /// <summary>
    /// Parses <paramref name="text"/>. On failure returns false and a message
    /// that says what was wrong, in words a user can act on.
    /// </summary>
    public static bool TryParse(string? text, int maxAddresses, out ScanTarget? target, out string error)
    {
        target = null;
        error = "";
        var tokens = (text ?? "").Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            error = "Type an address, a network (10.20.0.0/24) or a range (10.20.0.1-50).";
            return false;
        }

        var set = new SortedSet<uint>();
        var specs = new List<string>();
        foreach (var token in tokens)
        {
            if (!TryParseSpec(token, enforceSize: true, out var first, out var last, out var canonical, out error))
                return false;

            if ((long)last - first + 1 + set.Count > maxAddresses)
            {
                error = $"That is more than {maxAddresses:N0} addresses. Scan a smaller range.";
                return false;
            }

            for (var a = first; ; a++)
            {
                if (Refused(a) is { } why)
                {
                    error = $"{Ipv4Network.FromUInt(a)} is {why}, which cannot be scanned.";
                    return false;
                }
                set.Add(a);
                if (a == last)
                    break;
            }
            specs.Add(canonical);
        }

        target = new ScanTarget(string.Join(", ", specs), set.Select(Ipv4Network.FromUInt).ToList(), specs);
        return true;
    }

    /// <summary>
    /// The address ranges a recorded target_scope covers, without size limits or
    /// refusals: used to decide which scans covered a device. False when the
    /// scope is not plain addresses (hostnames, an input file).
    /// </summary>
    public static bool TryGetRanges(string? scope, out IReadOnlyList<(uint First, uint Last)> ranges)
    {
        var list = new List<(uint, uint)>();
        ranges = list;
        var tokens = (scope ?? "").Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
            return false;
        foreach (var token in tokens)
        {
            if (!TryParseSpec(token, enforceSize: false, out var first, out var last, out _, out _))
                return false;
            list.Add((first, last));
        }
        return true;
    }

    public static bool Covers(IReadOnlyList<(uint First, uint Last)> ranges, IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            return false;
        var a = Ipv4Network.ToUInt(address);
        return ranges.Any(r => a >= r.First && a <= r.Last);
    }

    private static bool TryParseSpec(string token, bool enforceSize, out uint first, out uint last, out string canonical, out string error)
    {
        first = last = 0;
        canonical = token;
        error = "";

        if (token.Contains('/'))
        {
            if (!Ipv4Network.TryParse(token, out var net))
            {
                error = $"\"{token}\" is not a valid network. Use the form 10.20.0.0/24.";
                return false;
            }
            if (enforceSize && net.PrefixLength < 16)
            {
                error = $"{net} is too large. Use /16 or smaller.";
                return false;
            }
            // Usable hosts only (network and broadcast excluded), as nmap does.
            first = net.PrefixLength >= 31 ? net.NetworkAddress : net.NetworkAddress + 1;
            last = net.PrefixLength >= 31 ? net.Broadcast : net.Broadcast - 1;
            canonical = net.ToString();
            return true;
        }

        var dash = token.IndexOf('-');
        if (dash < 0)
        {
            if (!TryAddress(token, out first))
            {
                error = $"\"{token}\" is not a valid IPv4 address.";
                return false;
            }
            last = first;
            canonical = Ipv4Network.FromUInt(first).ToString();
            return true;
        }

        var left = token[..dash];
        var right = token[(dash + 1)..];
        if (!TryAddress(left, out first))
        {
            error = $"\"{left}\" is not a valid IPv4 address.";
            return false;
        }

        if (TryAddress(right, out last))
        {
            // full form: 10.20.0.1-10.20.1.9
        }
        else if (int.TryParse(right, NumberStyles.None, CultureInfo.InvariantCulture, out var octet) && octet is >= 0 and <= 255)
        {
            last = (first & 0xFFFFFF00u) | (uint)octet;
        }
        else
        {
            error = $"\"{token}\" is not a valid range. Use 10.20.0.1-50 or 10.20.0.1-10.20.0.50.";
            return false;
        }

        if (last < first)
        {
            error = $"\"{token}\" runs backwards. Put the lower address first.";
            return false;
        }

        canonical = $"{Ipv4Network.FromUInt(first)}-{Ipv4Network.FromUInt(last)}";
        return true;
    }

    private static bool TryAddress(string text, out uint value)
    {
        value = 0;
        // IPAddress.TryParse accepts "10" and "10.1" as shorthand; require four parts.
        if (text.Count(c => c == '.') != 3
            || !IPAddress.TryParse(text, out var ip)
            || ip.AddressFamily != AddressFamily.InterNetwork)
            return false;
        value = Ipv4Network.ToUInt(ip);
        return true;
    }

    /// <summary>Why an address can never be a target, or null when it can.</summary>
    private static string? Refused(uint a) => (a >> 24) switch
    {
        0 => "in \"this network\" space (0.0.0.0/8)",
        127 => "a loopback address",
        >= 224 and <= 239 => "a multicast address",
        >= 240 => "reserved or broadcast space",
        169 when (a >> 16 & 0xFF) == 254 => "a link-local address",
        _ => null,
    };

    /// <summary>RFC 1918 private space.</summary>
    public static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            return false;
        var a = Ipv4Network.ToUInt(address);
        return (a & 0xFF000000) == 0x0A000000
               || (a & 0xFFF00000) == 0xAC100000
               || (a & 0xFFFF0000) == 0xC0A80000;
    }
}
