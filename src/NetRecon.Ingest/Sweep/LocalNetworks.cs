using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetRecon.Core.Model;

namespace NetRecon.Ingest.Sweep;

/// <summary>A network this PC is directly attached to.</summary>
public sealed record LocalNetwork(
    string InterfaceName,
    string InterfaceDescription,
    IPAddress LocalAddress,
    string? LocalMac,
    Ipv4Network Attached,
    IPAddress? Gateway)
{
    /// <summary>What the sweep will actually cover (large networks are narrowed to a /24).</summary>
    public Ipv4Network SweepTarget => Attached.ClampForSweep(LocalAddress);

    public bool IsClamped => SweepTarget != Attached;

    public bool IsPrivate => Attached.IsPrivate;

    public string Display =>
        $"{InterfaceName}  -  {SweepTarget}" + (IsClamped ? $" (part of {Attached})" : "");
}

/// <summary>Enumerates the IPv4 networks this PC is connected to.</summary>
public static class LocalNetworks
{
    /// <summary>
    /// Up, non-loopback, non-tunnel interfaces with an IPv4 address. Networks
    /// with a default gateway (the ones people mean by "my network") first.
    /// </summary>
    public static IReadOnlyList<LocalNetwork> Discover()
    {
        var list = new List<LocalNetwork>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up
                || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                continue;

            IPInterfaceProperties props;
            try
            {
                props = nic.GetIPProperties();
            }
            catch (NetworkInformationException)
            {
                continue;
            }

            var gateway = props.GatewayAddresses
                .Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));

            var mac = IdentifierNormalizer.NormalizeMac(nic.GetPhysicalAddress().ToString());

            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork)
                    continue;
                var bytes = ua.Address.GetAddressBytes();
                if (bytes[0] == 169 && bytes[1] == 254)
                    continue; // link-local: no DHCP answer, nothing to scan

                var prefix = ua.PrefixLength;
                if (prefix is <= 0 or > 30)
                    continue;

                list.Add(new LocalNetwork(nic.Name, nic.Description, ua.Address, mac,
                    Ipv4Network.FromAddress(ua.Address, prefix), gateway));
            }
        }

        return list
            .OrderBy(n => n.Gateway is null ? 1 : 0)
            .ThenBy(n => n.InterfaceDescription.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                         || n.InterfaceDescription.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
            .ThenBy(n => n.InterfaceName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
