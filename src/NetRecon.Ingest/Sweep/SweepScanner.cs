using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using NetRecon.Core.Model;
using NetRecon.Core.Vendors;
using Serilog;

namespace NetRecon.Ingest.Sweep;

public sealed record SweepProgress(string Phase, int Done, int Total);

/// <summary>
/// The built-in discovery source: a ping and ARP sweep, then reverse DNS and a
/// TCP connect check of common ports on each host found. Emits the same
/// normalized structure as the nmap parser, under source_type "arp".
/// </summary>
/// <remarks>
/// Two ways in:
///   - a connected network (<see cref="ScanAsync"/>): RFC 1918 only, at most a
///     /22, larger networks narrowed to this PC's /24
///   - a typed target (<see cref="ScanTargetAsync"/>): at most 1,024
///     addresses; public addresses only with the operator's attestation,
///     which the caller checks and the scan_run records
///
/// ARP only works on a network this PC is attached to, so routed addresses
/// get ping and the TCP check only, and no MAC addresses. A routed host that
/// blocks ping is still found if one of the common ports answers.
///
/// TCP connect only: no raw packets, no admin rights, nothing a normal
/// application could not do.
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class SweepScanner(OuiDatabase vendors)
{
    public const string ToolVersion = "dNetRecon sweep 0.2";

    /// <summary>Common ports that say what a device is. Kept short: this is discovery, not a port scan.</summary>
    public static readonly IReadOnlyDictionary<int, string> CommonPorts = new Dictionary<int, string>
    {
        [21] = "ftp", [22] = "ssh", [23] = "telnet", [25] = "smtp", [53] = "domain", [80] = "http",
        [88] = "kerberos-sec", [135] = "msrpc", [139] = "netbios-ssn", [389] = "ldap", [443] = "https",
        [445] = "microsoft-ds", [515] = "printer", [554] = "rtsp", [631] = "ipp", [1883] = "mqtt",
        [3306] = "mysql", [3389] = "ms-wbt-server", [5000] = "upnp", [5900] = "vnc", [8080] = "http-proxy",
        [8443] = "https-alt", [9100] = "jetdirect", [62078] = "iphone-sync",
    };

    private const int PingTimeoutMs = 1000;
    private const int ConnectTimeoutMs = 700;
    private const int DnsTimeoutMs = 2000;
    private const int MaxConcurrentHosts = 64;
    private const int MaxConcurrentConnects = 128;

    public static string? Refusal(LocalNetwork network) =>
        !network.IsPrivate
            ? $"{network.Attached} is not private (RFC 1918) address space. The built-in sweep only scans private networks this PC is connected to."
            : null;

    /// <summary>Sweeps a network this PC is connected to.</summary>
    public Task<IngestResult> ScanAsync(LocalNetwork network, bool checkPorts, IProgress<SweepProgress>? progress, CancellationToken ct)
    {
        if (Refusal(network) is { } reason)
            throw new InvalidOperationException(reason);

        var target = network.SweepTarget;
        Log.Information("Sweep start: {Target} via {Interface} ({Count} addresses, ports={Ports})",
            target, network.InterfaceName, target.HostCount, checkPorts);
        return SweepAsync(target.Hosts().ToList(), target.ToString(), [network], checkPorts, attested: false, progress, ct);
    }

    /// <summary>
    /// Sweeps a typed target. <paramref name="attached"/> is this PC's
    /// networks: addresses inside one of them also get ARP.
    /// </summary>
    public Task<IngestResult> ScanTargetAsync(ScanTarget target, IReadOnlyList<LocalNetwork> attached, bool checkPorts,
        bool authorizationAttested, IProgress<SweepProgress>? progress, CancellationToken ct)
    {
        if (target.Count > ScanTarget.SweepMaxAddresses)
            throw new InvalidOperationException($"Quick scan covers at most {ScanTarget.SweepMaxAddresses:N0} addresses. Use nmap for larger targets.");
        if (target.HasPublic && !authorizationAttested)
            throw new InvalidOperationException(PublicRefusal);

        Log.Information("Sweep start: typed target {Target} ({Count} addresses, ports={Ports}, attested={Attested})",
            target.Text, target.Count, checkPorts, authorizationAttested);
        return SweepAsync(target.Addresses, target.Text, attached, checkPorts, authorizationAttested, progress, ct);
    }

    public const string PublicRefusal =
        "This target includes public (non-private) addresses. Tick \"I am authorized to assess this target\" to confirm you " +
        "have permission; the confirmation is recorded with the scan.";

    private async Task<IngestResult> SweepAsync(IReadOnlyList<IPAddress> addresses, string scope, IReadOnlyList<LocalNetwork> attached,
        bool checkPorts, bool attested, IProgress<SweepProgress>? progress, CancellationToken ct)
    {
        var started = DateTimeOffset.UtcNow;
        LocalNetwork? AttachedFor(IPAddress ip) => attached.FirstOrDefault(n => n.Attached.Contains(ip));

        // 1. Discovery: ping, plus ARP on attached networks, in parallel for every address.
        var alive = new ConcurrentDictionary<IPAddress, (string? Mac, bool Ping, bool Arp)>();
        var unanswered = new ConcurrentBag<IPAddress>();
        var done = 0;
        using (var gate = new SemaphoreSlim(MaxConcurrentHosts))
        {
            var tasks = addresses.Select(async ip =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    var pingTask = PingAsync(ip);
                    var arpTask = AttachedFor(ip) is null
                        ? Task.FromResult<string?>(null)
                        : Task.Factory.StartNew(() => NativeMethods.ResolveMac(ip), ct,
                            TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    var pinged = await pingTask;
                    var mac = await arpTask;
                    if (pinged || mac is not null)
                        alive[ip] = (mac, pinged, mac is not null);
                    else if (AttachedFor(ip) is null)
                        unanswered.Add(ip);
                }
                finally
                {
                    gate.Release();
                    progress?.Report(new SweepProgress("Discovering devices", Interlocked.Increment(ref done), addresses.Count));
                }
            });
            await Task.WhenAll(tasks);
        }

        // This PC never answers its own ARP request; add it explicitly.
        var inScope = addresses.ToHashSet();
        foreach (var n in attached.Where(n => inScope.Contains(n.LocalAddress)))
            alive[n.LocalAddress] = (n.LocalMac, true, n.LocalMac is not null);

        ct.ThrowIfCancellationRequested();

        // 1b. Routed addresses that ignored ping: a host that blocks ICMP is
        // still found if one of the common ports answers.
        var portsFromDiscovery = new ConcurrentDictionary<IPAddress, IReadOnlyList<int>>();
        if (checkPorts && !unanswered.IsEmpty)
        {
            done = 0;
            var total = unanswered.Count;
            using var gate = new SemaphoreSlim(MaxConcurrentConnects);
            await Task.WhenAll(unanswered.Select(async ip =>
            {
                try
                {
                    var open = await CheckPortsAsync(ip, gate, ct);
                    if (open.Count > 0)
                    {
                        alive[ip] = (null, false, false);
                        portsFromDiscovery[ip] = open;
                    }
                }
                finally
                {
                    progress?.Report(new SweepProgress("Checking hosts that ignore ping", Interlocked.Increment(ref done), total));
                }
            }));
        }

        ct.ThrowIfCancellationRequested();

        // 2. Enrichment: reverse DNS and common ports for each live host.
        var hosts = new ConcurrentBag<NormalizedHost>();
        var skipped = new ConcurrentBag<SkippedRecord>();
        done = 0;
        using (var connectGate = new SemaphoreSlim(MaxConcurrentConnects))
        {
            var tasks = alive.Select(async kv =>
            {
                var (ip, info) = (kv.Key, kv.Value);
                try
                {
                    var nameTask = ReverseDnsAsync(ip, ct);
                    var portsTask = !checkPorts ? Task.FromResult<IReadOnlyList<int>>([])
                        : portsFromDiscovery.TryGetValue(ip, out var known) ? Task.FromResult(known)
                        : CheckPortsAsync(ip, connectGate, ct);
                    hosts.Add(BuildHost(AttachedFor(ip), ip, info.Mac, info.Ping, info.Arp, await nameTask, await portsTask, checkPorts));
                }
                catch (Exception ex) when (ex is SocketException or PingException or InvalidOperationException)
                {
                    Log.Warning(ex, "Sweep: enrichment failed for {Ip}", ip);
                    skipped.Add(new SkippedRecord(ip.ToString(), ex.Message));
                }
                finally
                {
                    progress?.Report(new SweepProgress("Identifying devices", Interlocked.Increment(ref done), alive.Count));
                }
            });
            await Task.WhenAll(tasks);
        }

        var finished = DateTimeOffset.UtcNow;
        Log.Information("Sweep finished: {Target}, {Hosts} hosts in {Seconds:F1}s", scope, hosts.Count, (finished - started).TotalSeconds);

        return new IngestResult(
            new ScanRunInfo(SourceType.Arp, ToolVersion, scope, started, finished, attested),
            hosts.OrderBy(h => IdentifierNormalizer.IpSortKey(h.Describe())).ToList(),
            skipped.ToList());
    }

    private NormalizedHost BuildHost(LocalNetwork? network, IPAddress ip, string? mac, bool pinged, bool arped,
        string? name, IReadOnlyList<int> openPorts, bool checkedPorts)
    {
        var ids = new List<NormalizedIdentifier> { new(IdType.Ipv4, ip.ToString(), SourceType.Arp, 60) };
        var obs = new List<NormalizedObservation>
        {
            new(Attr.State, "up", 100),
            new(Attr.DiscoveredBy, (pinged, arped) switch
            {
                (true, true) => "ping+arp",
                (true, false) => "ping",
                (false, true) => "arp",
                _ => "tcp",
            }, 100),
        };

        if (mac is not null)
        {
            // A randomized (locally administered) MAC can change, so it is weaker evidence.
            ids.Add(new(IdType.Mac, mac, SourceType.Arp, IdentifierNormalizer.IsLocallyAdministered(mac) ? 60 : 90));
            var vendor = vendors.Lookup(mac)
                         ?? (IdentifierNormalizer.IsLocallyAdministered(mac) ? "Private (randomized) MAC" : null);
            if (vendor is not null)
                obs.Add(new(Attr.MacVendor, vendor, 80));
        }

        if (name is not null)
        {
            // Names came from reverse DNS, so they carry DNS authority.
            if (name.Contains('.'))
            {
                ids.Add(new(IdType.Fqdn, name, SourceType.Dns, 70));
                ids.Add(new(IdType.Hostname, IdentifierNormalizer.ShortName(name), SourceType.Dns, 70));
            }
            else
            {
                ids.Add(new(IdType.Hostname, name, SourceType.Dns, 70));
            }
            obs.Add(new(Attr.Hostname, name, 70));
        }

        if (network?.Gateway is not null && ip.Equals(network.Gateway))
            obs.Add(new(Attr.IsGateway, "true", 100));
        if (network is not null && ip.Equals(network.LocalAddress))
            obs.Add(new(Attr.IsThisHost, "true", 100));

        // Only open ports are recorded: a closed result from a 700 ms connect
        // attempt is not strong enough evidence to assert as a fact.
        var ports = checkedPorts
            ? openPorts.Select(p => new NormalizedPort("tcp", p, "open", CommonPorts.GetValueOrDefault(p))).ToList()
            : [];

        return new NormalizedHost(ids, obs, ports, [], null, DateTimeOffset.UtcNow);
    }

    private static async Task<bool> PingAsync(IPAddress ip)
    {
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(ip, PingTimeoutMs);
            return reply.Status == IPStatus.Success;
        }
        catch (PingException)
        {
            return false;
        }
    }

    private static async Task<string?> ReverseDnsAsync(IPAddress ip, CancellationToken ct)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), ct).WaitAsync(TimeSpan.FromMilliseconds(DnsTimeoutMs), ct);
            var name = entry.HostName?.Trim().TrimEnd('.');
            return string.IsNullOrEmpty(name) || IPAddress.TryParse(name, out _) ? null : name.ToLowerInvariant();
        }
        catch (Exception ex) when (ex is SocketException or TimeoutException or ArgumentException)
        {
            return null; // no PTR record is the normal case on home networks
        }
    }

    private static async Task<IReadOnlyList<int>> CheckPortsAsync(IPAddress ip, SemaphoreSlim gate, CancellationToken ct)
    {
        var open = new ConcurrentBag<int>();
        await Task.WhenAll(CommonPorts.Keys.Select(async port =>
        {
            await gate.WaitAsync(ct);
            try
            {
                using var client = new TcpClient(ip.AddressFamily);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(ConnectTimeoutMs);
                await client.ConnectAsync(ip, port, timeout.Token);
                open.Add(port);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // timed out: filtered or nothing listening
            }
            catch (SocketException)
            {
                // refused or unreachable: not open
            }
            finally
            {
                gate.Release();
            }
        }));
        return open.Order().ToList();
    }
}
