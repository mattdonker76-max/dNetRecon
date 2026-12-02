using NetRecon.Core.Data;
using NetRecon.Core.Model;
using NetRecon.Core.Reconciliation;
using static NetRecon.Tests.Sighting;

namespace NetRecon.Tests;

public sealed class ReconcilerTests : IDisposable
{
    private readonly TestDb _t = new();
    private Reconciler Engine(DateTimeOffset? now = null) => new(_t.Db, () => now ?? T0.AddHours(1));

    public void Dispose() => _t.Dispose();

    [Fact]
    public void New_hosts_create_devices_and_log_each_creation()
    {
        var s = Engine().Ingest(Run(
            Host(ip: "10.0.0.5", mac: "AA-BB-CC-00-00-01"),
            Host(ip: "10.0.0.6", mac: "aa:bb:cc:00:00:02")), "LAB");

        Assert.Equal(2, s.DevicesCreated);
        Assert.Equal(0, s.DevicesAttached);
        Assert.Equal(2, _t.Count("device"));
        Assert.Equal(2, _t.Count("merge_log", "action = 'create'"));
    }

    [Fact]
    public void Rescan_attaches_to_the_same_device_by_mac_and_appends_observations()
    {
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01")), "LAB");
        var s = engine.Ingest(Run(T0.AddDays(1), SourceType.Nmap, Host(ip: "10.0.0.5", mac: "AA:BB:CC:00:00:01", at: T0.AddDays(1))), "LAB");

        Assert.Equal(0, s.DevicesCreated);
        Assert.Equal(1, s.DevicesAttached);
        Assert.Equal(1, _t.Count("device"));
        Assert.Equal(2, _t.Count("scan_run"));
        Assert.Equal(2, _t.Count("observation", "attribute = 'state'"));   // immutable: appended, not updated
        Assert.Equal(1, _t.Count("merge_log", "action = 'attach' AND matched_on = 'mac'"));
    }

    [Fact]
    public void Same_mac_on_a_new_ip_is_the_same_device_and_the_projection_follows_the_newest_ip()
    {
        var engine = Engine(T0.AddDays(2));
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01")), "LAB");
        engine.Ingest(Run(T0.AddDays(1), SourceType.Nmap, Host(ip: "10.0.0.77", mac: "aa:bb:cc:00:00:01", at: T0.AddDays(1))), "LAB");

        Assert.Equal(1, _t.Count("device"));
        Assert.Equal("10.0.0.77", _t.Db.Scalar("SELECT best_primary_ip FROM device"));
    }

    [Fact]
    public void Never_merges_on_ip_when_the_macs_differ()
    {
        // DHCP handed 10.0.0.5 to a different box. Same IP, different MAC: two devices.
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01")), "LAB");
        var s = engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:99")), "LAB");

        Assert.Equal(1, s.DevicesCreated);
        Assert.Equal(2, _t.Count("device"));
    }

    [Fact]
    public void Hostname_match_is_rejected_when_the_mac_conflicts()
    {
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01", hostname: "ws-01")), "LAB");
        engine.Ingest(Run(Host(ip: "10.0.0.9", mac: "aa:bb:cc:00:00:02", hostname: "ws-01")), "LAB");

        Assert.Equal(2, _t.Count("device"));
    }

    [Fact]
    public void A_sighting_without_a_mac_attaches_by_hostname()
    {
        // A routed nmap scan sees no MACs; the name still ties it to the known device.
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01", fqdn: "dc01.range.local")), "LAB");
        var s = engine.Ingest(Run(Host(ip: "10.0.0.5", fqdn: "DC01.range.local.")), "LAB");

        Assert.Equal(1, s.DevicesAttached);
        Assert.Equal(1, _t.Count("device"));
        Assert.Equal(1, _t.Count("merge_log", "action = 'attach' AND matched_on = 'fqdn'"));
    }

    [Fact]
    public void An_ip_only_sighting_attaches_but_is_logged_as_a_weak_match()
    {
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01")), "LAB");
        engine.Ingest(Run(Host(ip: "10.0.0.5")), "LAB");

        Assert.Equal(1, _t.Count("device"));
        var rationale = (string)_t.Db.Scalar("SELECT rationale FROM merge_log WHERE matched_on = 'ipv4'")!;
        Assert.Contains("Weak match", rationale);
    }

    [Fact]
    public void Serial_outranks_a_conflicting_weaker_match()
    {
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", hostname: "srv-a", serial: "SN-1")), "LAB");
        engine.Ingest(Run(Host(ip: "10.0.0.6", hostname: "srv-b", serial: "SN-2")), "LAB");

        // NIC swapped and renamed to srv-b, but the serial says this is SN-1.
        engine.Ingest(Run(Host(ip: "10.0.0.6", hostname: "srv-b", serial: "SN-1")), "LAB");

        Assert.Equal(2, _t.Count("device"));
        Assert.Equal(1, _t.Count("merge_log", "action = 'attach' AND matched_on = 'serial'"));
    }

    [Fact]
    public void Matching_two_devices_at_the_same_precedence_is_logged_as_ambiguous()
    {
        // Two existing devices both answer to "nas" (a rename collision). The
        // engine cannot create this state itself, so it is seeded directly.
        var engine = Engine();
        _t.Db.Execute("""
            INSERT INTO device (device_id, network, first_seen, last_seen) VALUES ('d-x', 'LAB', $t, $t);
            INSERT INTO identifier (identifier_id, device_id, id_type, value, source_type, confidence, first_seen, last_seen)
            VALUES ('i-x', 'd-x', 'hostname', 'nas', 'nmap', 70, $t, $t);
            INSERT INTO device (device_id, network, first_seen, last_seen) VALUES ('d-y', 'LAB', $t2, $t2);
            INSERT INTO identifier (identifier_id, device_id, id_type, value, source_type, confidence, first_seen, last_seen)
            VALUES ('i-y', 'd-y', 'hostname', 'nas', 'nmap', 70, $t2, $t2);
            """, null, ("$t", Database.Timestamp(T0)), ("$t2", Database.Timestamp(T0.AddDays(1))));

        var s = engine.Ingest(Run(Host(ip: "10.0.0.50", hostname: "nas")), "LAB");

        Assert.Equal(1, s.Ambiguous);
        Assert.Equal("d-x", _t.Db.Scalar("SELECT surviving_device_id FROM merge_log WHERE action = 'ambiguous'"));
        Assert.Equal("d-y", _t.Db.Scalar("SELECT merged_device_id FROM merge_log WHERE action = 'ambiguous'"));
    }

    [Fact]
    public void Reconciliation_never_crosses_networks()
    {
        var engine = Engine();
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01")), "NIPR");
        var s = engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01")), "DREN");

        Assert.Equal(1, s.DevicesCreated);
        Assert.Equal(2, _t.Count("device"));
    }

    [Fact]
    public void Hosts_without_usable_identifiers_are_skipped_and_reported()
    {
        var bad = new NormalizedHost([new(IdType.Mac, "not-a-mac", SourceType.Nmap, 90)], [], [], []);
        var s = Engine().Ingest(Run(bad, Host(ip: "10.0.0.5")), "LAB");

        Assert.Single(s.Skipped);
        Assert.Equal(1, s.DevicesCreated);
    }

    [Fact]
    public void Hostname_projection_follows_source_authority_not_recency()
    {
        var engine = Engine(T0.AddDays(2));
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01", hostname: "from-dns", nameSource: SourceType.Dns)), "LAB");
        engine.Ingest(Run(T0.AddDays(1), SourceType.Nmap,
            Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01", hostname: "from-nmap", at: T0.AddDays(1))), "LAB");

        Assert.Equal("from-dns", _t.Db.Scalar("SELECT best_hostname FROM device"));
    }

    [Fact]
    public void Projection_sets_os_role_and_virtual_flag()
    {
        Engine().Ingest(Run(Host(ip: "10.0.0.11", mac: "00:1c:14:2a:3b:4c", openPorts: [53, 88, 389, 445],
            os: "Microsoft Windows Server 2019", osConf: 98)), "LAB");

        using var cmd = _t.Db.Command("SELECT best_os, best_os_confidence, device_role, is_virtual FROM device");
        using var r = cmd.ExecuteReader();
        Assert.True(r.Read());
        Assert.Equal("Microsoft Windows Server 2019", r.GetString(0));
        Assert.Equal(98, r.GetInt32(1));
        Assert.Equal(DeviceRole.Server, r.GetString(2));
        Assert.Equal(1, r.GetInt32(3));
    }

    [Fact]
    public void Status_goes_stale_outside_the_freshness_window()
    {
        new Reconciler(_t.Db, () => T0.AddDays(45)).Ingest(Run(Host(ip: "10.0.0.5")), "LAB");
        Assert.Equal(DeviceStatus.Stale, _t.Db.Scalar("SELECT status FROM device"));
    }

    [Fact]
    public void Open_ports_come_from_the_latest_scan_only()
    {
        var engine = Engine(T0.AddDays(2));
        engine.Ingest(Run(Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01", openPorts: [22, 80, 443])), "LAB");
        engine.Ingest(Run(T0.AddDays(1), SourceType.Nmap,
            Host(ip: "10.0.0.5", mac: "aa:bb:cc:00:00:01", openPorts: [22], at: T0.AddDays(1))), "LAB");

        var device = Assert.Single(DeviceQueries.List(_t.Db, "LAB"));
        Assert.Equal(1, device.OpenPortCount);
    }

    [Fact]
    public void Device_list_sorts_ip_addresses_numerically()
    {
        Engine().Ingest(Run(
            Host(ip: "10.10.20.100", mac: "aa:bb:cc:00:00:01"),
            Host(ip: "10.10.20.9", mac: "aa:bb:cc:00:00:02"),
            Host(ip: "10.10.20.25", mac: "aa:bb:cc:00:00:03")), "LAB");

        var ips = DeviceQueries.List(_t.Db, "LAB").Select(d => d.BestPrimaryIp!).ToArray();
        Assert.Equal(["10.10.20.9", "10.10.20.25", "10.10.20.100"], ips);
    }
}
