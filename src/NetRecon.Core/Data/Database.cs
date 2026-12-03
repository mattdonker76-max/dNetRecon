using Microsoft.Data.Sqlite;
using Serilog;

namespace NetRecon.Core.Data;

/// <summary>
/// The SQLite database: one file, one long-lived connection, schema created
/// and migrated on open.
/// </summary>
/// <remarks>
/// The schema implements network-recon-schema-design.md section 3. DDL is
/// kept portable in spirit: UUIDs as TEXT, timestamps as ISO-8601 TEXT, no
/// SQLite-only column types.
/// </remarks>
public sealed class Database : IDisposable
{
    /// <summary>Bumped whenever a migration step is added to <see cref="Migrate"/>.</summary>
    public const int SchemaVersion = 3;

    public SqliteConnection Connection { get; }

    public string Path { get; }

    private Database(SqliteConnection connection, string path)
    {
        Connection = connection;
        Path = path;
    }

    public static Database Open(string path)
    {
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        connection.Open();

        Exec(connection, "PRAGMA foreign_keys = ON;");
        Exec(connection, "PRAGMA journal_mode = WAL;");

        var db = new Database(connection, path);
        db.Migrate();
        return db;
    }

    private void Migrate()
    {
        var version = Convert.ToInt32(Scalar("PRAGMA user_version;"));
        if (version >= SchemaVersion)
            return;

        Log.Information("Migrating database {Path} from schema {From} to {To}", Path, version, SchemaVersion);

        using var tx = Connection.BeginTransaction();
        if (version < 1)
            Exec(Connection, SchemaV1, tx);
        if (version < 2)
            Exec(Connection, SchemaV2, tx);
        if (version < 3)
            Exec(Connection, SchemaV3, tx);
        Exec(Connection, $"PRAGMA user_version = {SchemaVersion};", tx);
        tx.Commit();
    }

    public SqliteCommand Command(string sql, SqliteTransaction? tx = null)
    {
        var cmd = Connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        return cmd;
    }

    public object? Scalar(string sql, SqliteTransaction? tx = null, params (string Name, object? Value)[] args)
    {
        using var cmd = Command(sql, tx);
        foreach (var (name, value) in args)
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd.ExecuteScalar();
    }

    public int Execute(string sql, SqliteTransaction? tx = null, params (string Name, object? Value)[] args)
    {
        using var cmd = Command(sql, tx);
        foreach (var (name, value) in args)
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd.ExecuteNonQuery();
    }

    private static void Exec(SqliteConnection connection, string sql, SqliteTransaction? tx = null)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        cmd.ExecuteNonQuery();
    }

    public static string NewId() => Guid.NewGuid().ToString();

    public static string Timestamp(DateTimeOffset value) => value.ToUniversalTime().ToString("O");

    public static DateTimeOffset ParseTimestamp(string value) =>
        DateTimeOffset.Parse(value, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind);

    public void Dispose()
    {
        Connection.Dispose();
        // Release the file so tests (and the user) can delete or move it.
        SqliteConnection.ClearAllPools();
    }

    internal const string SchemaV1 = """
        -- 3.2 scan_run: every ingestion event; the evidence anchor.
        CREATE TABLE scan_run (
            scan_run_id          TEXT PRIMARY KEY,
            source_type          TEXT NOT NULL CHECK (source_type IN
                                   ('nmap','arp','scapy','nessus','acas','ad','dns','dhcp','manual')),
            tool_version         TEXT,
            operator             TEXT,
            network              TEXT NOT NULL,
            target_scope         TEXT,
            started_at           TEXT NOT NULL,
            completed_at         TEXT,
            raw_artifact_ref     TEXT,
            raw_artifact_sha256  TEXT
        );

        -- 3.1 device: canonical identity plus the current-best projection.
        CREATE TABLE device (
            device_id               TEXT PRIMARY KEY,
            network                 TEXT NOT NULL,
            authorization_boundary  TEXT,
            status                  TEXT NOT NULL DEFAULT 'active' CHECK (status IN
                                      ('active','stale','retired','decommissioned')),
            first_seen              TEXT,
            last_seen               TEXT,
            best_hostname           TEXT,
            best_fqdn               TEXT,
            best_primary_ip         TEXT,
            best_mac                TEXT,
            best_os                 TEXT,
            best_os_confidence      INTEGER,
            device_role             TEXT NOT NULL DEFAULT 'unknown' CHECK (device_role IN
                                      ('server','workstation','network','printer','appliance','unknown')),
            is_virtual              INTEGER NOT NULL DEFAULT 0,
            is_public_facing        INTEGER NOT NULL DEFAULT 0,
            notes                   TEXT
        );
        CREATE INDEX ix_device_network ON device(network);

        -- 3.3 identifier: how two sightings become one device.
        CREATE TABLE identifier (
            identifier_id  TEXT PRIMARY KEY,
            device_id      TEXT REFERENCES device(device_id),
            id_type        TEXT NOT NULL CHECK (id_type IN
                             ('mac','ipv4','ipv6','hostname','fqdn','netbios','ad_dn','serial','asset_tag')),
            value          TEXT NOT NULL,
            source_type    TEXT NOT NULL,
            confidence     INTEGER NOT NULL DEFAULT 50,
            first_seen     TEXT NOT NULL,
            last_seen      TEXT NOT NULL,
            UNIQUE (device_id, id_type, value, source_type)
        );
        CREATE INDEX ix_identifier_lookup ON identifier(id_type, value);

        -- 3.4 observation: immutable, append-only facts.
        CREATE TABLE observation (
            observation_id  TEXT PRIMARY KEY,
            scan_run_id     TEXT NOT NULL REFERENCES scan_run(scan_run_id),
            device_id       TEXT NOT NULL REFERENCES device(device_id),
            observed_at     TEXT NOT NULL,
            attribute       TEXT NOT NULL,
            value           TEXT,
            confidence      INTEGER
        );
        CREATE INDEX ix_observation_device ON observation(device_id, attribute, observed_at);
        CREATE INDEX ix_observation_run ON observation(scan_run_id);

        -- 3.5 port_service: open ports and service fingerprints.
        CREATE TABLE port_service (
            port_service_id  TEXT PRIMARY KEY,
            scan_run_id      TEXT NOT NULL REFERENCES scan_run(scan_run_id),
            device_id        TEXT NOT NULL REFERENCES device(device_id),
            protocol         TEXT NOT NULL CHECK (protocol IN ('tcp','udp','sctp')),
            port             INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
            state            TEXT NOT NULL CHECK (state IN
                               ('open','filtered','closed','open|filtered','closed|filtered','unfiltered')),
            service_name     TEXT,
            product          TEXT,
            version          TEXT,
            cpe              TEXT,
            banner           TEXT
        );
        CREATE INDEX ix_port_device ON port_service(device_id, scan_run_id);

        -- 3.6 vulnerability: ACAS/Nessus findings. cve holds a JSON array.
        CREATE TABLE vulnerability (
            vuln_id         TEXT PRIMARY KEY,
            device_id       TEXT NOT NULL REFERENCES device(device_id),
            scan_run_id     TEXT NOT NULL REFERENCES scan_run(scan_run_id),
            plugin_id       TEXT,
            cve             TEXT,
            severity        TEXT,
            cvss_base       REAL,
            title           TEXT,
            first_detected  TEXT,
            last_detected   TEXT,
            status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN
                              ('open','mitigated','false_positive','risk_accepted')),
            poam_ref        TEXT
        );
        CREATE INDEX ix_vuln_device ON vulnerability(device_id);

        -- 3.7 network_context: directory and naming authority. dns_records is JSON.
        CREATE TABLE network_context (
            network_context_id     TEXT PRIMARY KEY,
            device_id              TEXT NOT NULL REFERENCES device(device_id),
            scan_run_id            TEXT NOT NULL REFERENCES scan_run(scan_run_id),
            fqdn                   TEXT,
            ad_distinguished_name  TEXT,
            ad_ou                  TEXT,
            dns_records            TEXT,
            dhcp_lease_expiry      TEXT,
            owner_custodian        TEXT
        );

        -- 3.8 merge_log: every identity decision, so each one is defensible.
        CREATE TABLE merge_log (
            merge_log_id         TEXT PRIMARY KEY,
            action               TEXT NOT NULL CHECK (action IN
                                   ('merge','split','manual_override','create','attach','ambiguous')),
            surviving_device_id  TEXT REFERENCES device(device_id),
            merged_device_id     TEXT,
            matched_on           TEXT,
            scan_run_id          TEXT REFERENCES scan_run(scan_run_id),
            decided_by           TEXT NOT NULL,
            decided_at           TEXT NOT NULL,
            rationale            TEXT
        );
        CREATE INDEX ix_merge_log_device ON merge_log(surviving_device_id);

        -- Authorized baseline for rogue-device detection (CLAUDE.md 7.2, schema 8.4).
        CREATE TABLE authorized_baseline (
            baseline_id  TEXT PRIMARY KEY,
            network      TEXT NOT NULL,
            id_type      TEXT NOT NULL CHECK (id_type IN
                           ('mac','hostname','fqdn','serial','asset_tag','ipv4')),
            value        TEXT NOT NULL,
            label        TEXT,
            source       TEXT,
            added_at     TEXT NOT NULL,
            UNIQUE (network, id_type, value)
        );

        -- 3.9 export_mapping: the eMASS hardware-list projection, as a view so
        -- eMASS field changes touch one place.
        CREATE VIEW export_mapping AS
        SELECT
            d.device_id,
            d.network,
            COALESCE(d.best_hostname, d.best_fqdn, d.best_primary_ip) AS asset_name,
            d.best_primary_ip   AS ip_address,
            d.best_mac          AS mac_address,
            d.is_virtual        AS is_virtual,
            d.is_public_facing  AS public_facing,
            d.best_os           AS os_version,
            d.device_role       AS device_role,
            d.status            AS status,
            d.last_seen         AS last_seen
        FROM device d
        WHERE d.status NOT IN ('retired','decommissioned');
        """;

    /// <summary>
    /// v3: who added each approved-list entry, and an append-only log of every
    /// approval and removal (CM-8(3) evidence).
    /// </summary>
    internal const string SchemaV3 = """
        ALTER TABLE authorized_baseline ADD COLUMN added_by TEXT;

        CREATE TABLE baseline_log (
            log_id      TEXT PRIMARY KEY,
            network     TEXT NOT NULL,
            action      TEXT NOT NULL CHECK (action IN ('add','remove')),
            id_type     TEXT NOT NULL,
            value       TEXT NOT NULL,
            label       TEXT,
            source      TEXT,
            changed_by  TEXT,
            changed_at  TEXT NOT NULL
        );
        CREATE INDEX ix_baseline_log_network ON baseline_log(network, changed_at);
        """;

    /// <summary>
    /// v2: authorization attestation on each scan, the export log, and the
    /// device columns that manual inventory edits project into.
    /// </summary>
    internal const string SchemaV2 = """
        -- 1 when the operator ticked "I am authorized to assess this target".
        -- Who and when are the run's operator and started_at.
        ALTER TABLE scan_run ADD COLUMN authorization_attested INTEGER NOT NULL DEFAULT 0;

        -- Projection columns fed by manual edits (manual outranks every scanner).
        ALTER TABLE device ADD COLUMN asset_name TEXT;
        ALTER TABLE device ADD COLUMN manufacturer TEXT;
        ALTER TABLE device ADD COLUMN model TEXT;
        -- Comma-separated attribute keys that currently hold a manual value.
        ALTER TABLE device ADD COLUMN edited_fields TEXT;

        -- Every file handed to someone else (scan target lists, inventory
        -- exports): what, when, by whom, how many, and its hash.
        CREATE TABLE export_log (
            export_id     TEXT PRIMARY KEY,
            kind          TEXT NOT NULL,
            network       TEXT NOT NULL,
            exported_by   TEXT,
            exported_at   TEXT NOT NULL,
            file_path     TEXT NOT NULL,
            item_count    INTEGER NOT NULL,
            sha256        TEXT,
            filter        TEXT
        );
        CREATE INDEX ix_export_log_network ON export_log(network, exported_at);

        -- The eMASS projection now prefers the asset name an owner assigned.
        DROP VIEW export_mapping;
        CREATE VIEW export_mapping AS
        SELECT
            d.device_id,
            d.network,
            COALESCE(d.asset_name, d.best_hostname, d.best_fqdn, d.best_primary_ip) AS asset_name,
            d.best_primary_ip   AS ip_address,
            d.best_mac          AS mac_address,
            d.is_virtual        AS is_virtual,
            d.is_public_facing  AS public_facing,
            d.best_os           AS os_version,
            d.device_role       AS device_role,
            d.manufacturer      AS manufacturer,
            d.model             AS model,
            d.status            AS status,
            d.last_seen         AS last_seen
        FROM device d
        WHERE d.status NOT IN ('retired','decommissioned');
        """;
}
