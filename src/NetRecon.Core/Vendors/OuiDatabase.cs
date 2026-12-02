using NetRecon.Core.Model;

namespace NetRecon.Core.Vendors;

/// <summary>
/// MAC address to manufacturer lookup, from the IEEE's public OUI registry
/// (oui.csv). The file is downloaded on request rather than shipped, so the
/// list stays current and the app does not redistribute it.
/// </summary>
public sealed class OuiDatabase
{
    public const string DownloadUrl = "https://standards-oui.ieee.org/oui/oui.csv";

    private readonly Dictionary<string, string> _byOui;

    private OuiDatabase(Dictionary<string, string> byOui) => _byOui = byOui;

    public static OuiDatabase Empty { get; } = new(new Dictionary<string, string>());

    public int Count => _byOui.Count;

    /// <summary>
    /// Loads oui.csv. Columns: Registry, Assignment, Organization Name,
    /// Organization Address. Malformed lines are skipped, not fatal.
    /// </summary>
    public static OuiDatabase Load(TextReader reader)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var first = true;
        foreach (var fields in Csv.ReadRecords(reader))
        {
            if (first)
            {
                first = false;
                if (fields.Count > 1 && fields[1].Equals("Assignment", StringComparison.OrdinalIgnoreCase))
                    continue;
            }

            if (fields.Count < 3)
                continue;
            var assignment = fields[1].Trim();
            var org = fields[2].Trim();
            if (assignment.Length == 6 && assignment.All(Uri.IsHexDigit) && org.Length > 0)
                map[assignment.ToUpperInvariant()] = org;
        }

        return new OuiDatabase(map);
    }

    public static OuiDatabase LoadFile(string path)
    {
        using var reader = new StreamReader(path);
        return Load(reader);
    }

    /// <summary>The manufacturer for a canonical MAC, or null if unknown.</summary>
    public string? Lookup(string? canonicalMac)
    {
        if (canonicalMac is null || canonicalMac.Length < 8)
            return null;
        if (IdentifierNormalizer.IsLocallyAdministered(canonicalMac))
            return null;
        return _byOui.TryGetValue(IdentifierNormalizer.Oui(canonicalMac), out var org) ? org : null;
    }
}
