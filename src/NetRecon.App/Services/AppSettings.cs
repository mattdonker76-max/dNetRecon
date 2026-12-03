using System.IO;
using System.Text.Json;
using Serilog;

namespace NetRecon.App.Services;

/// <summary>User settings, stored as JSON in the data folder.</summary>
public sealed class AppSettings
{
    /// <summary>The network (enclave) label scans are recorded under, e.g. NIPR, DREN, LAB.</summary>
    public string NetworkLabel { get; set; } = "LOCAL";

    /// <summary>Explicit path to nmap.exe, when it is not on PATH or in Program Files.</summary>
    public string? NmapPath { get; set; }

    /// <summary>Whether the built-in sweep also checks common TCP ports.</summary>
    public bool CheckPorts { get; set; } = true;

    /// <summary>The last typed target. The authorization tick is deliberately never saved.</summary>
    public string? CustomTarget { get; set; }

    /// <summary>Whether the target switch was on "Custom target".</summary>
    public bool UseCustomTarget { get; set; }

    /// <summary>Freshness window in days: 7, 30 or 90.</summary>
    public int FreshnessDays { get; set; } = 30;

    /// <summary>Whether the device list is grouped by /24 subnet.</summary>
    public bool GroupBySubnet { get; set; } = true;

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static AppSettings Load(string path)
    {
        if (!File.Exists(path))
            return new AppSettings();
        try
        {
            return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            // A damaged settings file must not stop the app; defaults are safe.
            Log.Warning(ex, "Settings file {Path} unreadable; using defaults", path);
            return new AppSettings();
        }
    }

    public void Save(string path)
    {
        try
        {
            File.WriteAllText(path, JsonSerializer.Serialize(this, Options));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warning(ex, "Could not save settings to {Path}", path);
        }
    }
}
