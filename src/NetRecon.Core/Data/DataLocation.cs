namespace NetRecon.Core.Data;

/// <summary>
/// Where the database, logs and artifacts live (CLAUDE.md section 3).
/// </summary>
/// <remarks>
/// Portable mode (the default) keeps everything in a data folder next to the
/// exe, so the app can run from a USB stick and leave nothing behind.
/// Installed mode is switched on by a marker file next to the exe, which an
/// installer drops; the same build then uses %LOCALAPPDATA%\NetRecon.
/// </remarks>
public sealed record DataLocation(string Root, bool IsPortable)
{
    public const string InstalledMarkerFile = "netrecon.installed";

    public string DatabasePath => Path.Combine(Root, "netrecon.db");
    public string LogDirectory => Path.Combine(Root, "logs");
    public string ArtifactDirectory => Path.Combine(Root, "artifacts");
    public string SettingsPath => Path.Combine(Root, "settings.json");
    public string OuiPath => Path.Combine(Root, "oui.csv");

    public static DataLocation Resolve(string exeDirectory)
    {
        var installed = File.Exists(Path.Combine(exeDirectory, InstalledMarkerFile));
        var root = installed
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetRecon")
            : Path.Combine(exeDirectory, "data");

        Directory.CreateDirectory(root);
        return new DataLocation(root, !installed);
    }
}
