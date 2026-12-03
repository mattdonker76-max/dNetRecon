using System.Diagnostics;
using System.Text.RegularExpressions;
using Serilog;

namespace NetRecon.Ingest.Nmap;

/// <summary>Where nmap was found, and which version it is.</summary>
public sealed record NmapInstall(string Path, string? Version);

/// <summary>
/// Finds and runs an external nmap.exe. nmap is never bundled (licensing and
/// size); if it is missing the app keeps working and only nmap scans are
/// disabled.
/// </summary>
public static partial class NmapRunner
{
    /// <summary>
    /// Looks for nmap in the user-configured path, then PATH, then the
    /// standard install folders. Returns null when it is not installed.
    /// </summary>
    public static NmapInstall? Locate(string? configuredPath)
    {
        foreach (var candidate in Candidates(configuredPath))
        {
            if (!File.Exists(candidate))
                continue;
            try
            {
                return new NmapInstall(candidate, ReadVersion(candidate));
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
            {
                Log.Warning(ex, "nmap at {Path} exists but would not run", candidate);
            }
        }
        return null;
    }

    private static IEnumerable<string> Candidates(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
            yield return configuredPath.Trim().Trim('"');

        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            string path;
            try
            {
                path = Path.Combine(dir.Trim().Trim('"'), "nmap.exe");
            }
            catch (ArgumentException)
            {
                continue;
            }
            yield return path;
        }

        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Nmap", "nmap.exe");
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Nmap", "nmap.exe");
    }

    private static string? ReadVersion(string path)
    {
        using var p = Process.Start(new ProcessStartInfo(path, "--version")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        }) ?? throw new InvalidOperationException("nmap did not start");

        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit(5000);
        var m = VersionPattern().Match(output);
        return m.Success ? m.Groups[1].Value : null;
    }

    /// <summary>
    /// Runs nmap against one target and writes XML to <paramref name="xmlOutputPath"/>.
    /// The default arguments are a fast TCP scan of the 100 most common ports
    /// with light service detection. Cancelling kills nmap.
    /// </summary>
    public static Task RunAsync(NmapInstall nmap, string target, string xmlOutputPath, IProgress<string>? progress,
        CancellationToken ct) =>
        RunCoreAsync(nmap, [target], xmlOutputPath, progress, ct);

    /// <summary>
    /// Runs nmap against every target in <paramref name="targetListPath"/>
    /// (one spec per line, nmap -iL), for typed targets that may hold several
    /// ranges. The list file is kept with the scan evidence.
    /// </summary>
    public static Task RunListAsync(NmapInstall nmap, string targetListPath, string xmlOutputPath, IProgress<string>? progress,
        CancellationToken ct) =>
        RunCoreAsync(nmap, ["-iL", targetListPath], xmlOutputPath, progress, ct);

    private static async Task RunCoreAsync(NmapInstall nmap, IReadOnlyList<string> targetArgs, string xmlOutputPath,
        IProgress<string>? progress, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(nmap.Path)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var arg in new[] { "-F", "-T4", "-sV", "--version-light", "--stats-every", "5s", "-oX", xmlOutputPath }.Concat(targetArgs))
            psi.ArgumentList.Add(arg);

        Log.Information("Running nmap: {Path} {Args}", nmap.Path, string.Join(' ', psi.ArgumentList));

        using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var stderr = new System.Text.StringBuilder();
        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is { } line && line.Contains("% done", StringComparison.Ordinal))
                progress?.Report(line.Trim());
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null)
                stderr.AppendLine(e.Data);
        };

        if (!process.Start())
            throw new InvalidOperationException("nmap did not start.");
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        try
        {
            await process.WaitForExitAsync(ct);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // Already exited between the cancel and the kill.
            }
            throw;
        }

        if (process.ExitCode != 0)
            throw new InvalidOperationException(
                $"nmap exited with code {process.ExitCode}. {stderr.ToString().Trim()}".Trim());
        if (!File.Exists(xmlOutputPath))
            throw new InvalidOperationException("nmap finished but wrote no XML output.");
    }

    [GeneratedRegex(@"Nmap version ([\d.]+)")]
    private static partial Regex VersionPattern();
}
