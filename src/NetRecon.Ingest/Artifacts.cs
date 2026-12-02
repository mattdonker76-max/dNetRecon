using System.Security.Cryptography;
using System.Text.Json;
using NetRecon.Core.Model;
using NetRecon.Core.Vendors;

namespace NetRecon.Ingest;

/// <summary>A raw evidence file kept for audit, and its SHA-256.</summary>
public sealed record RawArtifact(string Path, string Sha256);

/// <summary>
/// Keeps the raw output of every scan (schema doc 3.2: raw evidence is never
/// parsed-and-discarded) and fetches the IEEE vendor list.
/// </summary>
public static class Artifacts
{
    /// <summary>Copies an imported file into the artifact store under a unique name.</summary>
    public static RawArtifact Preserve(string sourcePath, string artifactDirectory)
    {
        Directory.CreateDirectory(artifactDirectory);
        var name = $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}"[..24] + "-" + Path.GetFileName(sourcePath);
        var dest = Path.Combine(artifactDirectory, name);
        File.Copy(sourcePath, dest);
        return new RawArtifact(dest, Sha256(dest));
    }

    /// <summary>Writes the sweep's normalized result as JSON evidence.</summary>
    public static RawArtifact WriteSweep(IngestResult result, string artifactDirectory)
    {
        Directory.CreateDirectory(artifactDirectory);
        var dest = Path.Combine(artifactDirectory, $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-sweep-{Guid.NewGuid():N}"[..40] + ".json");
        File.WriteAllText(dest, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
        return new RawArtifact(dest, Sha256(dest));
    }

    public static string Sha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    /// <summary>
    /// Downloads the IEEE OUI list to <paramref name="destination"/>, replacing
    /// it only once the new file has downloaded and parsed successfully.
    /// </summary>
    public static async Task<OuiDatabase> DownloadOuiAsync(string destination, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("dNetRecon/0.1");

        var temp = destination + ".download";
        await using (var source = await http.GetStreamAsync(OuiDatabase.DownloadUrl, ct))
        await using (var file = File.Create(temp))
            await source.CopyToAsync(file, ct);

        var db = OuiDatabase.LoadFile(temp);
        if (db.Count < 1000)
        {
            File.Delete(temp);
            throw new InvalidDataException($"The downloaded vendor list only had {db.Count} entries; keeping the existing one.");
        }

        File.Move(temp, destination, overwrite: true);
        return db;
    }
}
