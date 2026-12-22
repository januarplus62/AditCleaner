using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using AditCleaner.Core.Abstractions;

namespace AditCleaner.Core.Updates;

public sealed record AppReleaseInfo(
    Version Version, string Tag, string Name, string? Notes, string HtmlUrl, DateTimeOffset? PublishedAt,
    string? InstallerName, string? InstallerUrl, long? InstallerSize, string? ChecksumUrl);

/// <summary>
/// Checks a GitHub repository's latest release for a newer Adit Cleaner. The release must contain the installer
/// (AditCleanerSetup*.exe) and a SHA256SUMS.txt (or &lt;installer&gt;.sha256) file. The download is only kept when its
/// SHA-256 matches; the caller additionally checks the Authenticode signature before offering to run it.
/// </summary>
public sealed partial class AppUpdater(string downloadDir, Func<Uri, CancellationToken, Task<DownloadResult>>? downloader = null, IAppLogger? log = null)
{
    private readonly Func<Uri, CancellationToken, Task<DownloadResult>> _download = downloader ?? HttpDownloader.DownloadAsync;
    private readonly IAppLogger _log = log ?? NullLogger.Instance;

    [GeneratedRegex(@"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")]
    private static partial Regex RepoRegex();

    public static bool IsValidRepo(string? repo) => repo is not null && RepoRegex().IsMatch(repo.Trim()) && !repo.Contains("..");

    public async Task<AppReleaseInfo> GetLatestAsync(string repo, CancellationToken ct = default)
    {
        if (!IsValidRepo(repo)) throw new ArgumentException("Format repositori harus pemilik/nama, misalnya adit/AditCleaner.");
        var uri = new Uri($"https://api.github.com/repos/{repo.Trim()}/releases/latest");
        var res = await _download(uri, ct).ConfigureAwait(false);
        EnsureHttps(res.FinalUri);
        return ParseRelease(System.Text.Encoding.UTF8.GetString(res.Bytes));
    }

    public static AppReleaseInfo ParseRelease(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        string tag = r.GetProperty("tag_name").GetString() ?? "";
        var version = ParseVersion(tag) ?? throw new InvalidDataException($"Tag rilis '{tag}' bukan nomor versi.");
        string? instName = null, instUrl = null, sumUrl = null, sidecarUrl = null;
        long? size = null;
        if (r.TryGetProperty("assets", out var assets))
        {
            foreach (var a in assets.EnumerateArray())
            {
                string name = a.GetProperty("name").GetString() ?? "";
                string url = a.GetProperty("browser_download_url").GetString() ?? "";
                if (instName is null && name.StartsWith("AditCleanerSetup", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    instName = name; instUrl = url;
                    size = a.TryGetProperty("size", out var s) ? s.GetInt64() : null;
                }
                else if (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) || name.Equals("SHA256SUMS", StringComparison.OrdinalIgnoreCase)) sumUrl = url;
                else if (name.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase)) sidecarUrl = url;
            }
        }
        return new AppReleaseInfo(version, tag, r.TryGetProperty("name", out var n) ? n.GetString() ?? tag : tag,
            r.TryGetProperty("body", out var b) ? b.GetString() : null,
            r.TryGetProperty("html_url", out var h) ? h.GetString() ?? "" : "",
            r.TryGetProperty("published_at", out var p) && p.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(p.GetString(), out var pa) ? pa : null,
            instName, instUrl, size, sumUrl ?? sidecarUrl);
    }

    public static Version? ParseVersion(string tag)
    {
        var m = Regex.Match(tag, @"(\d+)\.(\d+)(?:\.(\d+))?");
        return m.Success ? new Version(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), m.Groups[3].Success ? int.Parse(m.Groups[3].Value) : 0) : null;
    }

    public static bool IsNewer(Version latest, Version current) =>
        new Version(latest.Major, latest.Minor, Math.Max(0, latest.Build)) > new Version(current.Major, current.Minor, Math.Max(0, current.Build));

    /// <summary>Finds "&lt;sha256&gt;  &lt;file&gt;" (sha256sum format) or a bare hash in a sidecar file.</summary>
    public static string? FindChecksum(string text, string fileName)
    {
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var parts = line.Split((char[])[' ', '\t'], 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0 || !Regex.IsMatch(parts[0], "^[0-9a-fA-F]{64}$")) continue;
            if (parts.Length == 1) return parts[0].ToLowerInvariant();
            if (parts[1].TrimStart('*').Trim().Equals(fileName, StringComparison.OrdinalIgnoreCase)) return parts[0].ToLowerInvariant();
        }
        return null;
    }

    /// <summary>Downloads the installer and returns its path only when the SHA-256 matches the published checksum.</summary>
    public async Task<string> DownloadVerifiedAsync(AppReleaseInfo release, CancellationToken ct = default)
    {
        if (release.InstallerUrl is null || release.InstallerName is null)
            throw new InvalidDataException("Rilis ini tidak berisi AditCleanerSetup*.exe.");
        if (release.ChecksumUrl is null)
            throw new InvalidDataException("Rilis ini tidak berisi SHA256SUMS.txt, jadi file tidak dapat diverifikasi. Unduhan dibatalkan.");
        if (Path.GetFileName(release.InstallerName) != release.InstallerName) throw new InvalidDataException("Nama file installer tidak valid.");

        var sums = await _download(new Uri(release.ChecksumUrl), ct).ConfigureAwait(false);
        EnsureHttps(sums.FinalUri);
        var expected = FindChecksum(System.Text.Encoding.UTF8.GetString(sums.Bytes), release.InstallerName)
                       ?? throw new InvalidDataException($"SHA256SUMS tidak memuat {release.InstallerName}.");

        var file = await _download(new Uri(release.InstallerUrl), ct).ConfigureAwait(false);
        EnsureHttps(file.FinalUri);
        string actual = Convert.ToHexStringLower(SHA256.HashData(file.Bytes));
        if (actual != expected)
        {
            _log.Warn("App update checksum mismatch", new { expected, actual });
            throw new InvalidDataException($"SHA-256 tidak cocok (diharapkan {expected[..16]}…, didapat {actual[..16]}…). File dibuang.");
        }
        Directory.CreateDirectory(downloadDir);
        foreach (var old in Directory.GetFiles(downloadDir, "AditCleanerSetup*.exe")) { try { File.Delete(old); } catch (IOException) { } }
        string path = Path.Combine(downloadDir, release.InstallerName);
        await File.WriteAllBytesAsync(path, file.Bytes, ct).ConfigureAwait(false);
        _log.Info("App update downloaded", new { release.Tag, path, actual });
        return path;
    }

    private static void EnsureHttps(Uri u)
    {
        if (u.Scheme != Uri.UriSchemeHttps) throw new InvalidDataException("Server mengalihkan ke alamat tanpa HTTPS; dibatalkan.");
    }
}
