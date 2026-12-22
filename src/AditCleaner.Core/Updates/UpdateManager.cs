using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Detection;

namespace AditCleaner.Core.Updates;

public enum UpdateKind { YaraRules, HashFeed }
public enum PayloadFormat { ZipOfYara, Yara, HashText }
public enum UpdateStatus { Updated, UpToDate, Failed, RolledBack }

public sealed record UpdateSource
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Description { get; init; }
    public required UpdateKind Kind { get; init; }
    public required PayloadFormat Format { get; init; }
    /// <summary>HTTPS URL. "{AUTH_KEY}" is replaced by the user's key for sources that need one.</summary>
    public required string UrlTemplate { get; init; }
    public bool RequiresAuthKey { get; init; }
    public string? AuthKeyHelp { get; init; }
    public bool EnabledByDefault { get; init; }
    public string License { get; init; } = "";
    public string Publisher { get; init; } = "";
    public long MaxBytes { get; init; } = 100L * 1024 * 1024;
    public int KeepVersions { get; init; } = 3;
    /// <summary>The source publishes no detached signature; integrity rests on HTTPS + content validation.</summary>
    public bool PublisherSigned { get; init; }
}

public sealed record UpdateVersion(string Version, string Sha256, DateTimeOffset DownloadedAt, int Items, int Skipped, string Url);

public sealed record UpdateResult(string SourceId, UpdateStatus Status, string? FromVersion, string? ToVersion, string? Sha256,
    bool ContentVerified, string Message);

public sealed record DownloadResult(byte[] Bytes, Uri FinalUri);

/// <summary>
/// Downloads, validates, versions and rolls back detection content (YARA rules and malware hash feeds).
/// Safety rules: HTTPS only (also after redirects); size limits; archives read in memory with limits; content must
/// parse/compile before it is activated; the previous versions stay on disk for rollback; secrets (auth keys) are
/// never logged or stored in the manifest.
/// </summary>
public sealed class UpdateManager
{
    public static readonly IReadOnlyList<UpdateSource> BuiltInSources =
    [
        new()
        {
            Id = "yara-forge-core",
            Name = "YARA Forge — Core",
            Description = "±5.000 aturan YARA berkualitas tinggi dari puluhan repositori publik, dikurasi dan diuji oleh proyek YARA Forge (false positive rendah).",
            Kind = UpdateKind.YaraRules, Format = PayloadFormat.ZipOfYara,
            UrlTemplate = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
            EnabledByDefault = true, Publisher = "YARAHQ / YARA Forge (GitHub)",
            License = "Lisensi per aturan, dicantumkan di dalam file aturan (sebagian hanya untuk penggunaan non-komersial).",
        },
        new()
        {
            Id = "yara-forge-extended",
            Name = "YARA Forge — Extended",
            Description = "Kumpulan aturan yang lebih besar (lebih banyak deteksi, kemungkinan false positive lebih tinggi). Opsional.",
            Kind = UpdateKind.YaraRules, Format = PayloadFormat.ZipOfYara,
            UrlTemplate = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-extended.zip",
            EnabledByDefault = false, Publisher = "YARAHQ / YARA Forge (GitHub)",
            License = "Lisensi per aturan, dicantumkan di dalam file aturan.",
        },
        new()
        {
            Id = "malwarebazaar-recent",
            Name = "MalwareBazaar — hash malware terbaru",
            Description = "SHA-256 sampel malware yang dilaporkan dalam 48 jam terakhir oleh abuse.ch. Setiap pembaruan ditambahkan ke database lokal (riwayat ±30 pembaruan).",
            Kind = UpdateKind.HashFeed, Format = PayloadFormat.HashText,
            UrlTemplate = "https://mb-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv",
            RequiresAuthKey = true,
            AuthKeyHelp = "Butuh Auth-Key gratis dari https://auth.abuse.ch (login dengan akun X/LinkedIn/GitHub/Google).",
            EnabledByDefault = false, Publisher = "abuse.ch MalwareBazaar", KeepVersions = 30, MaxBytes = 200L * 1024 * 1024,
            License = "Data abuse.ch, lihat syarat penggunaan di abuse.ch.",
        },
    ];

    private readonly string _root;
    private readonly string _builtinYaraDir;
    private readonly Func<Uri, CancellationToken, Task<DownloadResult>> _download;
    private readonly Func<string, string?> _authKey;
    private readonly IAppLogger _log;
    private readonly object _lock = new();

    public IReadOnlyList<UpdateSource> Sources { get; }
    public string Root => _root;

    public UpdateManager(string root, string builtinYaraDir, Func<string, string?> authKeyProvider,
        Func<Uri, CancellationToken, Task<DownloadResult>>? downloader = null, IAppLogger? log = null,
        IReadOnlyList<UpdateSource>? sources = null)
    {
        _root = root;
        _builtinYaraDir = builtinYaraDir;
        _authKey = authKeyProvider;
        _download = downloader ?? HttpDownloader.DownloadAsync;
        _log = log ?? NullLogger.Instance;
        Sources = sources ?? BuiltInSources;
        Directory.CreateDirectory(_root);
    }

    private string SourceDir(string id) => Path.Combine(_root, "sources", id);
    private string ActivePath => Path.Combine(_root, "active.json");

    // ---------------------------------------------------------------- state

    public IReadOnlyList<UpdateVersion> Versions(string sourceId)
    {
        var dir = SourceDir(sourceId);
        if (!Directory.Exists(dir)) return [];
        var list = new List<UpdateVersion>();
        foreach (var d in Directory.GetDirectories(dir))
        {
            var m = Path.Combine(d, "manifest.json");
            if (!File.Exists(m)) continue;
            try { if (JsonSerializer.Deserialize<UpdateVersion>(File.ReadAllText(m), Json) is { } v) list.Add(v); }
            catch (JsonException) { }
        }
        return list.OrderByDescending(v => v.DownloadedAt).ToList();
    }

    public string? ActiveVersion(string sourceId) => ReadActive().GetValueOrDefault(sourceId);

    public UpdateVersion? ActiveInfo(string sourceId) =>
        ActiveVersion(sourceId) is { } v ? Versions(sourceId).FirstOrDefault(x => x.Version == v) : null;

    private Dictionary<string, string> ReadActive()
    {
        try { return File.Exists(ActivePath) ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(ActivePath)) ?? new() : new(); }
        catch (JsonException) { return new(); }
    }

    private void WriteActive(Dictionary<string, string> a)
    {
        string tmp = ActivePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(a, Json));
        File.Move(tmp, ActivePath, overwrite: true);
    }

    // ---------------------------------------------------------------- update

    public async Task<UpdateResult> UpdateAsync(string sourceId, CancellationToken ct = default)
    {
        var src = Sources.FirstOrDefault(s => s.Id == sourceId) ?? throw new ArgumentException("Sumber tidak dikenal: " + sourceId);
        string? from = ActiveVersion(sourceId);
        try
        {
            string url = src.UrlTemplate;
            if (src.RequiresAuthKey)
            {
                var key = _authKey(src.Id);
                if (string.IsNullOrWhiteSpace(key))
                    return new(sourceId, UpdateStatus.Failed, from, null, null, false, "Auth-Key belum diisi. " + src.AuthKeyHelp);
                url = url.Replace("{AUTH_KEY}", Uri.EscapeDataString(key.Trim()));
            }
            var uri = new Uri(url);
            if (uri.Scheme != Uri.UriSchemeHttps) return new(sourceId, UpdateStatus.Failed, from, null, null, false, "Ditolak: hanya HTTPS yang diizinkan.");

            var dl = await _download(uri, ct).ConfigureAwait(false);
            if (dl.FinalUri.Scheme != Uri.UriSchemeHttps)
                return new(sourceId, UpdateStatus.Failed, from, null, null, false, "Ditolak: server mengalihkan ke koneksi tidak terenkripsi.");
            if (dl.Bytes.LongLength > src.MaxBytes)
                return new(sourceId, UpdateStatus.Failed, from, null, null, false, $"Ditolak: ukuran unduhan melebihi batas {src.MaxBytes / (1024 * 1024)} MB.");

            string sha = Convert.ToHexStringLower(SHA256.HashData(dl.Bytes));
            if (ActiveInfo(sourceId) is { } cur && cur.Sha256 == sha)
                return new(sourceId, UpdateStatus.UpToDate, from, from, sha, true, "Sudah versi terbaru.");

            // Validate content before anything is activated.
            int items, skipped;
            string payloadName;
            if (src.Kind == UpdateKind.YaraRules)
            {
                var sources = ExtractYara(dl.Bytes, src.Format).ToList();
                if (sources.Count == 0) return Fail("Arsip tidak berisi file aturan YARA.");
                var (ser, res) = await Task.Run(() => YaraXEngine.Compile(sources.Select(s => (src.Id + "/" + s.Name, s.Text)), ct), ct).ConfigureAwait(false);
                if (ser is null || res.RulesCompiled == 0) return Fail("Tidak ada aturan yang berhasil di-compile: " + string.Join("; ", res.Errors.Take(3)));
                items = res.RulesCompiled;
                skipped = res.RulesSkipped;
                payloadName = src.Format == PayloadFormat.ZipOfYara ? "payload.zip" : "payload.yar";
            }
            else
            {
                var (hashes, invalid) = HashStore.ParseFeed(Encoding.UTF8.GetString(dl.Bytes));
                if (hashes.Count == 0) return Fail("Data tidak berisi hash SHA-256 yang valid (periksa Auth-Key).");
                if (invalid > hashes.Count / 5) return Fail($"Terlalu banyak baris tidak valid ({invalid}); data ditolak.");
                items = hashes.Count;
                skipped = invalid;
                payloadName = "payload.txt";
            }

            string version = $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{sha[..8]}";
            lock (_lock)
            {
                string dir = Path.Combine(SourceDir(sourceId), version);
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(Path.Combine(dir, payloadName), dl.Bytes);
                // The manifest records the URL without the auth key.
                var manifest = new UpdateVersion(version, sha, DateTimeOffset.Now, items, skipped, src.UrlTemplate);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), JsonSerializer.Serialize(manifest, Json));
                var active = ReadActive();
                active[sourceId] = version;
                WriteActive(active);
                Prune(src);
            }
            _log.Info("Update applied", new { sourceId, version, sha, items, skipped });
            return new(sourceId, UpdateStatus.Updated, from, version, sha, true,
                src.Kind == UpdateKind.YaraRules ? $"{items:N0} aturan aktif" + (skipped > 0 ? $", {skipped} aturan dilewati (tidak kompatibel)" : "")
                    : $"{items:N0} hash diterima");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log.Warn("Update failed", new { sourceId, ex.Message });
            return Fail(Redact(ex.Message, src));
        }

        UpdateResult Fail(string msg) => new(sourceId, UpdateStatus.Failed, from, null, null, false, msg);
    }

    private string Redact(string message, UpdateSource src)
    {
        var key = src.RequiresAuthKey ? _authKey(src.Id) : null;
        return string.IsNullOrEmpty(key) ? message : message.Replace(key, "***").Replace(Uri.EscapeDataString(key), "***");
    }

    /// <summary>Re-activates the version before the current one. The newer version stays on disk.</summary>
    public UpdateResult Rollback(string sourceId)
    {
        lock (_lock)
        {
            var versions = Versions(sourceId);
            var active = ReadActive();
            string? cur = active.GetValueOrDefault(sourceId);
            int idx = versions.ToList().FindIndex(v => v.Version == cur);
            if (idx < 0 || idx + 1 >= versions.Count)
                return new(sourceId, UpdateStatus.Failed, cur, null, null, false, "Tidak ada versi sebelumnya untuk dikembalikan.");
            var prev = versions[idx + 1];
            active[sourceId] = prev.Version;
            WriteActive(active);
            _log.Info("Update rolled back", new { sourceId, from = cur, to = prev.Version });
            return new(sourceId, UpdateStatus.RolledBack, cur, prev.Version, prev.Sha256, true, $"Dikembalikan ke versi {prev.Version}.");
        }
    }

    /// <summary>Deactivates a source (its files stay for later re-activation).</summary>
    public void Deactivate(string sourceId)
    {
        lock (_lock)
        {
            var a = ReadActive();
            if (a.Remove(sourceId)) WriteActive(a);
        }
    }

    private void Prune(UpdateSource src)
    {
        var active = ReadActive().GetValueOrDefault(src.Id);
        foreach (var old in Versions(src.Id).Skip(src.KeepVersions))
        {
            if (old.Version == active) continue;
            try { Directory.Delete(Path.Combine(SourceDir(src.Id), old.Version), true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    // ---------------------------------------------------------------- build active content

    /// <summary>
    /// Compiles built-in rules plus the active version of every enabled YARA source. A compiled cache is reused
    /// when nothing changed, so start-up does not recompile thousands of rules.
    /// </summary>
    public (YaraXEngine? Engine, string Status) BuildYara(IReadOnlyCollection<string> enabledSources, IAppLogger? log = null, CancellationToken ct = default)
    {
        if (!YaraXEngine.NativeAvailable()) return (null, "Library YARA-X tidak dapat dimuat di komputer ini.");

        var parts = new List<(string Origin, string Text)>();
        var keyParts = new List<string>();
        if (Directory.Exists(_builtinYaraDir))
            foreach (var f in Directory.GetFiles(_builtinYaraDir, "*.yar").OrderBy(f => f))
            {
                var t = File.ReadAllText(f);
                parts.Add(("builtin/" + Path.GetFileName(f), t));
                keyParts.Add("builtin:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(t)))[..16]);
            }
        foreach (var src in Sources.Where(s => s.Kind == UpdateKind.YaraRules && enabledSources.Contains(s.Id)))
        {
            var info = ActiveInfo(src.Id);
            if (info is null) continue;
            var payload = Directory.GetFiles(Path.Combine(SourceDir(src.Id), info.Version), "payload.*").FirstOrDefault();
            if (payload is null) continue;
            foreach (var (name, text) in ExtractYara(File.ReadAllBytes(payload), src.Format))
                parts.Add((src.Id + "/" + name, text));
            keyParts.Add($"{src.Id}:{info.Version}");
        }
        if (parts.Count == 0) return (null, "Tidak ada aturan YARA.");

        string key = string.Join("|", keyParts);
        string cacheDir = Path.Combine(_root, "yara");
        string bin = Path.Combine(cacheDir, "compiled.bin"), meta = Path.Combine(cacheDir, "compiled.key");
        try
        {
            if (File.Exists(bin) && File.Exists(meta) && File.ReadAllText(meta) == key)
            {
                var cached = YaraXEngine.Load(File.ReadAllBytes(bin), key, log);
                return (cached, $"{cached.LoadedRuleCount:N0} aturan YARA aktif");
            }
        }
        catch (Exception ex) { _log.Warn("YARA cache invalid, recompiling", new { ex.Message }); }

        var (ser, res) = YaraXEngine.Compile(parts, ct);
        if (ser is null) return (null, "Compile aturan YARA gagal.");
        Directory.CreateDirectory(cacheDir);
        File.WriteAllBytes(bin + ".tmp", ser);
        File.Move(bin + ".tmp", bin, overwrite: true);
        File.WriteAllText(meta, key);
        var engine = YaraXEngine.Load(ser, key, log);
        return (engine, $"{engine.LoadedRuleCount:N0} aturan YARA aktif" + (res.RulesSkipped > 0 ? $" ({res.RulesSkipped} dilewati)" : ""));
    }

    /// <summary>Union of the retained versions of every enabled hash feed (newest first, capped).</summary>
    public HashStore BuildHashStore(IReadOnlyCollection<string> enabledSources, int cap = 1_000_000)
    {
        var all = new List<byte[]>();
        var versions = new List<string>();
        foreach (var src in Sources.Where(s => s.Kind == UpdateKind.HashFeed && enabledSources.Contains(s.Id)))
        {
            if (ActiveVersion(src.Id) is not { } active) continue;
            // Active version and the versions before it (rollback excludes newer ones).
            var vs = Versions(src.Id).SkipWhile(v => v.Version != active).ToList();
            foreach (var v in vs)
            {
                var payload = Path.Combine(SourceDir(src.Id), v.Version, "payload.txt");
                if (!File.Exists(payload)) continue;
                all.AddRange(HashStore.ParseFeed(File.ReadAllText(payload)).Hashes);
                if (all.Count >= cap) break;
            }
            versions.Add($"{src.Id}:{active}");
        }
        return HashStore.FromHashes(all, string.Join("|", versions), cap);
    }

    // ---------------------------------------------------------------- helpers

    public static IEnumerable<(string Name, string Text)> ExtractYara(byte[] payload, PayloadFormat format)
    {
        if (format == PayloadFormat.Yara)
        {
            yield return ("rules.yar", Encoding.UTF8.GetString(payload));
            yield break;
        }
        using var zip = new ZipArchive(new MemoryStream(payload, writable: false), ZipArchiveMode.Read);
        long total = 0;
        foreach (var e in zip.Entries)
        {
            if (!(e.FullName.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || e.FullName.EndsWith(".yara", StringComparison.OrdinalIgnoreCase))) continue;
            if (e.Length > 300L * 1024 * 1024 || (total += e.Length) > 600L * 1024 * 1024) throw new InvalidDataException("Arsip aturan terlalu besar.");
            using var s = e.Open();
            using var r = new StreamReader(s, Encoding.UTF8);
            yield return (Path.GetFileName(e.FullName), r.ReadToEnd());
        }
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
}

/// <summary>HTTPS downloader with a size cap and a clear User-Agent. Sends no data other than the request itself.</summary>
public static class HttpDownloader
{
    private static readonly HttpClient Client = Create();

    private static HttpClient Create()
    {
        var h = new SocketsHttpHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 5, AutomaticDecompression = System.Net.DecompressionMethods.All };
        var c = new HttpClient(h) { Timeout = TimeSpan.FromMinutes(10) };
        c.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AditCleaner", typeof(HttpDownloader).Assembly.GetName().Version?.ToString(3) ?? "1"));
        return c;
    }

    public static async Task<DownloadResult> DownloadAsync(Uri uri, CancellationToken ct)
    {
        using var resp = await Client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException($"Server menjawab {(int)resp.StatusCode} {resp.ReasonPhrase}"
                + ((int)resp.StatusCode is 401 or 403 ? " — periksa Auth-Key." : ""));
        const long cap = 300L * 1024 * 1024;
        if (resp.Content.Headers.ContentLength is > cap) throw new InvalidDataException("Unduhan terlalu besar.");
        await using var s = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buf = new byte[81920];
        int n;
        while ((n = await s.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            ms.Write(buf, 0, n);
            if (ms.Length > cap) throw new InvalidDataException("Unduhan terlalu besar.");
        }
        return new DownloadResult(ms.ToArray(), resp.RequestMessage?.RequestUri ?? uri);
    }
}
