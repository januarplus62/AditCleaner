using System.Text;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Detection;

/// <summary>
/// Compact store of known-malware SHA-256 hashes (e.g. from MalwareBazaar): a sorted array of 32-byte values,
/// searched with binary search. One million hashes take 32 MB on disk and in memory.
/// </summary>
public sealed class HashStore
{
    private readonly byte[] _data; // sorted, 32 bytes per entry, unique
    public int Count => _data.Length / 32;
    public string? Version { get; }

    public static HashStore Empty { get; } = new([], null);

    private HashStore(byte[] sortedUnique, string? version)
    {
        _data = sortedUnique;
        Version = version;
    }

    public static HashStore FromHashes(IEnumerable<byte[]> hashes, string? version, int cap = 1_000_000)
    {
        var list = hashes.Where(h => h.Length == 32).Distinct(ByteArrayComparer.Instance).Take(cap).ToList();
        list.Sort(static (a, b) => a.AsSpan().SequenceCompareTo(b));
        var data = new byte[list.Count * 32];
        for (int i = 0; i < list.Count; i++) list[i].CopyTo(data, i * 32);
        return new HashStore(data, version);
    }

    public static HashStore Load(string path, string? version)
    {
        var data = File.ReadAllBytes(path);
        if (data.Length % 32 != 0) throw new InvalidDataException("File hash store rusak (ukuran bukan kelipatan 32).");
        for (int i = 32; i < data.Length; i += 32)
            if (data.AsSpan(i - 32, 32).SequenceCompareTo(data.AsSpan(i, 32)) >= 0) throw new InvalidDataException("File hash store tidak terurut.");
        return new HashStore(data, version);
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tmp = path + ".tmp";
        File.WriteAllBytes(tmp, _data);
        File.Move(tmp, path, overwrite: true);
    }

    public IEnumerable<byte[]> All()
    {
        for (int i = 0; i < _data.Length; i += 32) yield return _data.AsSpan(i, 32).ToArray();
    }

    public bool Contains(string sha256Hex)
    {
        if (sha256Hex.Length != 64 || _data.Length == 0) return false;
        Span<byte> key = stackalloc byte[32];
        try { Convert.FromHexString(sha256Hex, key, out _, out _); }
        catch (FormatException) { return false; }
        int lo = 0, hi = Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >>> 1;
            int c = _data.AsSpan(mid * 32, 32).SequenceCompareTo(key);
            if (c == 0) return true;
            if (c < 0) lo = mid + 1; else hi = mid - 1;
        }
        return false;
    }

    /// <summary>
    /// Parses hash feeds: plain text (one SHA-256 per line) or CSV such as MalwareBazaar's export, where the
    /// header is a comment line naming a "sha256_hash" column. Lines starting with '#' are comments.
    /// </summary>
    public static (List<byte[]> Hashes, int Invalid) ParseFeed(string text)
    {
        var hashes = new List<byte[]>();
        int invalid = 0, column = -1;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('#'))
            {
                var header = SplitCsv(line.TrimStart('#').Trim());
                int idx = header.FindIndex(h => h.Equals("sha256_hash", StringComparison.OrdinalIgnoreCase) || h.Equals("sha256", StringComparison.OrdinalIgnoreCase));
                if (idx >= 0) column = idx;
                continue;
            }
            string? candidate = null;
            if (line.Contains(','))
            {
                var cells = SplitCsv(line);
                candidate = column >= 0 && column < cells.Count ? cells[column] : cells.FirstOrDefault(IsSha256);
            }
            else candidate = line;
            candidate = candidate?.Trim();
            if (candidate is not null && IsSha256(candidate)) hashes.Add(Convert.FromHexString(candidate));
            else invalid++;
        }
        return (hashes, invalid);
    }

    public static bool IsSha256(string s) => s.Length == 64 && s.All(Uri.IsHexDigit);

    private static List<string> SplitCsv(string line)
    {
        var cells = new List<string>();
        var sb = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else sb.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { cells.Add(sb.ToString().Trim()); sb.Clear(); }
            else sb.Append(c);
        }
        cells.Add(sb.ToString().Trim());
        return cells;
    }

    private sealed class ByteArrayComparer : IEqualityComparer<byte[]>
    {
        public static readonly ByteArrayComparer Instance = new();
        public bool Equals(byte[]? x, byte[]? y) => x.AsSpan().SequenceEqual(y);
        public int GetHashCode(byte[] obj) => BitConverter.ToInt32(obj, 0);
    }
}

/// <summary>Detector for downloaded hash feeds. The store can be replaced while scans run.</summary>
public sealed class HashFeedDetector : IFileDetector
{
    private volatile HashStore _store = HashStore.Empty;
    public string Name => "HashFeed";
    public HashStore Store { get => _store; set => _store = value; }

    public IEnumerable<Finding> Inspect(FileContext ctx)
    {
        if (!_store.Contains(ctx.Sha256)) yield break;
        yield return new Finding
        {
            RuleId = "HASHFEED",
            Title = "SHA-256 cocok dengan database malware (MalwareBazaar)",
            Explanation = "Hash file ini identik dengan sampel malware yang dilaporkan di database ancaman yang diunduh lewat Update Center.",
            Risk = RiskLevel.Critical,
            Source = DetectionSource.Hash,
            Category = ThreatCategory.Unknown,
            ThreatName = "Known malware (hash feed)",
            Remediation = "Karantina file ini.",
        };
    }
}

/// <summary>
/// Stable wrapper around the current YARA engine, so the detector list never changes while rules are
/// updated in the background. Swapping disposes the previous engine after in-flight scans finish.
/// </summary>
public sealed class SwitchableYaraEngine : IYaraEngine
{
    private volatile IYaraEngine _inner = new UnavailableYaraEngine();
    private readonly ReaderWriterLockSlim _rw = new();

    public string Name => _inner.Name;
    public bool IsAvailable => _inner.IsAvailable;
    public int LoadedRuleCount => _inner.LoadedRuleCount;
    public IYaraEngine Current => _inner;
    public string? StatusText { get; set; }

    public void Swap(IYaraEngine next)
    {
        IYaraEngine old;
        _rw.EnterWriteLock();
        try { old = _inner; _inner = next; }
        finally { _rw.ExitWriteLock(); }
        (old as IDisposable)?.Dispose();
    }

    public IEnumerable<Finding> Inspect(FileContext context)
    {
        _rw.EnterReadLock();
        try { return _inner.Inspect(context).ToList(); }
        finally { _rw.ExitReadLock(); }
    }
}
