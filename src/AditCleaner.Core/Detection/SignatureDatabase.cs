using System.Text.Json;
using System.Text.Json.Serialization;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Detection;

/// <summary>
/// Local signature database: exact SHA-256 hashes plus byte-pattern signatures.
/// Loaded from rules/signatures.json. Patterns are stored base64-encoded.
/// </summary>
public sealed class SignatureDatabase
{
    private readonly Dictionary<string, HashEntry> _hashes;
    private readonly List<ContentSignature> _content;

    public string Version { get; }
    public int HashCount => _hashes.Count;
    public int ContentSignatureCount => _content.Count;

    private SignatureDatabase(string version, IEnumerable<HashEntry> hashes, IEnumerable<ContentSignature> content)
    {
        Version = version;
        _hashes = hashes.ToDictionary(h => h.Sha256.ToLowerInvariant(), StringComparer.Ordinal);
        _content = content.ToList();
    }

    public static SignatureDatabase Empty { get; } = new("empty", [], []);

    public static SignatureDatabase LoadFromFile(string path)
    {
        using var fs = File.OpenRead(path);
        return Load(fs);
    }

    public static SignatureDatabase Load(Stream json)
    {
        var doc = JsonSerializer.Deserialize<SignatureFileDto>(json, JsonOptions)
                  ?? throw new InvalidDataException("Signature database is empty.");
        if (doc.Format != 1) throw new InvalidDataException($"Unsupported signature format {doc.Format}.");

        var hashes = (doc.Hashes ?? []).Select(h =>
        {
            if (h.Sha256 is not { Length: 64 } || !h.Sha256.All(Uri.IsHexDigit))
                throw new InvalidDataException($"Invalid SHA-256 in signature DB: '{h.Sha256}'.");
            return new HashEntry(h.Sha256.ToLowerInvariant(), h.Name ?? "Unknown", h.Category, h.Risk);
        });

        var content = (doc.ContentSignatures ?? []).Select(c =>
        {
            var pattern = Convert.FromBase64String(c.PatternBase64 ?? "");
            if (pattern.Length < 8) throw new InvalidDataException($"Signature {c.Id} pattern too short.");
            return new ContentSignature(c.Id ?? "SIG", c.Name ?? "Unknown", c.Category, c.Risk, pattern, c.MaxOffset, c.MaxFileSize);
        });

        return new SignatureDatabase(doc.Version ?? "unknown", hashes, content);
    }

    public HashEntry? LookupHash(string sha256) =>
        _hashes.TryGetValue(sha256.ToLowerInvariant(), out var e) ? e : null;

    public IEnumerable<ContentSignature> MatchContent(ReadOnlySpan<byte> data, long fileLength)
    {
        var hits = new List<ContentSignature>();
        foreach (var sig in _content)
        {
            if (sig.MaxFileSize is { } max && fileLength > max) continue;
            int idx = data.IndexOf(sig.Pattern);
            if (idx < 0) continue;
            if (sig.MaxOffset is { } off && idx > off) continue;
            hits.Add(sig);
        }
        return hits;
    }

    public sealed record HashEntry(string Sha256, string Name, ThreatCategory Category, RiskLevel Risk);

    public sealed record ContentSignature(string Id, string Name, ThreatCategory Category, RiskLevel Risk,
        byte[] Pattern, int? MaxOffset, long? MaxFileSize);

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private sealed class SignatureFileDto
    {
        public int Format { get; set; }
        public string? Version { get; set; }
        public List<HashDto>? Hashes { get; set; }
        public List<ContentDto>? ContentSignatures { get; set; }
    }

    private sealed class HashDto
    {
        public string? Sha256 { get; set; }
        public string? Name { get; set; }
        public ThreatCategory Category { get; set; }
        public RiskLevel Risk { get; set; } = RiskLevel.High;
    }

    private sealed class ContentDto
    {
        public string? Id { get; set; }
        public string? Name { get; set; }
        public ThreatCategory Category { get; set; }
        public RiskLevel Risk { get; set; } = RiskLevel.High;
        public string? PatternBase64 { get; set; }
        public int? MaxOffset { get; set; }
        public long? MaxFileSize { get; set; }
    }
}

/// <summary>Hash and content-signature detector backed by <see cref="SignatureDatabase"/>.</summary>
public sealed class SignatureDetector(SignatureDatabase db) : IFileDetector
{
    public string Name => "Signature";

    public IEnumerable<Finding> Inspect(FileContext ctx)
    {
        if (db.LookupHash(ctx.Sha256) is { } h)
        {
            yield return new Finding
            {
                RuleId = "HASH-" + h.Sha256[..12],
                Title = $"Cocok dengan hash berbahaya: {h.Name}",
                Explanation = "SHA-256 file ini identik dengan entri di database signature lokal.",
                Risk = h.Risk,
                Source = DetectionSource.Hash,
                Category = h.Category,
                ThreatName = h.Name,
                Remediation = "Karantina file ini.",
            };
            yield break; // the hash is conclusive; no need for content signatures of the same file
        }

        if (ctx.Content is null) yield break;
        foreach (var sig in db.MatchContent(ctx.Content, ctx.Length))
        {
            yield return new Finding
            {
                RuleId = sig.Id,
                Title = $"Signature terdeteksi: {sig.Name}",
                Explanation = "Isi file mengandung pola byte yang cocok dengan signature malware yang dikenal.",
                Risk = sig.Risk,
                Source = DetectionSource.ContentSignature,
                Category = sig.Category,
                ThreatName = sig.Name,
                Remediation = "Karantina file ini.",
            };
        }
    }
}
