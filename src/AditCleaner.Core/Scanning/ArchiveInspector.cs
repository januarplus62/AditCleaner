using System.IO.Compression;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Scanning;

/// <summary>Limits that stop zip bombs and runaway recursion.</summary>
public sealed record ArchiveLimits
{
    public int MaxDepth { get; init; } = 3;
    public int MaxEntriesPerArchive { get; init; } = 10_000;
    public long MaxEntryBytes { get; init; } = 64L * 1024 * 1024;
    public long MaxTotalBytesPerArchive { get; init; } = 512L * 1024 * 1024;
    /// <summary>Uncompressed/compressed ratio above which an entry is treated as a decompression bomb.</summary>
    public double MaxCompressionRatio { get; init; } = 200;
}

public sealed record ArchiveEntryData(string VirtualPath, string EntryName, byte[] Content, long Length);

/// <summary>
/// Reads ZIP-based archives (zip, jar, docx/xlsx/pptx, apk, nupkg …) entirely in memory.
/// Entries are never written to disk, so path traversal ("../../") in entry names cannot escape anywhere.
/// RAR, 7z and ISO are not supported by the built-in engine; they are reported as skipped so the
/// coverage statement stays honest (Microsoft Defender can be used as a second opinion for them).
/// </summary>
public sealed class ArchiveInspector(ArchiveLimits? limits = null)
{
    private readonly ArchiveLimits _limits = limits ?? new ArchiveLimits();

    private static readonly HashSet<string> ZipExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".jar", ".apk", ".nupkg", ".vsix", ".xpi", ".appx", ".msix",
        ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotm", ".xltm",
    };

    private static readonly HashSet<string> UnsupportedArchiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".rar", ".7z", ".iso", ".img", ".vhd", ".vhdx", ".cab", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    };

    public static bool IsZipLike(string extension, ReadOnlySpan<byte> head) =>
        ZipExtensions.Contains(extension) || (head.Length >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4);

    public static bool IsUnsupportedArchive(string extension) => UnsupportedArchiveExtensions.Contains(extension);

    /// <summary>
    /// Enumerates entries (recursively for nested ZIPs). Problems are reported through <paramref name="onSkip"/>.
    /// </summary>
    public IEnumerable<ArchiveEntryData> Enumerate(Stream zipStream, string containerPath, Action<SkippedItem> onSkip,
        CancellationToken ct, int depth = 1)
    {
        ZipArchive archive;
        try { archive = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: true); }
        catch (InvalidDataException ex)
        {
            onSkip(new SkippedItem(containerPath, SkipReason.CorruptedFile, ex.Message));
            yield break;
        }

        using (archive)
        {
            long total = 0;
            int count = 0;
            foreach (var entry in archive.Entries)
            {
                ct.ThrowIfCancellationRequested();
                if (entry.FullName.EndsWith('/')) continue; // directory
                string vpath = $"{containerPath}!/{entry.FullName}";

                if (++count > _limits.MaxEntriesPerArchive)
                {
                    onSkip(new SkippedItem(containerPath, SkipReason.ArchiveLimitExceeded, $"Lebih dari {_limits.MaxEntriesPerArchive} entri"));
                    yield break;
                }
                if (entry.IsEncrypted)
                {
                    onSkip(new SkippedItem(vpath, SkipReason.EncryptedArchiveEntry, "Entri terenkripsi (password)"));
                    continue;
                }
                if (entry.Length > _limits.MaxEntryBytes)
                {
                    onSkip(new SkippedItem(vpath, SkipReason.TooLarge, $"{entry.Length:N0} byte setelah dekompresi"));
                    continue;
                }
                if (entry.CompressedLength > 0 && (double)entry.Length / entry.CompressedLength > _limits.MaxCompressionRatio)
                {
                    onSkip(new SkippedItem(vpath, SkipReason.ArchiveLimitExceeded, "Rasio kompresi tidak wajar (kemungkinan zip bomb)"));
                    continue;
                }
                if (total + entry.Length > _limits.MaxTotalBytesPerArchive)
                {
                    onSkip(new SkippedItem(containerPath, SkipReason.ArchiveLimitExceeded, "Total ukuran dekompresi melewati batas"));
                    yield break;
                }

                byte[]? content = ReadBounded(entry, _limits.MaxEntryBytes, vpath, onSkip);
                if (content is null) continue;
                total += content.Length;

                yield return new ArchiveEntryData(vpath, entry.FullName, content, content.Length);

                string ext = Path.GetExtension(entry.FullName);
                if (IsZipLike(ext, content))
                {
                    if (depth >= _limits.MaxDepth)
                    {
                        onSkip(new SkippedItem(vpath, SkipReason.ArchiveLimitExceeded, $"Arsip bersarang lebih dari {_limits.MaxDepth} tingkat"));
                        continue;
                    }
                    using var inner = new MemoryStream(content, writable: false);
                    foreach (var nested in Enumerate(inner, vpath, onSkip, ct, depth + 1))
                        yield return nested;
                }
                else if (IsUnsupportedArchive(ext))
                {
                    onSkip(new SkippedItem(vpath, SkipReason.UnsupportedArchiveFormat, ext));
                }
            }
        }
    }

    /// <summary>Reads at most maxBytes; the declared size in the header is not trusted.</summary>
    private static byte[]? ReadBounded(ZipArchiveEntry entry, long maxBytes, string vpath, Action<SkippedItem> onSkip)
    {
        try
        {
            using var s = entry.Open();
            using var ms = new MemoryStream((int)Math.Min(Math.Max(entry.Length, 0), maxBytes));
            var buffer = new byte[81920];
            long read = 0;
            int n;
            while ((n = s.Read(buffer, 0, buffer.Length)) > 0)
            {
                read += n;
                if (read > maxBytes)
                {
                    onSkip(new SkippedItem(vpath, SkipReason.ArchiveLimitExceeded, "Ukuran sebenarnya melebihi header (kemungkinan zip bomb)"));
                    return null;
                }
                ms.Write(buffer, 0, n);
            }
            return ms.ToArray();
        }
        catch (InvalidDataException ex)
        {
            onSkip(new SkippedItem(vpath, SkipReason.CorruptedFile, ex.Message));
            return null;
        }
        catch (NotSupportedException ex)
        {
            onSkip(new SkippedItem(vpath, SkipReason.UnsupportedArchiveFormat, ex.Message));
            return null;
        }
    }
}
