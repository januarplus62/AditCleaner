using System.Security.Cryptography;

namespace AditCleaner.Core.Hashing;

public static class FileHasher
{
    public static string Sha256Hex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static string Sha256Hex(Stream stream) => Convert.ToHexStringLower(SHA256.HashData(stream));

    /// <summary>Hashes a file opened read-only with sharing, so files in use by other programs can still be read.</summary>
    public static async Task<string> Sha256FileAsync(string path, CancellationToken ct = default)
    {
        await using var fs = OpenForScan(path);
        var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// Opens a file for scanning: read-only, sharing read/write/delete, sequential. We never request
    /// write access to files under inspection so the scan cannot corrupt them.
    /// </summary>
    public static FileStream OpenForScan(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.ReadWrite | FileShare.Delete,
        Options = FileOptions.SequentialScan | FileOptions.Asynchronous,
        BufferSize = 81920,
    });
}
