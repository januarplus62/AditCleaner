using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Hashing;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Quarantine;

public sealed class QuarantineException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Secure quarantine.
/// - Files are stored XOR-obfuscated with a random per-file key, under a GUID name with a non-executable
///   extension, so they cannot be run (accidentally or by Explorer preview) and are not re-detected by other AVs.
/// - Each record is signed with HMAC-SHA256; the HMAC key is protected with DPAPI on Windows.
///   A tampered record is refused on restore.
/// - Quarantine is a copy-verify-delete transaction: the original is removed only after the quarantined copy
///   has been verified; if removal fails, the copy is rolled back.
/// - Restore verifies the SHA-256 of the decoded data against the record before writing anything.
/// - Files under the Windows directory are refused unless the detection is conclusive (signature/Defender),
///   so a heuristic can never take out a system file.
/// </summary>
public sealed class QuarantineManager
{
    private const string DataExt = ".adq";
    private const string MetaExt = ".adqm";
    private readonly string _dir;
    private readonly byte[] _hmacKey;
    private readonly IAppLogger _log;
    private readonly object _lock = new();

    public string Directory => _dir;

    public QuarantineManager(string directory, IKeyProtector keyProtector, IAppLogger? log = null)
    {
        _dir = directory;
        _log = log ?? NullLogger.Instance;
        System.IO.Directory.CreateDirectory(_dir);
        HardenDirectory(_dir);
        _hmacKey = LoadOrCreateKey(Path.Combine(_dir, "quarantine.key"), keyProtector);
    }

    public IReadOnlyList<QuarantineRecord> List()
    {
        var list = new List<QuarantineRecord>();
        foreach (var meta in System.IO.Directory.EnumerateFiles(_dir, "*" + MetaExt))
        {
            try
            {
                var rec = JsonSerializer.Deserialize<QuarantineRecord>(File.ReadAllText(meta), Json);
                if (rec is not null && !rec.Deleted) list.Add(rec);
            }
            catch (Exception ex) { _log.Warn("Unreadable quarantine record", new { meta, ex.Message }); }
        }
        return list.OrderByDescending(r => r.QuarantinedAt).ToList();
    }

    public bool VerifyRecord(QuarantineRecord rec) =>
        rec.Signature is not null && CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(rec.Signature), Sign(rec));

    /// <summary>Moves a file into quarantine. Call only after the user confirmed the action.</summary>
    public QuarantineRecord QuarantineFile(string path, FileScanResult detection, bool userConfirmedSystemFile = false)
    {
        var top = detection.Findings.OrderByDescending(f => f.Risk).FirstOrDefault();
        bool conclusive = detection.Findings.Any(f => RiskEvaluator.IsConclusive(f));
        return QuarantineFile(path, top?.Title ?? "Dipilih pengguna", top?.ThreatName, detection.Risk,
            top?.Source ?? DetectionSource.Heuristic, conclusive, userConfirmedSystemFile);
    }

    public QuarantineRecord QuarantineFile(string path, string reason, string? threatName, RiskLevel risk,
        DetectionSource source, bool conclusiveDetection, bool userConfirmedSystemFile = false)
    {
        if (path.Contains('!')) throw new QuarantineException("Entri di dalam arsip tidak dapat dikarantina sendiri. Karantina file arsipnya.");
        var info = new FileInfo(path);
        if (!info.Exists) throw new QuarantineException("File tidak ditemukan.");

        if (CriticalPathGuard.IsProtectedSystemPath(info.FullName) && !(conclusiveDetection && userConfirmedSystemFile))
            throw new QuarantineException(
                "File ini berada di folder sistem Windows. Adit Cleaner tidak akan mengarantinanya berdasarkan heuristik. " +
                "Gunakan Microsoft Defender / Windows Security untuk menangani file sistem.");

        lock (_lock)
        {
            var id = Guid.NewGuid();
            string dataPath = Path.Combine(_dir, id.ToString("N") + DataExt);
            string metaPath = Path.Combine(_dir, id.ToString("N") + MetaExt);
            byte[] key = RandomNumberGenerator.GetBytes(32);

            // 1. Copy + encode, hashing the original bytes as they stream through.
            string sha;
            using (var src = FileHasher.OpenForScan(info.FullName))
            using (var dst = new FileStream(dataPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                dst.Write(key); // header: per-file key (obfuscation, not secrecy)
                var buf = new byte[81920];
                long pos = 0;
                int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0)
                {
                    hasher.AppendData(buf, 0, n);
                    Xor(buf.AsSpan(0, n), key, pos);
                    dst.Write(buf, 0, n);
                    pos += n;
                }
                sha = Convert.ToHexStringLower(hasher.GetHashAndReset());
            }

            // 2. Verify the stored copy decodes to the same bytes.
            if (!string.Equals(DecodeHash(dataPath), sha, StringComparison.Ordinal))
            {
                TryDelete(dataPath);
                throw new QuarantineException("Verifikasi salinan karantina gagal; file asli tidak diubah.");
            }

            var rec = new QuarantineRecord
            {
                Id = id,
                OriginalPath = info.FullName,
                Sha256 = sha,
                SizeBytes = info.Length,
                DetectionReason = reason,
                ThreatName = threatName,
                Risk = risk,
                Source = source,
                CreationTimeUtc = info.CreationTimeUtc,
                LastWriteTimeUtc = info.LastWriteTimeUtc,
                Attributes = info.Attributes,
            };
            rec.Signature = Convert.ToHexStringLower(Sign(rec));
            File.WriteAllText(metaPath, JsonSerializer.Serialize(rec, Json));

            // 3. Remove the original. Roll back if that fails (e.g. file in use).
            try
            {
                if (info.IsReadOnly) info.IsReadOnly = false;
                File.Delete(info.FullName);
            }
            catch (Exception ex)
            {
                TryDelete(dataPath);
                TryDelete(metaPath);
                throw new QuarantineException($"File asli tidak dapat dihapus ({ex.Message}). Karantina dibatalkan — tidak ada yang berubah.", ex);
            }

            _log.Info("File quarantined", new { rec.Id, rec.OriginalPath, rec.Sha256, rec.DetectionReason });
            return rec;
        }
    }

    /// <summary>Restores a file. If the original path is occupied, restores next to it with a suffix.</summary>
    public string Restore(Guid id, bool overwriteExisting = false)
    {
        lock (_lock)
        {
            var (rec, metaPath, dataPath) = Load(id);
            if (!VerifyRecord(rec)) throw new QuarantineException("Catatan karantina telah dimodifikasi dan tidak dapat dipercaya. Restore ditolak.");
            if (!File.Exists(dataPath)) throw new QuarantineException("Data karantina hilang.");

            if (DecodeHash(dataPath) != rec.Sha256)
                throw new QuarantineException("Integritas data karantina gagal diverifikasi (hash tidak cocok). Restore ditolak.");

            string target = rec.OriginalPath;
            if (File.Exists(target) && !overwriteExisting)
            {
                string dir = Path.GetDirectoryName(target)!, name = Path.GetFileNameWithoutExtension(target), ext = Path.GetExtension(target);
                int i = 1;
                do target = Path.Combine(dir, $"{name} (restored{(i > 1 ? " " + i : "")}){ext}"); while (File.Exists(target) && ++i < 1000);
            }
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(target)!);

            string temp = target + ".adtmp";
            using (var src = File.OpenRead(dataPath))
            using (var dst = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var key = new byte[32];
                src.ReadExactly(key);
                var buf = new byte[81920];
                long pos = 0;
                int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0)
                {
                    Xor(buf.AsSpan(0, n), key, pos);
                    dst.Write(buf, 0, n);
                    pos += n;
                }
            }
            File.Move(temp, target, overwriteExisting);
            try
            {
                File.SetCreationTimeUtc(target, rec.CreationTimeUtc);
                File.SetLastWriteTimeUtc(target, rec.LastWriteTimeUtc);
                File.SetAttributes(target, rec.Attributes);
            }
            catch (Exception ex) { _log.Warn("Could not restore file metadata", new { target, ex.Message }); }

            rec.Restored = true;
            rec.RestoredAt = DateTimeOffset.Now;
            File.WriteAllText(metaPath, JsonSerializer.Serialize(rec, Json));
            TryDelete(dataPath);
            File.Delete(metaPath); // restored items leave the quarantine list; the audit trail keeps the history
            _log.Info("File restored", new { rec.Id, target });
            return target;
        }
    }

    /// <summary>Permanently deletes a quarantined item. Call only after explicit user confirmation.</summary>
    public void DeletePermanently(Guid id)
    {
        lock (_lock)
        {
            var (rec, metaPath, dataPath) = Load(id);
            TryDelete(dataPath);
            TryDelete(metaPath);
            _log.Info("Quarantined file permanently deleted", new { rec.Id, rec.OriginalPath, rec.Sha256 });
        }
    }

    private (QuarantineRecord rec, string metaPath, string dataPath) Load(Guid id)
    {
        string metaPath = Path.Combine(_dir, id.ToString("N") + MetaExt);
        string dataPath = Path.Combine(_dir, id.ToString("N") + DataExt);
        if (!File.Exists(metaPath)) throw new QuarantineException("Item karantina tidak ditemukan.");
        var rec = JsonSerializer.Deserialize<QuarantineRecord>(File.ReadAllText(metaPath), Json)
                  ?? throw new QuarantineException("Catatan karantina rusak.");
        if (rec.Id != id) throw new QuarantineException("Catatan karantina tidak konsisten.");
        return (rec, metaPath, dataPath);
    }

    private static string DecodeHash(string dataPath)
    {
        using var src = File.OpenRead(dataPath);
        var key = new byte[32];
        src.ReadExactly(key);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[81920];
        long pos = 0;
        int n;
        while ((n = src.Read(buf, 0, buf.Length)) > 0)
        {
            Xor(buf.AsSpan(0, n), key, pos);
            hasher.AppendData(buf, 0, n);
            pos += n;
        }
        return Convert.ToHexStringLower(hasher.GetHashAndReset());
    }

    private static void Xor(Span<byte> data, byte[] key, long position)
    {
        for (int i = 0; i < data.Length; i++) data[i] ^= key[(int)((position + i) % key.Length)];
    }

    private byte[] Sign(QuarantineRecord r)
    {
        // Only immutable fields are signed; status flags (restored/deleted) are not security relevant.
        string canonical = string.Join("|", r.Id.ToString("N"), r.OriginalPath, r.Sha256, r.SizeBytes,
            r.QuarantinedAt.ToUnixTimeMilliseconds(), r.DetectionReason, r.ThreatName ?? "", (int)r.Risk, (int)r.Source,
            r.CreationTimeUtc.Ticks, r.LastWriteTimeUtc.Ticks, (int)r.Attributes);
        return HMACSHA256.HashData(_hmacKey, Encoding.UTF8.GetBytes(canonical));
    }

    private static byte[] LoadOrCreateKey(string path, IKeyProtector protector)
    {
        if (File.Exists(path)) return protector.Unprotect(File.ReadAllBytes(path));
        var key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(path, protector.Protect(key));
        return key;
    }

    private void HardenDirectory(string dir)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            // Restrict the quarantine folder to the current user, Administrators and SYSTEM; remove inheritance.
            var di = new DirectoryInfo(dir);
            var sec = new System.Security.AccessControl.DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var rights = System.Security.AccessControl.FileSystemRights.FullControl;
            var inherit = System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit;
            var prop = System.Security.AccessControl.PropagationFlags.None;
            var allow = System.Security.AccessControl.AccessControlType.Allow;
            foreach (var sid in new System.Security.Principal.SecurityIdentifier[]
            {
                System.Security.Principal.WindowsIdentity.GetCurrent().User!,
                new(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null),
                new(System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
            })
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(sid, rights, inherit, prop, allow));
            di.SetAccessControl(sec);
            di.Attributes |= FileAttributes.Hidden;
        }
        catch (Exception ex) { _log.Warn("Could not harden quarantine folder ACL", new { dir, ex.Message }); }
    }

    private static void TryDelete(string p) { try { File.Delete(p); } catch { } }

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };
}

public static class CriticalPathGuard
{
    /// <summary>True for paths inside %WINDIR% (System32, SysWOW64, drivers, …) and the boot files.</summary>
    public static bool IsProtectedSystemPath(string fullPath)
    {
        if (!OperatingSystem.IsWindows()) return false;
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        if (fullPath.StartsWith(win, StringComparison.OrdinalIgnoreCase))
        {
            // Windows\Temp is user-writable junk space, not a system file location.
            return !fullPath.StartsWith(win + "Temp\\", StringComparison.OrdinalIgnoreCase);
        }
        string root = Path.GetPathRoot(fullPath) ?? "";
        string name = Path.GetFileName(fullPath);
        return string.Equals(Path.GetDirectoryName(fullPath)?.TrimEnd('\\') + "\\", root, StringComparison.OrdinalIgnoreCase)
               && (name.Equals("bootmgr", StringComparison.OrdinalIgnoreCase) || name.Equals("pagefile.sys", StringComparison.OrdinalIgnoreCase)
                   || name.Equals("hiberfil.sys", StringComparison.OrdinalIgnoreCase) || name.Equals("swapfile.sys", StringComparison.OrdinalIgnoreCase));
    }
}
