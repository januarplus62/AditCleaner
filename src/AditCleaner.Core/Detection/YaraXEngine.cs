using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Detection;

/// <summary>A YARA match with the rule's metadata.</summary>
public sealed record YaraMatch(string Rule, string Namespace, string? Description, int? Score, string? Author);

/// <summary>Result of compiling a rule set.</summary>
public sealed record YaraCompileResult(int RulesCompiled, int RulesSkipped, IReadOnlyList<string> Errors);

/// <summary>
/// YARA engine backed by YARA-X (VirusTotal's Rust implementation of YARA) through its C API (yara_x_capi).
/// The native library ships with the app; if it cannot be loaded the engine honestly reports itself unavailable.
/// Rules are immutable and shared; each thread gets its own scanner. Content is scanned in memory only.
/// </summary>
public sealed partial class YaraXEngine : IYaraEngine, IDisposable
{
    private const string Lib = "yara_x_capi";
    private IntPtr _rules;
    private readonly object _lock = new();
    private readonly ThreadLocal<IntPtr> _scanner;
    private readonly List<IntPtr> _allScanners = new();
    private readonly IAppLogger _log;

    public string Name => "YARA";
    public bool IsAvailable => _rules != IntPtr.Zero;
    public int LoadedRuleCount { get; private set; }
    public string? Version { get; private set; }
    public int TimeoutSeconds { get; init; } = 10;

    private YaraXEngine(IntPtr rules, int count, string? version, IAppLogger? log)
    {
        _rules = rules;
        LoadedRuleCount = count;
        Version = version;
        _log = log ?? NullLogger.Instance;
        _scanner = new ThreadLocal<IntPtr>(CreateScanner, trackAllValues: false);
    }

    /// <summary>True when the native YARA-X library can be loaded on this machine.</summary>
    public static bool NativeAvailable()
    {
        try
        {
            if (yrx_compiler_create(0, out var c) != 0) return false;
            yrx_compiler_destroy(c);
            return true;
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return false;
        }
    }

    // ---------------------------------------------------------------- compile

    /// <summary>
    /// Compiles YARA source. If the whole text does not compile, it is split into individual rules (imports are
    /// kept) and every rule that compiles is kept, so one incompatible rule does not disable thousands of good ones.
    /// </summary>
    public static (byte[]? Serialized, YaraCompileResult Result) Compile(IEnumerable<(string Origin, string Source)> sources, CancellationToken ct = default)
    {
        var errors = new List<string>();
        int skipped = 0;
        if (yrx_compiler_create(0, out var compiler) != 0) throw new InvalidOperationException("YARA-X compiler tidak dapat dibuat: " + LastError());
        try
        {
            foreach (var (origin, source) in sources)
            {
                ct.ThrowIfCancellationRequested();
                // Validate the whole file in a throwaway compiler first: a failed add_source can leave the rules
                // before the error inside the compiler, so a failing file must never touch the main compiler.
                string? wholeError = TryCompileAlone(source, origin);
                if (wholeError is null)
                {
                    if (yrx_compiler_add_source_with_origin(compiler, source, origin) != 0)
                        throw new InvalidOperationException("YARA-X: " + LastError());
                    continue;
                }

                // Whole file failed: fall back to one rule at a time.
                errors.Add($"{origin}: {Trim(wholeError)} — dicoba per aturan");
                var (imports, rules) = SplitRules(source);
                foreach (var (name, text) in rules)
                {
                    ct.ThrowIfCancellationRequested();
                    if (yrx_compiler_add_source_with_origin(compiler, imports + text, origin) != 0)
                    {
                        skipped++;
                        if (errors.Count < 50) errors.Add($"{name}: {Trim(LastError())}");
                    }
                }
            }

            IntPtr rulesPtr = yrx_compiler_build(compiler);
            compiler = IntPtr.Zero; // build consumes the compiler
            if (rulesPtr == IntPtr.Zero) throw new InvalidOperationException("YARA-X gagal membangun aturan: " + LastError());
            try
            {
                int count = yrx_rules_count(rulesPtr);
                if (yrx_rules_serialize(rulesPtr, out var buf) != 0) throw new InvalidOperationException("Serialisasi aturan gagal: " + LastError());
                try
                {
                    var b = Marshal.PtrToStructure<YrxBuffer>(buf);
                    var bytes = new byte[(int)b.Length];
                    Marshal.Copy(b.Data, bytes, 0, bytes.Length);
                    return (bytes, new YaraCompileResult(count, skipped, errors));
                }
                finally { yrx_buffer_destroy(buf); }
            }
            finally { yrx_rules_destroy(rulesPtr); }
        }
        finally
        {
            if (compiler != IntPtr.Zero) yrx_compiler_destroy(compiler);
        }
    }

    private static string? TryCompileAlone(string source, string origin)
    {
        if (yrx_compiler_create(0, out var c) != 0) return LastError();
        try
        {
            return yrx_compiler_add_source_with_origin(c, source, origin) == 0 ? null : LastError();
        }
        finally { yrx_compiler_destroy(c); }
    }

    /// <summary>Loads previously compiled (serialized) rules.</summary>
    public static YaraXEngine Load(byte[] serialized, string? version, IAppLogger? log = null)
    {
        var h = GCHandle.Alloc(serialized, GCHandleType.Pinned);
        try
        {
            if (yrx_rules_deserialize(h.AddrOfPinnedObject(), (nuint)serialized.Length, out var rules) != 0)
                throw new InvalidDataException("Aturan YARA terkompilasi rusak atau versinya tidak cocok: " + LastError());
            return new YaraXEngine(rules, yrx_rules_count(rules), version, log);
        }
        finally { h.Free(); }
    }

    private static readonly Regex RuleStart = new(@"^(?:(?:private|global)\s+)*rule\s+(\w+)", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex ImportLine = new(@"^\s*import\s+""\w+""\s*$", RegexOptions.Multiline | RegexOptions.Compiled);

    /// <summary>Splits a rule file at top-level rule declarations. Imports are returned separately.</summary>
    public static (string Imports, List<(string Name, string Text)> Rules) SplitRules(string source)
    {
        string imports = string.Join("\n", ImportLine.Matches(source).Select(m => m.Value.Trim())) + "\n";
        var starts = RuleStart.Matches(source).Cast<Match>().ToList();
        var list = new List<(string, string)>();
        for (int i = 0; i < starts.Count; i++)
        {
            int from = starts[i].Index, to = i + 1 < starts.Count ? starts[i + 1].Index : source.Length;
            list.Add((starts[i].Groups[1].Value, source[from..to]));
        }
        return (imports, list);
    }

    // ---------------------------------------------------------------- scan

    private IntPtr CreateScanner()
    {
        if (yrx_scanner_create(_rules, out var s) != 0) throw new InvalidOperationException("YARA-X scanner: " + LastError());
        yrx_scanner_set_timeout(s, (ulong)TimeoutSeconds);
        lock (_lock) _allScanners.Add(s);
        return s;
    }

    public unsafe IReadOnlyList<YaraMatch> ScanBytes(ReadOnlySpan<byte> data)
    {
        if (_rules == IntPtr.Zero) return [];
        var scanner = _scanner.Value;
        var matches = new List<YaraMatch>();
        var handle = GCHandle.Alloc(matches);
        try
        {
            yrx_scanner_on_matching_rule(scanner, &OnMatchingRule, GCHandle.ToIntPtr(handle));
            fixed (byte* p = data)
            {
                int rc = yrx_scanner_scan(scanner, (IntPtr)p, (nuint)data.Length);
                if (rc == 4) _log.Warn("YARA scan timed out");          // YRX_SCAN_TIMEOUT
                else if (rc != 0) _log.Warn("YARA scan error", new { rc, error = LastError() });
            }
        }
        finally { handle.Free(); }
        return matches;
    }

    public IEnumerable<Finding> Inspect(FileContext ctx)
    {
        if (ctx.Content is null || !IsAvailable) yield break;
        foreach (var m in ScanBytes(ctx.Content))
        {
            var risk = ScoreToRisk(m.Score);
            yield return new Finding
            {
                RuleId = "YARA-" + m.Rule,
                Title = $"Aturan YARA cocok: {m.Rule}",
                Explanation = (m.Description ?? "Pola file cocok dengan aturan YARA.") + (m.Author is null ? "" : $" (penulis aturan: {m.Author})")
                              + (m.Score is { } s ? $" Skor aturan: {s}/100." : ""),
                Risk = risk,
                Source = DetectionSource.Yara,
                Category = GuessCategory(m.Rule),
                ThreatName = m.Rule,
                Remediation = risk >= RiskLevel.High ? "Karantina file ini." : "Tinjau file ini; aturan dengan skor rendah dapat menghasilkan positif palsu.",
            };
        }
    }

    /// <summary>YARA Forge scores: ≥80 critical, ≥70 high, ≥50 medium, otherwise low. Rules without a score are treated as medium.</summary>
    public static RiskLevel ScoreToRisk(int? score) => score switch
    {
        null => RiskLevel.Medium,
        >= 80 => RiskLevel.Critical,
        >= 70 => RiskLevel.High,
        >= 50 => RiskLevel.Medium,
        _ => RiskLevel.Low,
    };

    private static ThreatCategory GuessCategory(string rule)
    {
        string r = rule.ToUpperInvariant();
        if (r.Contains("RANSOM")) return ThreatCategory.Ransomware;
        if (r.Contains("STEALER") || r.Contains("SPY")) return ThreatCategory.Spyware;
        if (r.Contains("RAT") || r.Contains("BACKDOOR")) return ThreatCategory.Backdoor;
        if (r.Contains("MIMIKATZ") || r.Contains("CRED")) return ThreatCategory.CredentialTheft;
        if (r.Contains("MINER") || r.Contains("COIN")) return ThreatCategory.PotentiallyUnwanted;
        if (r.Contains("WEBSHELL")) return ThreatCategory.Webshell;
        if (r.Contains("LOADER") || r.Contains("DROPPER") || r.Contains("TROJAN")) return ThreatCategory.Trojan;
        if (r.Contains("EICAR")) return ThreatCategory.TestFile;
        return ThreatCategory.Unknown;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnMatchingRule(IntPtr rule, IntPtr userData)
    {
        try
        {
            var list = (List<YaraMatch>)GCHandle.FromIntPtr(userData).Target!;
            string name = Utf8(rule, &RuleIdentifier) ?? "?";
            string ns = Utf8(rule, &RuleNamespace) ?? "default";
            var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var mh = GCHandle.Alloc(meta);
            try { yrx_rule_iter_metadata(rule, &OnMetadata, GCHandle.ToIntPtr(mh)); }
            finally { mh.Free(); }
            int? score = meta.TryGetValue("score", out var sc) && int.TryParse(sc, out var n) ? n : null;
            list.Add(new YaraMatch(name, ns, meta.GetValueOrDefault("description"), score, meta.GetValueOrDefault("author")));
        }
        catch { /* never let an exception cross the native boundary */ }
    }

    private static unsafe int RuleIdentifier(IntPtr rule, out IntPtr ptr, out nuint len) => yrx_rule_identifier(rule, out ptr, out len);
    private static unsafe int RuleNamespace(IntPtr rule, out IntPtr ptr, out nuint len) => yrx_rule_namespace(rule, out ptr, out len);

    private static unsafe string? Utf8(IntPtr rule, delegate*<IntPtr, out IntPtr, out nuint, int> getter)
    {
        if (getter(rule, out var p, out var len) != 0 || p == IntPtr.Zero) return null;
        return Encoding.UTF8.GetString((byte*)p, (int)len);
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct YrxMetadata
    {
        [FieldOffset(0)] public IntPtr Identifier;
        [FieldOffset(8)] public int ValueType;   // 0 i64, 1 f64, 2 bool, 3 string, 4 bytes
        [FieldOffset(16)] public long I64;
        [FieldOffset(16)] public double F64;
        [FieldOffset(16)] public byte Boolean;
        [FieldOffset(16)] public IntPtr String;
        [FieldOffset(16)] public nuint BytesLength;
        [FieldOffset(24)] public IntPtr BytesData;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnMetadata(IntPtr metadata, IntPtr userData)
    {
        try
        {
            var dict = (Dictionary<string, string>)GCHandle.FromIntPtr(userData).Target!;
            var m = Marshal.PtrToStructure<YrxMetadata>(metadata);
            string? key = Marshal.PtrToStringUTF8(m.Identifier);
            if (key is null || dict.ContainsKey(key)) return;
            string? value = m.ValueType switch
            {
                0 => m.I64.ToString(System.Globalization.CultureInfo.InvariantCulture),
                1 => m.F64.ToString(System.Globalization.CultureInfo.InvariantCulture),
                2 => (m.Boolean != 0).ToString(),
                3 => Marshal.PtrToStringUTF8(m.String),
                _ => null,
            };
            if (value is not null) dict[key] = value;
        }
        catch { }
    }

    private static string LastError()
    {
        try { return Marshal.PtrToStringUTF8(yrx_last_error()) ?? "(tanpa pesan)"; }
        catch { return "(tanpa pesan)"; }
    }

    private static string Trim(string s)
    {
        s = s.ReplaceLineEndings(" ");
        return s.Length > 300 ? s[..300] + "…" : s;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            foreach (var s in _allScanners) yrx_scanner_destroy(s);
            _allScanners.Clear();
            if (_rules != IntPtr.Zero) { yrx_rules_destroy(_rules); _rules = IntPtr.Zero; }
        }
    }

    // ---------------------------------------------------------------- P/Invoke (yara_x_capi)

    [StructLayout(LayoutKind.Sequential)]
    private struct YrxBuffer
    {
        public IntPtr Data;
        public nuint Length;
    }

    [LibraryImport(Lib)] private static partial int yrx_compiler_create(uint flags, out IntPtr compiler);
    [LibraryImport(Lib)] private static partial void yrx_compiler_destroy(IntPtr compiler);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] private static partial int yrx_compiler_add_source_with_origin(IntPtr compiler, string src, string origin);
    [LibraryImport(Lib)] private static partial IntPtr yrx_compiler_build(IntPtr compiler);
    [LibraryImport(Lib)] private static partial IntPtr yrx_last_error();
    [LibraryImport(Lib)] private static partial int yrx_rules_serialize(IntPtr rules, out IntPtr buffer);
    [LibraryImport(Lib)] private static partial int yrx_rules_deserialize(IntPtr data, nuint len, out IntPtr rules);
    [LibraryImport(Lib)] private static partial void yrx_rules_destroy(IntPtr rules);
    [LibraryImport(Lib)] private static partial int yrx_rules_count(IntPtr rules);
    [LibraryImport(Lib)] private static partial void yrx_buffer_destroy(IntPtr buffer);
    [LibraryImport(Lib)] private static partial int yrx_scanner_create(IntPtr rules, out IntPtr scanner);
    [LibraryImport(Lib)] private static partial void yrx_scanner_destroy(IntPtr scanner);
    [LibraryImport(Lib)] private static partial int yrx_scanner_set_timeout(IntPtr scanner, ulong seconds);
    [LibraryImport(Lib)] private static unsafe partial int yrx_scanner_on_matching_rule(IntPtr scanner, delegate* unmanaged[Cdecl]<IntPtr, IntPtr, void> callback, IntPtr userData);
    [LibraryImport(Lib)] private static partial int yrx_scanner_scan(IntPtr scanner, IntPtr data, nuint len);
    [LibraryImport(Lib)] private static partial int yrx_rule_identifier(IntPtr rule, out IntPtr ident, out nuint len);
    [LibraryImport(Lib)] private static partial int yrx_rule_namespace(IntPtr rule, out IntPtr ns, out nuint len);
    [LibraryImport(Lib)] private static unsafe partial int yrx_rule_iter_metadata(IntPtr rule, delegate* unmanaged[Cdecl]<IntPtr, IntPtr, void> callback, IntPtr userData);
}
