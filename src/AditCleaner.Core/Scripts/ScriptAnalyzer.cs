using System.Text;
using System.Text.RegularExpressions;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Scripts;

/// <summary>Result of analyzing one script: findings with line numbers, plus the decoded text for the viewer.</summary>
public sealed class ScriptAnalysis
{
    public required ScriptLanguage Language { get; init; }
    public required string Text { get; init; }
    public required IReadOnlyList<Finding> Findings { get; init; }
    public int Score => RiskEvaluator.Score(Findings);
    public RiskLevel Risk => RiskEvaluator.FileRisk(Findings);
    public Verdict Verdict => RiskEvaluator.Verdict(Findings);
    public IReadOnlySet<int> FlaggedLines => Findings.Where(f => f.Line is not null).Select(f => f.Line!.Value).ToHashSet();
}

/// <summary>
/// Static script analyzer. Text is only read and pattern-matched — scripts are never executed,
/// evaluated or passed to an interpreter. Base64 payloads are decoded in memory (one level) and re-analyzed.
/// </summary>
public sealed partial class ScriptAnalyzer : IFileDetector
{
    private const int MaxMatchesPerRule = 5;
    private const int MaxTextChars = 4 * 1024 * 1024;
    private readonly IReadOnlyList<ScriptRule> _rules;

    public ScriptAnalyzer(IReadOnlyList<ScriptRule>? rules = null) => _rules = rules ?? ScriptRules.All;

    public string Name => "ScriptAnalyzer";

    public IEnumerable<Finding> Inspect(FileContext ctx)
    {
        var lang = ScriptLanguages.FromExtension(ctx.Extension);
        if (lang == ScriptLanguage.None || ctx.Content is null) return [];
        return Analyze(ctx.Content, lang).Findings;
    }

    public ScriptAnalysis Analyze(ReadOnlySpan<byte> content, ScriptLanguage language)
        => AnalyzeText(ScriptLanguages.DecodeText(content), language);

    public ScriptAnalysis AnalyzeText(string text, ScriptLanguage language)
    {
        if (text.Length > MaxTextChars) text = text[..MaxTextChars];
        var findings = new List<Finding>();
        var lineIndex = new LineIndex(text);
        AnalyzeInto(text, language, lineIndex, findings, lineOffsetLabel: null, depth: 0);
        return new ScriptAnalysis { Language = language, Text = text, Findings = Deduplicate(findings) };
    }

    private void AnalyzeInto(string text, ScriptLanguage language, LineIndex lines, List<Finding> findings,
        int? lineOffsetLabel, int depth)
    {
        var scope = ScriptLanguages.RuleScope(language);
        var tags = new Dictionary<string, int>(StringComparer.Ordinal); // tag -> first line

        foreach (var rule in _rules)
        {
            if ((rule.Languages & scope) == 0) continue;
            int count = 0;
            try
            {
                for (var m = rule.Regex.Match(text); m.Success && count < MaxMatchesPerRule; m = m.NextMatch(), count++)
                {
                    int line = lineOffsetLabel ?? lines.LineOf(m.Index);
                    findings.Add(new Finding
                    {
                        RuleId = rule.Id,
                        Title = depth > 0 ? rule.Title + " (di dalam payload Base64)" : rule.Title,
                        Explanation = rule.Explanation,
                        Risk = depth > 0 ? Bump(rule.Risk) : rule.Risk,
                        Source = DetectionSource.ScriptRule,
                        Category = rule.Category,
                        Line = line,
                        Excerpt = Excerpt(text, m.Index, m.Length),
                        Remediation = rule.Remediation,
                    });
                    foreach (var t in rule.Tags) tags.TryAdd(t, line);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                findings.Add(new Finding
                {
                    RuleId = "ANALYZER-TIMEOUT", Title = "Analisis dihentikan (pola terlalu kompleks)",
                    Explanation = $"Aturan {rule.Id} melewati batas waktu. Teks yang sangat panjang/berulang bisa menandakan obfuskasi.",
                    Risk = RiskLevel.Low, Source = DetectionSource.ScriptRule, Category = ThreatCategory.Obfuscation,
                });
            }
        }

        AddCompositeFindings(tags, findings, depth);
        AddObfuscationHeuristics(text, language, lines, findings, lineOffsetLabel);
        if (depth == 0) AnalyzeBase64Payloads(text, language, lines, findings);
    }

    // Combinations are much stronger evidence than single behaviours.
    private static void AddCompositeFindings(Dictionary<string, int> tags, List<Finding> findings, int depth)
    {
        int before = findings.Count;
        AddCompositeFindingsCore(tags, findings);
        if (depth == 0) return;
        for (int i = before; i < findings.Count; i++)
            findings[i] = findings[i] with { Title = findings[i].Title + " (di dalam payload Base64)" };
    }

    private static void AddCompositeFindingsCore(Dictionary<string, int> tags, List<Finding> findings)
    {
        if (tags.TryGetValue("download", out int dl) && (tags.ContainsKey("execute") || tags.ContainsKey("write-file")))
        {
            findings.Add(new Finding
            {
                RuleId = "COMBO-DL-EXEC", Title = "Download-and-execute",
                Explanation = "Script mengunduh konten dari jaringan DAN menjalankan atau menyimpannya. Ini pola utama dropper/loader malware.",
                Risk = RiskLevel.High, Source = DetectionSource.ScriptRule, Category = ThreatCategory.DownloadExecute,
                Line = dl,
                Remediation = "Jangan jalankan. Karantina kecuali Anda yakin script ini berasal dari sumber tepercaya.",
            });
        }
        if (tags.TryGetValue("stealth", out int st) && tags.ContainsKey("execute") && tags.ContainsKey("obfuscation"))
        {
            findings.Add(new Finding
            {
                RuleId = "COMBO-STEALTH-EXEC", Title = "Eksekusi tersembunyi dan terobfuskasi",
                Explanation = "Menggabungkan jendela tersembunyi/bypass policy dengan kode terobfuskasi yang dieksekusi.",
                Risk = RiskLevel.High, Source = DetectionSource.ScriptRule, Category = ThreatCategory.DefenseEvasion,
                Line = st,
            });
        }
        if (tags.TryGetValue("credential", out int cr) && tags.ContainsKey("exfil"))
        {
            findings.Add(new Finding
            {
                RuleId = "COMBO-STEAL-EXFIL", Title = "Pencurian data dan pengiriman keluar",
                Explanation = "Script membaca data kredensial DAN mengirim data ke luar. Pola infostealer.",
                Risk = RiskLevel.Critical, Source = DetectionSource.ScriptRule, Category = ThreatCategory.CredentialTheft,
                Line = cr,
                Remediation = "Karantina segera. Jika pernah dijalankan, ganti password dan cabut sesi login.",
            });
        }
    }

    private static void AddObfuscationHeuristics(string text, ScriptLanguage language, LineIndex lines,
        List<Finding> findings, int? lineLabel)
    {
        // 1) Extremely long, whitespace-poor lines.
        int lineNo = 0, start = 0;
        for (int i = 0; i <= text.Length; i++)
        {
            if (i < text.Length && text[i] != '\n') continue;
            lineNo++;
            int len = i - start;
            if (len > 3000)
            {
                var span = text.AsSpan(start, len);
                int ws = 0;
                foreach (var ch in span) if (char.IsWhiteSpace(ch)) ws++;
                if (ws < len * 0.02)
                {
                    findings.Add(Obf("OBF-LONGLINE", "Baris sangat panjang tanpa spasi",
                        $"Baris berisi {len:N0} karakter dengan hampir tanpa spasi — ciri kode yang dikompresi atau diobfuskasi.",
                        RiskLevel.Low, lineLabel ?? lineNo, text, start));
                    break;
                }
            }
            start = i + 1;
        }

        // 2) Character-code assembly.
        int charCasts = language.HasFlag(ScriptLanguage.PowerShell) || language == ScriptLanguage.ShortcutCommand
            ? CharCastRegex().Count(text) : 0;
        int fromCharCode = FromCharCodeRegex().Count(text);
        int chr = (language & (ScriptLanguage.VBScript | ScriptLanguage.Html)) != 0 ? ChrRegex().Count(text) : 0;
        int worst = Math.Max(charCasts, Math.Max(fromCharCode, chr));
        if (worst >= 25)
        {
            var m = (charCasts == worst ? CharCastRegex() : fromCharCode == worst ? FromCharCodeRegex() : ChrRegex()).Match(text);
            findings.Add(Obf("OBF-CHARCODE", "String dirakit dari kode karakter",
                $"Ditemukan {worst} konversi kode-karakter (mis. [char]65, Chr(65), fromCharCode). Teknik ini menyembunyikan string dari pemindai.",
                RiskLevel.Medium, lineLabel ?? lines.LineOf(m.Index), text, m.Index));
        }

        // 3) PowerShell backtick / caret obfuscation of keywords (e.g. I`nv`oke-Ex`pression, p^o^w^e^r^s^h^e^l^l).
        if ((language & (ScriptLanguage.PowerShell | ScriptLanguage.Batch | ScriptLanguage.ShortcutCommand)) != 0)
        {
            var m = TickObfRegex().Match(text);
            if (m.Success)
                findings.Add(Obf("OBF-TICKS", "Kata kunci disisipi karakter escape",
                    "Kata perintah dipecah dengan backtick (`) atau caret (^) agar tidak cocok dengan signature.",
                    RiskLevel.Medium, lineLabel ?? lines.LineOf(m.Index), text, m.Index));
        }

        // 4) String reversal tricks.
        var rev = ReverseRegex().Match(text);
        if (rev.Success)
            findings.Add(Obf("OBF-REVERSE", "String dibalik saat runtime",
                "Script membalik string saat dijalankan — sering dipakai untuk menyembunyikan URL atau perintah.",
                RiskLevel.Low, lineLabel ?? lines.LineOf(rev.Index), text, rev.Index));
    }

    private void AnalyzeBase64Payloads(string text, ScriptLanguage language, LineIndex lines, List<Finding> findings)
    {
        int inspected = 0;
        foreach (Match m in Base64BlobRegex().Matches(text))
        {
            if (++inspected > 20) break;
            byte[] raw;
            try { raw = Convert.FromBase64String(PadBase64(m.Value)); }
            catch (FormatException) { continue; }
            if (raw.Length < 24) continue;

            int line = lines.LineOf(m.Index);
            if (raw.Length > 2 && raw[0] == (byte)'M' && raw[1] == (byte)'Z')
            {
                findings.Add(new Finding
                {
                    RuleId = "B64-PE", Title = "File executable tersembunyi dalam Base64",
                    Explanation = "Blok Base64 di-decode menjadi program Windows (header MZ). Script membawa executable tersembunyi.",
                    Risk = RiskLevel.High, Source = DetectionSource.ScriptRule, Category = ThreatCategory.Obfuscation,
                    Line = line, Excerpt = Excerpt(text, m.Index, Math.Min(m.Length, 80)),
                });
                continue;
            }

            string? decoded = TryDecodePrintable(raw);
            if (decoded is null) continue;

            var nested = new List<Finding>();
            // Decoded payloads are usually PowerShell/command lines regardless of the host script language.
            AnalyzeInto(decoded, language | ScriptLanguage.PowerShell | ScriptLanguage.ShortcutCommand,
                new LineIndex(decoded), nested, lineOffsetLabel: line, depth: 1);
            if (nested.Count == 0) continue;

            findings.Add(new Finding
            {
                RuleId = "B64-CODE", Title = "Payload Base64 berisi kode",
                Explanation = "Blok Base64 berisi kode yang di-decode oleh Adit Cleaner (tanpa dijalankan) dan memicu aturan deteksi.",
                Risk = RiskLevel.Medium, Source = DetectionSource.ScriptRule, Category = ThreatCategory.Obfuscation,
                Line = line, Excerpt = Truncate(decoded, 160),
            });
            findings.AddRange(nested);
        }
    }

    private static string? TryDecodePrintable(byte[] raw)
    {
        string text = ScriptLanguages.LooksUtf16Le(raw) ? Encoding.Unicode.GetString(raw) : Encoding.UTF8.GetString(raw);
        int printable = 0;
        foreach (var c in text) if (c is '\r' or '\n' or '\t' || (c >= 0x20 && c < 0x7F)) printable++;
        return printable >= text.Length * 0.9 ? text : null;
    }

    private static string PadBase64(string s) => (s.Length % 4) switch { 2 => s + "==", 3 => s + "=", _ => s };

    private static Finding Obf(string id, string title, string expl, RiskLevel risk, int line, string text, int index) => new()
    {
        RuleId = id, Title = title, Explanation = expl, Risk = risk,
        Source = DetectionSource.ScriptRule, Category = ThreatCategory.Obfuscation,
        Line = line, Excerpt = Excerpt(text, index, 120),
    };

    private static RiskLevel Bump(RiskLevel r) => r >= RiskLevel.High ? r : r + 1;

    private static string Excerpt(string text, int index, int length)
    {
        int len = Math.Min(Math.Max(length, 1), 160);
        len = Math.Min(len, text.Length - index);
        return Truncate(text.Substring(index, len).ReplaceLineEndings(" "), 160);
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";

    /// <summary>Same rule on the same line counts once.</summary>
    private static List<Finding> Deduplicate(List<Finding> list) =>
        list.GroupBy(f => (f.RuleId, f.Line)).Select(g => g.First())
            .OrderBy(f => f.Line ?? int.MaxValue).ThenByDescending(f => f.Risk).ToList();

    [GeneratedRegex(@"\[char\]\s*\d{2,3}", RegexOptions.IgnoreCase)]
    private static partial Regex CharCastRegex();

    [GeneratedRegex(@"fromCharCode\s*\(", RegexOptions.IgnoreCase)]
    private static partial Regex FromCharCodeRegex();

    [GeneratedRegex(@"\bChrW?\s*\(\s*&?H?\w{1,4}\s*\)", RegexOptions.IgnoreCase)]
    private static partial Regex ChrRegex();

    [GeneratedRegex(@"\b\w(?:[`^]\w){3,}", RegexOptions.IgnoreCase)]
    private static partial Regex TickObfRegex();

    [GeneratedRegex(@"(?:\[array\]::Reverse|-join\s*\(\s*\$\w+\[-1\.\.|StrReverse\s*\(|\.split\(\s*['""]{2}\s*\)\.reverse\(\)\.join|\[::-1\])", RegexOptions.IgnoreCase)]
    private static partial Regex ReverseRegex();

    [GeneratedRegex(@"[A-Za-z0-9+/]{80,}={0,2}")]
    private static partial Regex Base64BlobRegex();

    /// <summary>Maps character offsets to 1-based line numbers.</summary>
    private sealed class LineIndex
    {
        private readonly List<int> _starts = [0];
        public LineIndex(string text)
        {
            for (int i = 0; i < text.Length; i++) if (text[i] == '\n') _starts.Add(i + 1);
        }
        public int LineOf(int index)
        {
            int i = _starts.BinarySearch(index);
            return (i >= 0 ? i : ~i - 1) + 1;
        }
    }
}
