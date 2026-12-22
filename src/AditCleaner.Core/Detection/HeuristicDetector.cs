using System.Text;
using System.Text.RegularExpressions;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;
using AditCleaner.Core.Scripts;

namespace AditCleaner.Core.Detection;

/// <summary>
/// Static heuristics on file names and structure (PE, LNK, PDF, Office). Every rule here is an indicator,
/// not proof; RiskEvaluator never upgrades heuristic-only results to "Malicious".
/// </summary>
public sealed partial class HeuristicDetector(ScriptAnalyzer scriptAnalyzer) : IFileDetector
{
    public string Name => "Heuristic";

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
        ".lnk", ".msi", ".ps1", ".cpl", ".dll", ".sys",
    };

    private static readonly HashSet<string> DocumentLikeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png",
        ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar", ".csv", ".odt",
    };

    private static readonly string[] PackerSections = ["UPX0", "UPX1", ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".themida", ".vmp0", ".vmp1", ".petite", ".nsp0", ".enigma1"];

    public IEnumerable<Finding> Inspect(FileContext ctx)
    {
        var results = new List<Finding>();
        InspectName(ctx, results);
        if (ctx.Content is { } data)
        {
            if (PeFile.LooksLikePe(data)) InspectPe(ctx, data, results);
            else if (ctx.Extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase)) InspectLnk(data, results);
            else if (data.AsSpan().StartsWith("%PDF"u8)) InspectPdf(data, results);
            else InspectOffice(ctx, data, results);
        }
        return results;
    }

    private static void InspectName(FileContext ctx, List<Finding> results)
    {
        if (ctx.FileName.Contains('\u202E'))
        {
            results.Add(H("H-NAME-RTLO", "Nama file memakai karakter pembalik (RTLO)",
                "Karakter Unicode Right-to-Left Override membuat 'gpj.exe' tampil seperti 'exe.jpg'. Hampir selalu dipakai untuk menipu.",
                RiskLevel.High, ThreatCategory.MasqueradingFile));
        }

        var parts = ctx.FileName.Split('.');
        if (parts.Length >= 3 && ExecutableExtensions.Contains("." + parts[^1]) && DocumentLikeExtensions.Contains("." + parts[^2]))
        {
            results.Add(H("H-NAME-DOUBLEEXT", "Ekstensi ganda menyamar sebagai dokumen",
                $"Nama '{ctx.FileName}' tampak seperti file .{parts[^2]} tetapi sebenarnya .{parts[^1]} yang bisa dijalankan.",
                RiskLevel.High, ThreatCategory.MasqueradingFile, "Jangan buka file ini. Karantina."));
        }
        else if (WhitespacePadRegex().IsMatch(ctx.FileName) && ExecutableExtensions.Contains(ctx.Extension))
        {
            results.Add(H("H-NAME-PADDING", "Nama file disisipi banyak spasi",
                "Spasi berderet menyembunyikan ekstensi asli di Windows Explorer.",
                RiskLevel.Medium, ThreatCategory.MasqueradingFile));
        }
    }

    private void InspectPe(FileContext ctx, byte[] data, List<Finding> results)
    {
        if (DocumentLikeExtensions.Contains(ctx.Extension))
        {
            results.Add(H("H-PE-WRONGEXT", "Program Windows dengan ekstensi dokumen/gambar",
                $"Isi file adalah executable (header MZ) tetapi berekstensi {ctx.Extension}.",
                RiskLevel.Medium, ThreatCategory.MasqueradingFile));
        }

        var pe = PeFile.TryParse(data);
        if (pe is null)
        {
            results.Add(H("H-PE-MALFORMED", "Header executable tidak valid",
                "File berawalan MZ tetapi header PE rusak atau dimanipulasi.", RiskLevel.Low, ThreatCategory.Unknown));
            return;
        }

        if (pe.Sections.Count == 0)
            results.Add(H("H-PE-NOSECTIONS", "Executable tanpa section", "Struktur PE tidak lazim; sering hasil manipulasi.",
                RiskLevel.Medium, ThreatCategory.PackedExecutable));

        var wx = pe.Sections.FirstOrDefault(s => s.IsExecutable && s.IsWritable);
        if (wx is not null)
            results.Add(H("H-PE-WX", $"Section '{wx.Name}' writable sekaligus executable",
                "Kode yang bisa menulis ulang dirinya sendiri — ciri packer atau shellcode loader.",
                RiskLevel.Medium, ThreatCategory.PackedExecutable));

        var packer = pe.Sections.FirstOrDefault(s => PackerSections.Contains(s.Name, StringComparer.OrdinalIgnoreCase));
        if (packer is not null)
            results.Add(H("H-PE-PACKER", $"Dikompres dengan packer ({packer.Name})",
                "Packer sah (mis. UPX) juga dipakai malware untuk menyembunyikan kode dari pemindai.",
                RiskLevel.Low, ThreatCategory.PackedExecutable));
        else if (pe.Sections.Any(s => s.IsExecutable && s.Entropy > 7.2 && s.RawSize > 4096))
            results.Add(H("H-PE-ENTROPY", "Section kode berentropi sangat tinggi",
                "Kode yang terenkripsi/terkompresi; isi sebenarnya tidak bisa diperiksa secara statis.",
                RiskLevel.Low, ThreatCategory.PackedExecutable));

        if (pe.EntryPointRva != 0 && pe.Sections.Count > 0)
        {
            var epSec = pe.SectionContainingRva(pe.EntryPointRva);
            if (epSec is null)
                results.Add(H("H-PE-EP-OUTSIDE", "Entry point di luar section",
                    "Titik awal eksekusi tidak berada di section mana pun — struktur tidak lazim.",
                    RiskLevel.Medium, ThreatCategory.PackedExecutable));
            else if (!epSec.IsExecutable)
                results.Add(H("H-PE-EP-NONEXEC", $"Entry point di section non-executable '{epSec.Name}'",
                    "Titik awal eksekusi berada di section data — ciri loader/packer.",
                    RiskLevel.Medium, ThreatCategory.PackedExecutable));
        }

        if (ctx.InUserDropLocation && !pe.HasEmbeddedSignature && !pe.IsDll)
            results.Add(H("H-PE-UNSIGNED-DROP", "Program tanpa tanda tangan digital di folder unduhan/temp",
                "Program yang tidak ditandatangani di Downloads/Temp/Desktop. Banyak software sah juga tidak bertanda tangan — ini informasi, bukan vonis.",
                RiskLevel.Low, ThreatCategory.Unknown));

        if (ctx.Extension.Equals(".scr", StringComparison.OrdinalIgnoreCase) && ctx.InUserDropLocation)
            results.Add(H("H-PE-SCR", "Screensaver (.scr) di folder unduhan",
                "File .scr adalah program penuh. Screensaver kiriman email/unduhan adalah trik malware klasik.",
                RiskLevel.Medium, ThreatCategory.Trojan));
    }

    private void InspectLnk(byte[] data, List<Finding> results)
    {
        // LNK header: size 0x4C + LinkCLSID. We extract printable UTF-16 runs (target path and arguments).
        if (data.Length < 0x4C || data[0] != 0x4C) return;
        var strings = ExtractUtf16Strings(data, 4);
        string joined = string.Join(" ", strings);
        var m = LnkLolbinRegex().Match(joined);
        if (!m.Success) return;

        results.Add(H("H-LNK-CMD", $"Shortcut menjalankan {m.Value}",
            "Shortcut (.lnk) yang menjalankan interpreter perintah. Shortcut berbahaya sering dikirim lewat email/ZIP.",
            RiskLevel.Medium, ThreatCategory.MaliciousScript, excerpt: Trunc(joined, 200)));

        // The command line in the shortcut is analyzed with the script rules (never executed).
        var analysis = scriptAnalyzer.AnalyzeText(joined, ScriptLanguage.ShortcutCommand);
        foreach (var f in analysis.Findings) results.Add(f with { Line = null, Title = "[Shortcut] " + f.Title });
    }

    private static void InspectPdf(byte[] data, List<Finding> results)
    {
        // Name objects may be hex-escaped (/J#61vaScript) — normalize the common escapes first.
        string text = Encoding.Latin1.GetString(data);
        text = HexNameEscapeRegex().Replace(text, m => ((char)Convert.ToInt32(m.Groups[1].Value, 16)).ToString());

        bool js = PdfJsRegex().IsMatch(text);
        bool open = text.Contains("/OpenAction", StringComparison.Ordinal) || text.Contains("/AA", StringComparison.Ordinal);
        if (text.Contains("/Launch", StringComparison.Ordinal))
            results.Add(H("H-PDF-LAUNCH", "PDF berisi aksi /Launch",
                "PDF dapat meminta pembaca menjalankan program eksternal.", RiskLevel.High, ThreatCategory.SuspiciousDocument));
        if (js)
            results.Add(H("H-PDF-JS", open ? "PDF menjalankan JavaScript otomatis saat dibuka" : "PDF berisi JavaScript",
                "JavaScript di PDF jarang dibutuhkan dokumen biasa dan sering dipakai exploit pembaca PDF.",
                open ? RiskLevel.Medium : RiskLevel.Low, ThreatCategory.SuspiciousDocument));
        if (text.Contains("/EmbeddedFile", StringComparison.Ordinal))
            results.Add(H("H-PDF-EMBED", "PDF berisi file tersemat",
                "PDF membawa file lampiran di dalamnya. Periksa sebelum membuka lampiran.",
                RiskLevel.Low, ThreatCategory.SuspiciousDocument));
    }

    private static void InspectOffice(FileContext ctx, byte[] data, List<Finding> results)
    {
        bool ooxmlMacro = data.AsSpan().StartsWith("PK"u8) && data.AsSpan().IndexOf("vbaProject.bin"u8) >= 0;
        bool oleMacro = data.AsSpan().StartsWith(new byte[] { 0xD0, 0xCF, 0x11, 0xE0 })
                        && data.AsSpan().IndexOf(Encoding.Unicode.GetBytes("_VBA_PROJECT")) >= 0;
        if (!ooxmlMacro && !oleMacro) return;

        bool autoExec = AutoExecRegex().IsMatch(Encoding.Latin1.GetString(data));
        results.Add(H("H-OFFICE-MACRO",
            autoExec ? "Dokumen Office dengan macro yang berjalan otomatis" : "Dokumen Office berisi macro VBA",
            "Macro bisa menjalankan kode saat dokumen dibuka. Jangan klik 'Enable Content' untuk dokumen yang tidak Anda harapkan.",
            autoExec ? RiskLevel.Medium : RiskLevel.Low, ThreatCategory.SuspiciousDocument));
    }

    private static List<string> ExtractUtf16Strings(byte[] data, int minLen)
    {
        var list = new List<string>();
        var sb = new StringBuilder();
        for (int i = 0; i + 1 < data.Length; i += 2)
        {
            char c = (char)(data[i] | (data[i + 1] << 8));
            if (c >= 0x20 && c < 0x7F) { sb.Append(c); continue; }
            if (sb.Length >= minLen) list.Add(sb.ToString());
            sb.Clear();
        }
        if (sb.Length >= minLen) list.Add(sb.ToString());
        return list;
    }

    private static Finding H(string id, string title, string expl, RiskLevel risk, ThreatCategory cat,
        string? remediation = null, string? excerpt = null) => new()
    {
        RuleId = id, Title = title, Explanation = expl, Risk = risk, Category = cat,
        Source = DetectionSource.Heuristic, Excerpt = excerpt,
        Remediation = remediation ?? "Tinjau file ini. Jika Anda tidak mengenali asalnya, karantina.",
    };

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n] + "…";

    [GeneratedRegex(@"\s{6,}\.\w{2,4}$")]
    private static partial Regex WhitespacePadRegex();

    [GeneratedRegex(@"\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|conhost)(?:\.exe)?\b", RegexOptions.IgnoreCase)]
    private static partial Regex LnkLolbinRegex();

    [GeneratedRegex(@"#([0-9A-Fa-f]{2})")]
    private static partial Regex HexNameEscapeRegex();

    [GeneratedRegex(@"/(?:JavaScript|JS)\b")]
    private static partial Regex PdfJsRegex();

    [GeneratedRegex(@"(?:AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec|Document_Close)", RegexOptions.IgnoreCase)]
    private static partial Regex AutoExecRegex();
}
