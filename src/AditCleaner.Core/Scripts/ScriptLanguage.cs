using System.Text;

namespace AditCleaner.Core.Scripts;

[Flags]
public enum ScriptLanguage
{
    None = 0,
    PowerShell = 1 << 0,
    JavaScript = 1 << 1,
    VBScript = 1 << 2,
    Batch = 1 << 3,
    Python = 1 << 4,
    Php = 1 << 5,
    Html = 1 << 6,
    Registry = 1 << 7,
    /// <summary>Command line text extracted from a .lnk shortcut.</summary>
    ShortcutCommand = 1 << 8,

    WindowsScriptHost = JavaScript | VBScript,
    CommandLines = PowerShell | Batch | ShortcutCommand,
    Any = ~0,
}

public static class ScriptLanguages
{
    private static readonly Dictionary<string, ScriptLanguage> ByExtension = new(StringComparer.OrdinalIgnoreCase)
    {
        [".ps1"] = ScriptLanguage.PowerShell,
        [".psm1"] = ScriptLanguage.PowerShell,
        [".psd1"] = ScriptLanguage.PowerShell,
        [".js"] = ScriptLanguage.JavaScript,
        [".jse"] = ScriptLanguage.JavaScript,
        [".mjs"] = ScriptLanguage.JavaScript,
        [".vbs"] = ScriptLanguage.VBScript,
        [".vbe"] = ScriptLanguage.VBScript,
        [".bat"] = ScriptLanguage.Batch,
        [".cmd"] = ScriptLanguage.Batch,
        [".py"] = ScriptLanguage.Python,
        [".pyw"] = ScriptLanguage.Python,
        [".php"] = ScriptLanguage.Php,
        [".phtml"] = ScriptLanguage.Php,
        [".html"] = ScriptLanguage.Html,
        [".htm"] = ScriptLanguage.Html,
        [".hta"] = ScriptLanguage.Html,
        [".wsf"] = ScriptLanguage.Html, // XML container of JScript/VBScript blocks
        [".reg"] = ScriptLanguage.Registry,
    };

    public static ScriptLanguage FromExtension(string extension) =>
        ByExtension.TryGetValue(extension, out var l) ? l : ScriptLanguage.None;

    public static bool IsScriptExtension(string extension) => ByExtension.ContainsKey(extension);

    /// <summary>The set of rule languages to apply for a file language.</summary>
    public static ScriptLanguage RuleScope(ScriptLanguage lang) => lang switch
    {
        // HTML/HTA/WSF can embed JS, VBS and launch PowerShell/cmd.
        ScriptLanguage.Html => ScriptLanguage.Html | ScriptLanguage.WindowsScriptHost | ScriptLanguage.CommandLines,
        // WSH scripts very often shell out to PowerShell/cmd.
        ScriptLanguage.JavaScript or ScriptLanguage.VBScript => lang | ScriptLanguage.CommandLines,
        ScriptLanguage.Batch => ScriptLanguage.Batch | ScriptLanguage.PowerShell,
        ScriptLanguage.ShortcutCommand => ScriptLanguage.CommandLines,
        ScriptLanguage.Python => ScriptLanguage.Python | ScriptLanguage.CommandLines,
        ScriptLanguage.Php => ScriptLanguage.Php | ScriptLanguage.CommandLines,
        _ => lang,
    };

    public static string DisplayName(ScriptLanguage lang) => lang switch
    {
        ScriptLanguage.PowerShell => "PowerShell",
        ScriptLanguage.JavaScript => "JavaScript / JScript",
        ScriptLanguage.VBScript => "VBScript",
        ScriptLanguage.Batch => "Batch / CMD",
        ScriptLanguage.Python => "Python",
        ScriptLanguage.Php => "PHP",
        ScriptLanguage.Html => "HTML / HTA / WSF",
        ScriptLanguage.Registry => "Registry (.reg)",
        ScriptLanguage.ShortcutCommand => "Shortcut (.lnk) command",
        _ => lang.ToString(),
    };

    /// <summary>Decodes script bytes honouring BOMs and detecting BOM-less UTF-16LE.</summary>
    public static string DecodeText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) return Encoding.UTF8.GetString(bytes[3..]);
        if (bytes.StartsWith(new byte[] { 0xFF, 0xFE })) return Encoding.Unicode.GetString(bytes[2..]);
        if (bytes.StartsWith(new byte[] { 0xFE, 0xFF })) return Encoding.BigEndianUnicode.GetString(bytes[2..]);
        if (LooksUtf16Le(bytes)) return Encoding.Unicode.GetString(bytes);
        return Encoding.UTF8.GetString(bytes);
    }

    internal static bool LooksUtf16Le(ReadOnlySpan<byte> b)
    {
        if (b.Length < 8) return false;
        int sample = Math.Min(b.Length & ~1, 512), zeros = 0;
        for (int i = 1; i < sample; i += 2) if (b[i] == 0) zeros++;
        return zeros > sample / 2 * 0.7;
    }
}
