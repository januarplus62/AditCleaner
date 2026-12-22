using System.Collections.ObjectModel;
using System.IO;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Hashing;
using AditCleaner.Core.Models;
using AditCleaner.Core.Scripts;

namespace AditCleaner.App.ViewModels;

public sealed record CodeLine(int Number, string Text, bool IsFlagged, RiskLevel Risk);

/// <summary>
/// Static script analysis with a read-only code viewer. The file's text is displayed as plain text in a list;
/// it is never executed, interpreted or rendered (HTML is not loaded into a browser control).
/// </summary>
public sealed class ScriptAnalyzerViewModel : PageViewModel
{
    private const long MaxBytes = 8 * 1024 * 1024;
    private readonly AppServices _s;
    private readonly ScriptAnalyzer _analyzer = new();
    private string? _filePath, _sha256, _languageName, _verdictText, _status;
    private RiskLevel _risk;
    private Verdict _verdict;
    private Finding? _selectedFinding;
    private int _score;

    public ScriptAnalyzerViewModel(AppServices services)
    {
        _s = services;
        BrowseCommand = new AsyncRelayCommand(async () =>
        {
            var f = Dialogs.PickFiles("Pilih script untuk dianalisis",
                "Script|*.ps1;*.psm1;*.psd1;*.js;*.jse;*.vbs;*.vbe;*.bat;*.cmd;*.py;*.pyw;*.php;*.html;*.htm;*.hta;*.wsf;*.reg|Semua file|*.*",
                multi: false);
            if (f.Length == 1) await AnalyzeAsync(f[0]);
        });
        ReanalyzeCommand = new AsyncRelayCommand(() => AnalyzeAsync(FilePath!), () => FilePath is not null);
        OpenLocationCommand = new RelayCommand(() => Dialogs.ShowInExplorer(FilePath!), () => FilePath is not null);
    }

    public override string Title => "Script Analyzer";

    public ObservableCollection<Finding> Findings { get; } = new();
    public ObservableCollection<CodeLine> Lines { get; } = new();

    public string? FilePath { get => _filePath; private set => Set(ref _filePath, value); }
    public string? Sha256 { get => _sha256; private set => Set(ref _sha256, value); }
    public string? LanguageName { get => _languageName; private set => Set(ref _languageName, value); }
    public RiskLevel Risk { get => _risk; private set => Set(ref _risk, value); }
    public Verdict Verdict { get => _verdict; private set => Set(ref _verdict, value); }
    public string? VerdictText { get => _verdictText; private set => Set(ref _verdictText, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public int Score { get => _score; private set => Set(ref _score, value); }
    public bool HasResult => FilePath is not null;

    /// <summary>The view scrolls the code viewer to this finding's line.</summary>
    public Finding? SelectedFinding { get => _selectedFinding; set => Set(ref _selectedFinding, value); }

    public AsyncRelayCommand BrowseCommand { get; }
    public AsyncRelayCommand ReanalyzeCommand { get; }
    public RelayCommand OpenLocationCommand { get; }

    public async void LoadFile(string path)
    {
        try { await AnalyzeAsync(path); }
        catch (Exception ex) { Dialogs.Error(ex.Message); }
    }

    private async Task AnalyzeAsync(string path)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists) { Dialogs.Error("File tidak ditemukan."); return; }
        if (fi.Length > MaxBytes) { Dialogs.Error($"File terlalu besar untuk viewer ({fi.Length:N0} byte; batas {MaxBytes:N0})."); return; }

        var lang = ScriptLanguages.FromExtension(fi.Extension);
        if (lang == ScriptLanguage.None)
        {
            if (!Dialogs.Confirm($"Ekstensi '{fi.Extension}' bukan jenis script yang dikenali. Analisis sebagai PowerShell/command line?", "Jenis file", warning: false))
                return;
            lang = ScriptLanguage.PowerShell | ScriptLanguage.Batch;
        }

        Status = "Menganalisis…";
        byte[] bytes;
        await using (var fs = FileHasher.OpenForScan(path))
        {
            bytes = new byte[fs.Length];
            await fs.ReadExactlyAsync(bytes);
        }
        var analysis = await Task.Run(() => _analyzer.Analyze(bytes, lang));

        FilePath = path;
        Sha256 = FileHasher.Sha256Hex(bytes);
        LanguageName = ScriptLanguages.DisplayName(lang);
        Risk = analysis.Risk;
        Verdict = analysis.Verdict;
        Score = analysis.Score;
        VerdictText = analysis.Verdict switch
        {
            Verdict.Clean => "Tidak ditemukan pola mencurigakan.",
            Verdict.Informational => "Ada perilaku yang perlu diketahui, tetapi tidak cukup untuk disebut mencurigakan.",
            Verdict.Suspicious => "Script ini menunjukkan perilaku mencurigakan. Jangan jalankan sebelum Anda yakin asalnya.",
            _ => "Cocok dengan signature berbahaya.",
        };

        Findings.Clear();
        foreach (var f in analysis.Findings) Findings.Add(f);

        var riskByLine = analysis.Findings.Where(f => f.Line is not null)
            .GroupBy(f => f.Line!.Value).ToDictionary(g => g.Key, g => g.Max(f => f.Risk));
        Lines.Clear();
        int n = 0;
        foreach (var line in analysis.Text.Split('\n'))
        {
            n++;
            // Very long lines are truncated in the viewer only (analysis used the full text).
            string text = line.TrimEnd('\r');
            if (text.Length > 2000) text = text[..2000] + " …[dipotong]";
            Lines.Add(new CodeLine(n, text, riskByLine.ContainsKey(n), riskByLine.GetValueOrDefault(n)));
        }

        Status = $"{Findings.Count} temuan • {Lines.Count:N0} baris • skor {Score}";
        OnPropertyChanged(nameof(HasResult));
        await _s.Store.AddAuditAsync("ScriptAnalyzed", path, $"{Verdict}; {Findings.Count} findings");
    }
}
