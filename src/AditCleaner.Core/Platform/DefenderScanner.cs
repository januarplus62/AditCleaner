using System.Diagnostics;
using System.Text.RegularExpressions;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Platform;

/// <summary>
/// Asks Microsoft Defender for a second opinion on a single file through its official command-line tool
/// (MpCmdRun.exe). We pass -DisableRemediation so Defender only reports and does not act on its own —
/// any action is the user's decision inside Adit Cleaner. Adit Cleaner never changes Defender settings.
/// </summary>
public sealed partial class DefenderScanner : ISecondOpinionScanner
{
    private readonly string? _mpCmdRun;
    private readonly IAppLogger _log;
    private readonly SemaphoreSlim _gate = new(2); // don't flood Defender with parallel scans

    public DefenderScanner(IAppLogger? log = null)
    {
        _log = log ?? NullLogger.Instance;
        _mpCmdRun = OperatingSystem.IsWindows() ? LocateMpCmdRun() : null;
    }

    public string Name => "Microsoft Defender";
    public bool IsAvailable => _mpCmdRun is not null;
    public string? ExecutablePath => _mpCmdRun;

    public async Task<Finding?> ScanFileAsync(string path, CancellationToken ct)
    {
        if (_mpCmdRun is null) return null;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var psi = new ProcessStartInfo(_mpCmdRun)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            // ArgumentList quotes each argument correctly, so the path cannot inject extra arguments.
            foreach (var a in new[] { "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation" })
                psi.ArgumentList.Add(a);

            using var p = Process.Start(psi) ?? throw new InvalidOperationException("MpCmdRun tidak dapat dijalankan.");
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            try { await p.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                throw;
            }
            string output = await stdout.ConfigureAwait(false);

            // Exit code 2 = threats found; 0 = no threats.
            if (p.ExitCode != 2) return null;
            var m = ThreatLineRegex().Match(output);
            string threat = m.Success ? m.Groups[1].Value.Trim() : "Ancaman terdeteksi";
            return new Finding
            {
                RuleId = "DEFENDER",
                Title = $"Microsoft Defender: {threat}",
                Explanation = "Microsoft Defender mengidentifikasi file ini sebagai ancaman.",
                Risk = RiskLevel.Critical,
                Source = DetectionSource.MicrosoftDefender,
                Category = GuessCategory(threat),
                ThreatName = threat,
                Remediation = "Karantina file ini, atau tangani lewat Windows Security.",
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.Warn("Defender second-opinion scan failed", new { path, ex.Message });
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static string? LocateMpCmdRun()
    {
        // The platform folder holds the most current engine; fall back to Program Files.
        var platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            @"Microsoft\Windows Defender\Platform");
        try
        {
            if (Directory.Exists(platform))
            {
                var latest = Directory.GetDirectories(platform)
                    .Select(d => (dir: d, ver: Version.TryParse(Path.GetFileName(d).Split('-')[0], out var v) ? v : new Version(0, 0)))
                    .OrderByDescending(x => x.ver)
                    .Select(x => Path.Combine(x.dir, "MpCmdRun.exe"))
                    .FirstOrDefault(File.Exists);
                if (latest is not null) return latest;
            }
        }
        catch (UnauthorizedAccessException) { }

        var pf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");
        return File.Exists(pf) ? pf : null;
    }

    private static ThreatCategory GuessCategory(string threat)
    {
        // Defender names look like "Trojan:Win32/Foo.A!ml" — the prefix is the category.
        string prefix = threat.Split(':')[0];
        return prefix.ToLowerInvariant() switch
        {
            "trojan" or "trojandownloader" or "trojandropper" => ThreatCategory.Trojan,
            "worm" => ThreatCategory.Worm,
            "ransom" => ThreatCategory.Ransomware,
            "spyware" or "pws" or "trojanspy" => ThreatCategory.Spyware,
            "adware" => ThreatCategory.Adware,
            "backdoor" => ThreatCategory.Backdoor,
            "browsermodifier" => ThreatCategory.BrowserHijacker,
            "pua" or "puadlmanager" or "puabundler" or "program" => ThreatCategory.PotentiallyUnwanted,
            "virtool" or "hacktool" => ThreatCategory.Unknown,
            "virus" when threat.Contains("EICAR", StringComparison.OrdinalIgnoreCase) => ThreatCategory.TestFile,
            _ => ThreatCategory.Unknown,
        };
    }

    [GeneratedRegex(@"Threat\s*:\s*(.+)", RegexOptions.IgnoreCase)]
    private static partial Regex ThreatLineRegex();
}
