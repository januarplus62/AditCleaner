using System.Text.RegularExpressions;
using AditCleaner.Core.Models;
using L = AditCleaner.Core.Scripts.ScriptLanguage;
using R = AditCleaner.Core.Models.RiskLevel;
using C = AditCleaner.Core.Models.ThreatCategory;

namespace AditCleaner.Core.Scripts;

/// <summary>A static detection rule. Tags feed the composite rules (e.g. "download" + "execute").</summary>
public sealed class ScriptRule
{
    public required string Id { get; init; }
    public required L Languages { get; init; }
    public required string Pattern { get; init; }
    public required R Risk { get; init; }
    public required C Category { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
    public string Remediation { get; init; } = "Tinjau isi script. Jika Anda tidak mengenali asalnya, karantina file ini.";
    public string[] Tags { get; init; } = [];

    private Regex? _regex;
    public Regex Regex => _regex ??= new Regex(Pattern,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled | RegexOptions.Multiline,
        TimeSpan.FromMilliseconds(250));
}

/// <summary>
/// Built-in rule set. Each rule describes a behaviour, not a verdict: legitimate admin scripts can
/// trigger individual rules, which is why the analyzer scores combinations and never calls a file
/// malware on script rules alone.
/// </summary>
public static class ScriptRules
{
    private const string Review = "Tinjau isi script. Jika Anda tidak mengenali asalnya, karantina file ini.";

    public static IReadOnlyList<ScriptRule> All { get; } =
    [
        // ---------- Execution / download ----------
        new()
        {
            Id = "PS-ENC-001", Languages = L.CommandLines,
            Pattern = @"(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
            Risk = R.High, Category = C.Obfuscation,
            Title = "PowerShell -EncodedCommand",
            Explanation = "Menjalankan perintah PowerShell yang di-encode Base64 sehingga isinya tersembunyi. Teknik ini sangat umum pada malware.",
            Tags = ["execute", "obfuscation"],
        },
        new()
        {
            Id = "PS-IEX-001", Languages = L.PowerShell | L.ShortcutCommand | L.Batch,
            Pattern = @"\b(?:Invoke-Expression|iex)\b",
            Risk = R.Medium, Category = C.MaliciousScript,
            Title = "Eksekusi string dinamis (Invoke-Expression)",
            Explanation = "Invoke-Expression menjalankan teks sebagai kode. Bila teksnya berasal dari internet atau hasil decode, ini indikator kuat download-and-execute.",
            Tags = ["execute"],
        },
        new()
        {
            Id = "PS-DL-001", Languages = L.PowerShell | L.ShortcutCommand | L.Batch,
            Pattern = @"(?:Net\.WebClient|DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Start-BitsTransfer)",
            Risk = R.Low, Category = C.SuspiciousNetwork,
            Title = "Mengunduh konten dari jaringan",
            Explanation = "Script mengunduh data dari internet. Normal untuk installer/updater, tetapi berbahaya jika dikombinasikan dengan eksekusi.",
            Tags = ["download"],
        },
        new()
        {
            Id = "PS-HIDDEN-001", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"powershell(?:\.exe)?[^\r\n]{0,200}?-(?:w|wi|win|window|windowstyle)\s+(?:h|hidden|1)\b",
            Risk = R.Medium, Category = C.DefenseEvasion,
            Title = "PowerShell dengan jendela tersembunyi",
            Explanation = "Menjalankan PowerShell tanpa jendela agar pengguna tidak melihat aktivitasnya.",
            Tags = ["stealth"],
        },
        new()
        {
            Id = "PS-BYPASS-001", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"-(?:ep|exec|executionpolicy)\s+(?:bypass|unrestricted)\b",
            Risk = R.Low, Category = C.DefenseEvasion,
            Title = "Execution policy di-bypass",
            Explanation = "Melewati kebijakan eksekusi PowerShell. Sering dipakai skrip admin, namun juga oleh malware.",
            Tags = ["stealth"],
        },
        new()
        {
            Id = "LOLBIN-CERTUTIL", Languages = L.CommandLines | L.WindowsScriptHost | L.Html,
            Pattern = @"certutil(?:\.exe)?\s+[^\r\n]*?(?:-urlcache|-decode|-decodehex)",
            Risk = R.High, Category = C.DownloadExecute,
            Title = "certutil dipakai untuk download/decode",
            Explanation = "certutil adalah alat sertifikat Windows yang sering disalahgunakan untuk mengunduh atau men-decode payload.",
            Tags = ["download"],
        },
        new()
        {
            Id = "LOLBIN-BITSADMIN", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"bitsadmin(?:\.exe)?\s+[^\r\n]*?/transfer",
            Risk = R.Medium, Category = C.DownloadExecute,
            Title = "bitsadmin /transfer",
            Explanation = "Mengunduh file memakai BITS, teknik yang sering dipakai untuk menghindari deteksi.",
            Tags = ["download"],
        },
        new()
        {
            Id = "LOLBIN-MSHTA", Languages = L.CommandLines | L.WindowsScriptHost | L.Html,
            Pattern = @"mshta(?:\.exe)?\s+[""']?(?:https?:|javascript:|vbscript:)",
            Risk = R.High, Category = C.DownloadExecute,
            Title = "mshta menjalankan kode remote/inline",
            Explanation = "mshta menjalankan HTA dari URL atau kode inline; teknik umum untuk eksekusi tanpa file.",
            Tags = ["download", "execute"],
        },
        new()
        {
            Id = "LOLBIN-REGSVR32", Languages = L.CommandLines | L.WindowsScriptHost | L.Html,
            Pattern = @"regsvr32(?:\.exe)?\s+[^\r\n]*?/i:\s*https?:",
            Risk = R.High, Category = C.DownloadExecute,
            Title = "regsvr32 memuat scriptlet dari internet",
            Explanation = "Teknik 'Squiblydoo': regsvr32 memuat dan menjalankan scriptlet remote untuk menghindari kontrol aplikasi.",
            Tags = ["download", "execute"],
        },
        new()
        {
            Id = "LOLBIN-RUNDLL-JS", Languages = L.CommandLines | L.WindowsScriptHost | L.Html,
            Pattern = @"rundll32(?:\.exe)?\s+[^\r\n]*?javascript:",
            Risk = R.High, Category = C.DefenseEvasion,
            Title = "rundll32 menjalankan JavaScript",
            Explanation = "rundll32 dipaksa menjalankan JavaScript inline — hampir tidak pernah dipakai software sah.",
            Tags = ["execute"],
        },

        // ---------- Windows Script Host ----------
        new()
        {
            Id = "WSH-XHR-SAVE", Languages = L.WindowsScriptHost | L.Html,
            Pattern = @"(?:MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP)",
            Risk = R.Low, Category = C.SuspiciousNetwork,
            Title = "Objek HTTP Windows Script Host",
            Explanation = "Script membuat koneksi HTTP. Dikombinasikan dengan ADODB.Stream/SaveToFile berarti mengunduh file ke disk.",
            Tags = ["download"],
        },
        new()
        {
            Id = "WSH-STREAM-SAVE", Languages = L.WindowsScriptHost | L.Html,
            Pattern = @"(?:ADODB\.Stream[\s\S]{0,400}?SaveToFile|\.SaveToFile\s*\()",
            Risk = R.Medium, Category = C.DownloadExecute,
            Title = "Menulis data biner ke disk (ADODB.Stream)",
            Explanation = "Menyimpan data (biasanya hasil unduhan) ke file. Pola klasik dropper VBS/JS.",
            Tags = ["write-file"],
        },
        new()
        {
            Id = "WSH-SHELL-RUN", Languages = L.WindowsScriptHost | L.Html,
            Pattern = @"(?:WScript\.Shell|Shell\.Application)[\s\S]{0,300}?\.(?:Run|Exec|ShellExecute)\b",
            Risk = R.Low, Category = C.MaliciousScript,
            Title = "Menjalankan program dari script",
            Explanation = "Script menjalankan program/perintah lain melalui WScript.Shell atau Shell.Application.",
            Tags = ["execute"],
        },
        new()
        {
            Id = "JS-EVAL-DECODE", Languages = L.JavaScript | L.Html,
            Pattern = @"\beval\s*\(\s*(?:unescape|atob|decodeURIComponent|String\.fromCharCode|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k)",
            Risk = R.Medium, Category = C.Obfuscation,
            Title = "eval() atas data yang di-decode",
            Explanation = "Kode disembunyikan lalu dijalankan dengan eval(). Umum pada script berbahaya dan iklan agresif.",
            Tags = ["execute", "obfuscation"],
        },
        new()
        {
            Id = "VBS-EXECUTE", Languages = L.VBScript | L.Html,
            Pattern = @"\b(?:Execute|ExecuteGlobal)\s*\(?\s*(?:[A-Za-z_]\w*\s*\(|Chr\s*\(|"")",
            Risk = R.Medium, Category = C.Obfuscation,
            Title = "VBScript Execute/ExecuteGlobal",
            Explanation = "Menjalankan string sebagai kode VBScript — pola umum untuk menyembunyikan logika berbahaya.",
            Tags = ["execute", "obfuscation"],
        },

        // ---------- Defense evasion ----------
        new()
        {
            Id = "AV-DISABLE-MP", Languages = L.CommandLines | L.WindowsScriptHost | L.Html | L.Python,
            Pattern = @"Set-MpPreference\s+[^\r\n]*?-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|BlockAtFirstSeen|IntrusionPreventionSystem)\s+(?:\$true|1)",
            Risk = R.Critical, Category = C.DefenseEvasion,
            Title = "Mematikan perlindungan Microsoft Defender",
            Explanation = "Script mencoba menonaktifkan perlindungan real-time Microsoft Defender.",
            Remediation = "Jangan jalankan script ini. Karantina dan periksa status Defender di Windows Security.",
            Tags = ["disable-security"],
        },
        new()
        {
            Id = "AV-EXCLUSION", Languages = L.CommandLines | L.WindowsScriptHost | L.Html | L.Python,
            Pattern = @"Add-MpPreference\s+[^\r\n]*?-Exclusion(?:Path|Process|Extension)",
            Risk = R.High, Category = C.DefenseEvasion,
            Title = "Menambah pengecualian Microsoft Defender",
            Explanation = "Menambahkan folder/proses ke pengecualian Defender agar file tertentu tidak dipindai.",
            Tags = ["disable-security"],
        },
        new()
        {
            Id = "AV-DISABLE-REG", Languages = L.Any,
            Pattern = @"(?:DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring)[""']?\s*(?:/t\s+REG_DWORD\s+)?(?:/d\s+1|[=:,]\s*(?:dword:0*1|1))",
            Risk = R.Critical, Category = C.DefenseEvasion,
            Title = "Mematikan Defender lewat registry",
            Explanation = "Menulis kebijakan registry yang mematikan Microsoft Defender.",
            Remediation = "Jangan jalankan/impor file ini. Karantina dan periksa kebijakan Defender.",
            Tags = ["disable-security"],
        },
        new()
        {
            Id = "FW-DISABLE", Languages = L.CommandLines | L.WindowsScriptHost | L.Html,
            Pattern = @"(?:netsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)|Set-NetFirewallProfile\s+[^\r\n]*?-Enabled\s+(?:False|\$false|0))",
            Risk = R.Critical, Category = C.DefenseEvasion,
            Title = "Mematikan Windows Firewall",
            Explanation = "Script mematikan Windows Firewall.",
            Tags = ["disable-security"],
        },
        new()
        {
            Id = "EVTLOG-CLEAR", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog\b|Remove-EventLog\b)",
            Risk = R.High, Category = C.DefenseEvasion,
            Title = "Menghapus Windows Event Log",
            Explanation = "Menghapus log peristiwa Windows — sering dilakukan untuk menghilangkan jejak.",
            Tags = ["anti-forensics"],
        },
        new()
        {
            Id = "UAC-BYPASS-REG", Languages = L.Any,
            Pattern = @"(?:ms-settings|mscfile|exefile)\\shell\\open\\command",
            Risk = R.High, Category = C.PrivilegeEscalation,
            Title = "Indikator UAC bypass (hijack handler registry)",
            Explanation = "Memodifikasi handler 'shell\\open\\command' yang dikenal dipakai untuk melewati UAC (fodhelper/eventvwr).",
            Tags = ["privesc"],
        },

        // ---------- Ransomware ----------
        new()
        {
            Id = "RANSOM-VSS", Languages = L.Any,
            Pattern = @"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|Win32_ShadowCopy[\s\S]{0,200}?\.Delete|wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup))",
            Risk = R.Critical, Category = C.Ransomware,
            Title = "Menghapus shadow copy / backup",
            Explanation = "Menghapus Volume Shadow Copy atau katalog backup agar file tidak bisa dipulihkan — perilaku khas ransomware.",
            Remediation = "Jangan jalankan. Karantina segera dan pastikan backup Anda aman.",
            Tags = ["ransomware"],
        },
        new()
        {
            Id = "RANSOM-BCD", Languages = L.Any,
            Pattern = @"bcdedit(?:\.exe)?\s+[^\r\n]*?(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)",
            Risk = R.Critical, Category = C.Ransomware,
            Title = "Mematikan Windows Recovery",
            Explanation = "Mengubah konfigurasi boot agar Windows Recovery tidak aktif — umum pada ransomware.",
            Tags = ["ransomware"],
        },
        new()
        {
            Id = "RANSOM-NOTE", Languages = L.Any,
            Pattern = @"(?:your (?:files|documents|photos)[^\r\n]{0,40}(?:have been|are) encrypted|decrypt(?:ion)? (?:key|tool)[^\r\n]{0,60}(?:bitcoin|btc|monero|xmr))",
            Risk = R.High, Category = C.Ransomware,
            Title = "Teks catatan tebusan (ransom note)",
            Explanation = "Teks menyerupai pesan tebusan ransomware.",
            Tags = ["ransomware"],
        },

        // ---------- Persistence ----------
        new()
        {
            Id = "PERSIST-RUNKEY", Languages = L.Any,
            Pattern = @"(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)[:\\]+SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(?:Once|Services)?\b",
            Risk = R.Medium, Category = C.Persistence,
            Title = "Menulis ke kunci startup Run/RunOnce",
            Explanation = "Membuat program berjalan otomatis saat login. Dipakai software sah, tetapi juga mekanisme persistensi malware.",
            Tags = ["persistence"],
        },
        new()
        {
            Id = "PERSIST-SCHTASK", Languages = L.CommandLines | L.WindowsScriptHost | L.Html | L.Python,
            Pattern = @"(?:schtasks(?:\.exe)?\s+/create\b|Register-ScheduledTask\b|New-ScheduledTaskAction\b|Schedule\.Service)",
            Risk = R.Medium, Category = C.Persistence,
            Title = "Membuat scheduled task",
            Explanation = "Membuat tugas terjadwal yang bisa menjalankan kode secara berkala atau saat boot.",
            Tags = ["persistence"],
        },
        new()
        {
            Id = "PERSIST-WMI", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"(?:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)",
            Risk = R.High, Category = C.Persistence,
            Title = "Persistensi WMI event subscription",
            Explanation = "Membuat langganan event WMI yang menjalankan kode — teknik persistensi tanpa file yang sulit dilihat.",
            Tags = ["persistence"],
        },
        new()
        {
            Id = "PERSIST-STARTUPDIR", Languages = L.Any,
            Pattern = @"(?:\\Start Menu\\Programs\\Startup\\|shell:startup|\$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup)",
            Risk = R.Low, Category = C.Persistence,
            Title = "Menyentuh folder Startup",
            Explanation = "Menaruh file di folder Startup akan menjalankannya setiap login.",
            Tags = ["persistence"],
        },
        new()
        {
            Id = "PERSIST-SERVICE", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"(?:sc(?:\.exe)?\s+create\s+\S+\s+binpath\s*=|New-Service\s+)",
            Risk = R.Medium, Category = C.Persistence,
            Title = "Membuat Windows service",
            Explanation = "Membuat service baru yang berjalan dengan hak tinggi saat Windows menyala.",
            Tags = ["persistence"],
        },

        // ---------- Accounts / remote access ----------
        new()
        {
            Id = "ACCT-ADD-ADMIN", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"(?:net(?:1)?(?:\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add|Add-LocalGroupMember\s+[^\r\n]*?-Group\s+[""']?Administrators)",
            Risk = R.High, Category = C.PrivilegeEscalation,
            Title = "Menambah akun ke grup Administrators",
            Explanation = "Memberi hak administrator ke sebuah akun.",
            Tags = ["account"],
        },
        new()
        {
            Id = "ACCT-ADD-USER", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"(?:net(?:1)?(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add|New-LocalUser\s+)",
            Risk = R.Medium, Category = C.Backdoor,
            Title = "Membuat akun lokal baru",
            Explanation = "Membuat akun pengguna baru; bisa dipakai sebagai pintu belakang.",
            Tags = ["account"],
        },
        new()
        {
            Id = "RDP-ENABLE", Languages = L.Any,
            Pattern = @"fDenyTSConnections[""']?\s*(?:/t\s+REG_DWORD\s+)?(?:/d\s+0|[=:,]\s*(?:dword:0+\b|0\b)|-Value\s+0)",
            Risk = R.Medium, Category = C.Backdoor,
            Title = "Mengaktifkan Remote Desktop",
            Explanation = "Mengaktifkan koneksi Remote Desktop ke komputer ini.",
            Tags = ["remote-access"],
        },

        // ---------- Credential theft / spying ----------
        new()
        {
            Id = "CRED-LSASS", Languages = L.Any,
            Pattern = @"(?:sekurlsa::|mimikatz|lsadump::|comsvcs(?:\.dll)?[,\s]+#?(?:24|MiniDump)|procdump(?:64)?(?:\.exe)?\s+[^\r\n]*?lsass)",
            Risk = R.Critical, Category = C.CredentialTheft,
            Title = "Pencurian kredensial dari LSASS",
            Explanation = "Indikator alat dumping kredensial (Mimikatz / dump memori LSASS).",
            Remediation = "Karantina segera. Pertimbangkan mengganti password akun yang pernah login di komputer ini.",
            Tags = ["credential"],
        },
        new()
        {
            Id = "CRED-BROWSER", Languages = L.Any,
            Pattern = @"(?:\\(?:Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave-Browser)\\User Data\\[^\r\n""']*?(?:Login Data|Cookies|Local State)|\\Mozilla\\Firefox\\Profiles\\[^\r\n""']*?(?:logins\.json|key4\.db|cookies\.sqlite))",
            Risk = R.High, Category = C.CredentialTheft,
            Title = "Mengakses database password/cookie browser",
            Explanation = "Script membaca file penyimpanan password atau cookie browser — perilaku khas infostealer.",
            Remediation = "Karantina. Jika script ini pernah dijalankan, ganti password penting dan keluar dari sesi login aktif.",
            Tags = ["credential"],
        },
        new()
        {
            Id = "CRED-SAM", Languages = L.CommandLines | L.WindowsScriptHost,
            Pattern = @"reg(?:\.exe)?\s+save\s+(?:HKLM|HKEY_LOCAL_MACHINE)\\(?:SAM|SECURITY|SYSTEM)\b",
            Risk = R.Critical, Category = C.CredentialTheft,
            Title = "Menyalin hive SAM/SECURITY",
            Explanation = "Mengekspor database akun Windows untuk memecahkan hash password secara offline.",
            Tags = ["credential"],
        },
        new()
        {
            Id = "SPY-KEYLOG", Languages = L.Any,
            Pattern = @"(?:GetAsyncKeyState|SetWindowsHookEx[AW]?\s*\(\s*(?:13|WH_KEYBOARD_LL)|pynput\.keyboard|keyboard\.on_press|GetKeyboardState)",
            Risk = R.High, Category = C.Keylogger,
            Title = "Indikator keylogger",
            Explanation = "Memanggil API yang dipakai untuk merekam penekanan tombol keyboard.",
            Tags = ["spy"],
        },
        new()
        {
            Id = "SPY-SCREEN", Languages = L.PowerShell | L.Python,
            Pattern = @"(?:CopyFromScreen\s*\(|ImageGrab\.grab\s*\(|pyautogui\.screenshot\s*\()",
            Risk = R.Low, Category = C.Spyware,
            Title = "Mengambil screenshot layar",
            Explanation = "Script mengambil tangkapan layar. Wajar untuk alat dokumentasi, mencurigakan jika dikirim ke internet.",
            Tags = ["spy"],
        },

        // ---------- Process injection ----------
        new()
        {
            Id = "INJ-API", Languages = L.Any,
            Pattern = @"\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|RtlCreateUserThread|NtUnmapViewOfSection|SetThreadContext)\b",
            Risk = R.High, Category = C.ProcessInjection,
            Title = "API injeksi proses",
            Explanation = "Memanggil API Windows yang dipakai untuk menyuntikkan kode ke proses lain.",
            Tags = ["injection"],
        },
        new()
        {
            Id = "INJ-REFLECT", Languages = L.PowerShell,
            Pattern = @"(?:\[System\.Reflection\.Assembly\]::Load\s*\(|Reflection\.Assembly\]::Load\(\s*\[Convert\]::FromBase64String|\bAdd-Type\b[^\r\n]*?DllImport)",
            Risk = R.Medium, Category = C.ProcessInjection,
            Title = "Memuat assembly/kode native dari memori",
            Explanation = "Memuat kode .NET langsung ke memori atau mengimpor fungsi native — teknik eksekusi tanpa file.",
            Tags = ["execute"],
        },
        new()
        {
            Id = "AMSI-BYPASS", Languages = L.PowerShell | L.WindowsScriptHost | L.Html,
            Pattern = @"(?:AmsiUtils|amsiInitFailed|AmsiScanBuffer|amsi\.dll)",
            Risk = R.Critical, Category = C.DefenseEvasion,
            Title = "Bypass AMSI",
            Explanation = "Mencoba melumpuhkan Antimalware Scan Interface agar Defender tidak bisa memeriksa script.",
            Tags = ["disable-security"],
        },

        // ---------- Exfiltration / C2 ----------
        new()
        {
            Id = "EXFIL-WEBHOOK", Languages = L.Any,
            Pattern = @"(?:discord(?:app)?\.com/api/webhooks/\d+|api\.telegram\.org/bot\d+:[A-Za-z0-9_-]+|hooks\.slack\.com/services/)",
            Risk = R.High, Category = C.Exfiltration,
            Title = "Mengirim data ke webhook Discord/Telegram/Slack",
            Explanation = "Infostealer modern sering mengirim data curian ke webhook chat. Periksa data apa yang dikirim.",
            Tags = ["exfil"],
        },
        new()
        {
            Id = "EXFIL-UPLOAD", Languages = L.CommandLines | L.Python,
            Pattern = @"(?:curl(?:\.exe)?\s+[^\r\n]*?(?:-F\s|--form\s|-T\s|--upload-file)|Invoke-(?:WebRequest|RestMethod)\s+[^\r\n]*?-Method\s+(?:Post|Put)[^\r\n]*?-InFile)",
            Risk = R.Medium, Category = C.Exfiltration,
            Title = "Mengunggah file ke server",
            Explanation = "Script mengunggah file ke server luar.",
            Tags = ["exfil"],
        },
        new()
        {
            Id = "NET-REVSHELL", Languages = L.Any,
            Pattern = @"(?:New-Object\s+(?:System\.)?Net\.Sockets\.TCPClient\s*\(|socket\.socket\s*\([^\r\n]*\)[\s\S]{0,200}?\.connect\s*\(\s*\(|subprocess\.(?:call|Popen)\s*\(\s*\[\s*[""'](?:/bin/sh|cmd(?:\.exe)?)[""'][\s\S]{0,80}?(?:stdin|-i))",
            Risk = R.High, Category = C.Backdoor,
            Title = "Indikator reverse shell",
            Explanation = "Membuka koneksi socket keluar yang biasanya dipakai untuk mengendalikan komputer dari jarak jauh.",
            Tags = ["backdoor"],
        },

        // ---------- Python ----------
        new()
        {
            Id = "PY-EXEC-DECODE", Languages = L.Python,
            Pattern = @"\bexec\s*\(\s*(?:base64\.b(?:64|32|85)decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex|__import__\s*\(\s*['""](?:base64|zlib|marshal))",
            Risk = R.High, Category = C.Obfuscation,
            Title = "exec() atas kode yang di-decode",
            Explanation = "Python menjalankan kode tersembunyi hasil decode/dekompresi.",
            Tags = ["execute", "obfuscation"],
        },

        // ---------- PHP webshells ----------
        new()
        {
            Id = "PHP-EVAL-DECODE", Languages = L.Php,
            Pattern = @"\b(?:eval|assert)\s*\(\s*(?:@?\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(",
            Risk = R.High, Category = C.Webshell,
            Title = "eval() atas kode PHP yang di-decode",
            Explanation = "Pola umum webshell PHP: kode disembunyikan lalu dijalankan dengan eval().",
            Tags = ["execute", "obfuscation"],
        },
        new()
        {
            Id = "PHP-WEBSHELL-INPUT", Languages = L.Php,
            Pattern = @"\b(?:system|shell_exec|passthru|exec|popen|proc_open|eval|assert)\s*\(\s*(?:@?\s*)?\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b",
            Risk = R.Critical, Category = C.Webshell,
            Title = "Webshell: perintah dari input HTTP",
            Explanation = "Menjalankan perintah sistem langsung dari parameter request — ciri webshell.",
            Remediation = "Karantina. Jika file ini ada di web server, server kemungkinan telah disusupi.",
            Tags = ["backdoor"],
        },

        // ---------- HTML ----------
        new()
        {
            Id = "HTML-HIDDEN-IFRAME", Languages = L.Html,
            Pattern = @"<iframe[^>]*(?:width\s*=\s*[""']?0[""'\s>]|height\s*=\s*[""']?0[""'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)",
            Risk = R.Medium, Category = C.MaliciousScript,
            Title = "Iframe tersembunyi",
            Explanation = "Iframe tak terlihat sering dipakai untuk memuat halaman exploit atau iklan tanpa sepengetahuan pengguna.",
            Tags = ["web"],
        },
        new()
        {
            Id = "HTML-SMUGGLE", Languages = L.Html,
            Pattern = @"(?:msSaveOrOpenBlob|new\s+Blob\s*\([\s\S]{0,300}?(?:application/(?:octet-stream|x-msdownload|zip)|\.(?:exe|zip|iso|hta|js)[""']))",
            Risk = R.Medium, Category = C.DownloadExecute,
            Title = "HTML smuggling",
            Explanation = "Halaman HTML membangun file (exe/zip/iso) di browser lalu memaksa unduhan — teknik melewati filter email/web.",
            Tags = ["download"],
        },
    ];
}
