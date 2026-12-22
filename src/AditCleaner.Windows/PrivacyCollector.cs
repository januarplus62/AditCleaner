using System.Runtime.Versioning;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Privacy;
using Microsoft.Win32;

namespace AditCleaner.Windows;

/// <summary>
/// Reads privacy and protection settings from the registry and WMI. Read-only, and it never reads stored
/// browser passwords, cookies, tokens or any other credential.
/// </summary>
[SupportedOSPlatform("windows")]
public static class PrivacyCollector
{
    private const string ConsentStore = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    public static async Task<PrivacyInputs> CollectAsync(CancellationToken ct = default)
    {
        var status = await new SecurityStatusProvider().GetAsync(ct);
        return await Task.Run(() =>
        {
            var switches = new Dictionary<string, (bool?, bool?)>();
            var apps = new List<CapabilityApp>();
            foreach (var cap in new[] { "webcam", "microphone", "location" })
            {
                switches[cap] = (Allow(Registry.CurrentUser, cap), Allow(Registry.LocalMachine, cap));
                apps.AddRange(ReadCapabilityApps(cap));
            }

            var pref = Wmi.Query(@"\\.\root\Microsoft\Windows\Defender",
                "SELECT MAPSReporting, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess FROM MSFT_MpPreference").FirstOrDefault();

            return new PrivacyInputs
            {
                CapabilitySwitches = switches,
                CapabilityApps = apps,
                TelemetryLevel = Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")
                                 ?? Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry"),
                AdvertisingId = Bool(Int(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled")),
                TailoredExperiences = Bool(Int(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled")),
                ActivityHistory = Bool(Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities")),
                ScreenSaverActive = Bool(Int(@"HKEY_CURRENT_USER\Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveActive")
                                         ?? Int(@"HKEY_CURRENT_USER\Control Panel\Desktop", "ScreenSaveActive")),
                ScreenSaverSecure = Bool(Int(@"HKEY_CURRENT_USER\Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaverIsSecure")
                                         ?? Int(@"HKEY_CURRENT_USER\Control Panel\Desktop", "ScreenSaverIsSecure")),
                ScreenSaverTimeoutSec = Int(@"HKEY_CURRENT_USER\Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveTimeOut")
                                        ?? Int(@"HKEY_CURRENT_USER\Control Panel\Desktop", "ScreenSaveTimeOut"),
                InactivityLockSec = Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "InactivityTimeoutSecs"),
                UacEnabled = Bool(Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")),
                UacAdminPrompt = Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin"),
                SmartScreen = Int(@"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen") == 0 ? "Off"
                              : Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", null) as string,
                DefenderRealTime = status.Defender?.RealTimeProtection,
                DefenderTamper = status.Defender?.TamperProtected,
                DefenderCloud = pref is null ? null : Wmi.Val<byte>(pref, "MAPSReporting") is { } m ? m : null,
                DefenderPua = pref is null ? null : Wmi.Val<byte>(pref, "PUAProtection") is { } p ? p : null,
                DefenderNetworkProtection = pref is null ? null : Wmi.Val<byte>(pref, "EnableNetworkProtection") is { } n ? n : null,
                DefenderControlledFolders = pref is null ? null : Wmi.Val<byte>(pref, "EnableControlledFolderAccess") is { } c ? c : null,
                BitLockerSystemDrive = ReadBitLocker(),
                Accounts = SecurityAuditCollector.ReadLocalAccounts(),
                FirewallProfiles = status.Firewall.Select(f => (f.Name, f.Enabled)).ToList(),
            };
        }, ct);
    }

    private static bool? Allow(RegistryKey hive, string cap)
    {
        try
        {
            using var k = hive.OpenSubKey($@"{ConsentStore}\{cap}");
            return k?.GetValue("Value") is string v ? v.Equals("Allow", StringComparison.OrdinalIgnoreCase) : null;
        }
        catch (Exception) { return null; }
    }

    private static IEnumerable<CapabilityApp> ReadCapabilityApps(string cap)
    {
        var list = new List<CapabilityApp>();
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey($@"{ConsentStore}\{cap}");
            if (k is null) return list;
            foreach (var sub in k.GetSubKeyNames())
            {
                using var app = k.OpenSubKey(sub);
                if (app is null) continue;
                if (sub.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var np in app.GetSubKeyNames())
                    {
                        using var d = app.OpenSubKey(np);
                        list.Add(new CapabilityApp(cap, np.Replace('#', '\\'), IsAllow(d), LastUsed(d), true));
                    }
                }
                else list.Add(new CapabilityApp(cap, sub, IsAllow(app), LastUsed(app), false));
            }
        }
        catch (Exception) { }
        return list;

        static bool IsAllow(RegistryKey? k) => k?.GetValue("Value") is not string v || v.Equals("Allow", StringComparison.OrdinalIgnoreCase);
        static DateTime? LastUsed(RegistryKey? k) =>
            k?.GetValue("LastUsedTimeStop") is long t && t > 0 ? DateTime.FromFileTimeUtc(t)
            : k?.GetValue("LastUsedTimeStart") is long s && s > 0 ? DateTime.FromFileTimeUtc(s) : null;
    }

    private static bool? ReadBitLocker()
    {
        string sys = Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\') ?? "C:";
        var v = Wmi.Query(@"\\.\root\CIMV2\Security\MicrosoftVolumeEncryption",
            $"SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter = '{sys}'").FirstOrDefault();
        return v is null ? null : Wmi.Val<uint>(v, "ProtectionStatus") switch { 1 => true, 0 => false, _ => null };
    }

    private static int? Int(string key, string name)
    {
        try
        {
            return Registry.GetValue(key, name, null) switch
            {
                int i => i,
                string s when int.TryParse(s, out var n) => n,
                _ => null,
            };
        }
        catch (Exception) { return null; }
    }

    private static bool? Bool(int? v) => v is null ? null : v != 0;
}
