using System.IO;
using System.Security;
using System.Windows;
using AditCleaner.Core.Models;
using AditCleaner.Core.Settings;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace AditCleaner.App.Services;

/// <summary>
/// Records results in the in-app notification center and, when asked, shows a Windows toast.
/// Unpackaged desktop apps need a registered AppUserModelID for toasts; it is registered under HKCU.
/// A failing toast never fails the job — the notification center still has the result.
/// </summary>
public static class Notifier
{
    private const string Aumid = "AditCleaner.SecuritySuite";

    public static async Task NotifyAsync(AppServices s, string source, RiskLevel risk, string title, string? body, bool toast)
    {
        await s.Store.AddNotificationAsync(source, risk, title, body);
        if (!toast) return;
        try
        {
            EnsureRegistered();
            var xml = new XmlDocument();
            xml.LoadXml("<toast><visual><binding template=\"ToastGeneric\">"
                        + $"<text>{SecurityElement.Escape(title)}</text>"
                        + (body is null ? "" : $"<text>{SecurityElement.Escape(body)}</text>")
                        + "<text placement=\"attribution\">Adit Cleaner</text>"
                        + "</binding></visual></toast>");
            ToastNotificationManager.CreateToastNotifier(Aumid).Show(new ToastNotification(xml));
        }
        catch (Exception ex)
        {
            s.Log.Warn("Toast notification failed", new { ex.Message });
        }
    }

    private static void EnsureRegistered()
    {
        string icon = Path.Combine(AppPaths.DataRoot, "notify-logo.png");
        if (!File.Exists(icon))
        {
            Directory.CreateDirectory(AppPaths.DataRoot);
            var res = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/logo.png"));
            if (res is not null)
            {
                using var fs = File.Create(icon);
                res.Stream.CopyTo(fs);
            }
        }
        using var k = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{Aumid}");
        k.SetValue("DisplayName", "Adit Cleaner");
        k.SetValue("IconUri", icon);
        k.SetValue("IconBackgroundColor", "FF0A0F1C");
    }
}
