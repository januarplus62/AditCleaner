using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;

namespace AditCleaner.App.Services;

/// <summary>All user confirmations go through here so destructive actions are always explicit.</summary>
public static class Dialogs
{
    public static bool Confirm(string message, string title = "Konfirmasi", bool warning = true) =>
        Show(message, title, MessageBoxButton.YesNo, warning ? MessageBoxImage.Warning : MessageBoxImage.Question,
            MessageBoxResult.No) == MessageBoxResult.Yes;

    public static void Info(string message, string title = "Adit Cleaner") =>
        Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information, MessageBoxResult.OK);

    public static void Error(string message, string title = "Adit Cleaner") =>
        Show(message, title, MessageBoxButton.OK, MessageBoxImage.Error, MessageBoxResult.OK);

    private static MessageBoxResult Show(string msg, string title, MessageBoxButton b, MessageBoxImage img, MessageBoxResult def)
    {
        var owner = Application.Current?.MainWindow;
        return owner is { IsLoaded: true }
            ? MessageBox.Show(owner, msg, title, b, img, def)
            : MessageBox.Show(msg, title, b, img, def);
    }

    public static string[] PickFiles(string title, string filter = "Semua file|*.*", bool multi = true)
    {
        var dlg = new OpenFileDialog { Title = title, Filter = filter, Multiselect = multi, CheckFileExists = true };
        return dlg.ShowDialog(Application.Current.MainWindow) == true ? dlg.FileNames : [];
    }

    public static string[] PickFolders(string title)
    {
        var dlg = new OpenFolderDialog { Title = title, Multiselect = true };
        return dlg.ShowDialog(Application.Current.MainWindow) == true ? dlg.FolderNames : [];
    }

    /// <summary>Opens Explorer with the file selected. The file itself is never opened or executed.</summary>
    public static void ShowInExplorer(string path)
    {
        string real = path.Split('!')[0];
        if (File.Exists(real))
        {
            var psi = new ProcessStartInfo("explorer.exe") { UseShellExecute = false };
            psi.ArgumentList.Add("/select," + real);
            Process.Start(psi);
        }
        else if (Path.GetDirectoryName(real) is { } dir && Directory.Exists(dir))
        {
            var psi = new ProcessStartInfo("explorer.exe") { UseShellExecute = false };
            psi.ArgumentList.Add(dir);
            Process.Start(psi);
        }
    }

    public static void RestartElevated()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (System.ComponentModel.Win32Exception) { /* user declined UAC */ }
    }
}
