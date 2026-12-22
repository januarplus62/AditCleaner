using System.Runtime.Versioning;
using System.Security.Principal;
using AditCleaner.Core.Scheduling;

namespace AditCleaner.Windows;

public sealed record ScheduledTaskState(ScheduledJob Job, bool Exists, bool Enabled, ScheduleDefinition? Definition,
    DateTime? NextRun, DateTime? LastRun, int? LastResult, string? Command);

/// <summary>
/// Creates, reads and removes Adit Cleaner's own tasks in Task Scheduler (folder \AditCleaner) through the
/// Task Scheduler COM API. Only tasks in that folder are ever touched.
/// </summary>
[SupportedOSPlatform("windows")]
public static class ScheduledTaskService
{
    private const int TASK_CREATE_OR_UPDATE = 6;
    private const int TASK_LOGON_INTERACTIVE_TOKEN = 3;

    private static dynamic Connect()
    {
        var t = Type.GetTypeFromProgID("Schedule.Service") ?? throw new InvalidOperationException("Task Scheduler tidak tersedia.");
        dynamic svc = Activator.CreateInstance(t)!;
        svc.Connect();
        return svc;
    }

    private static dynamic? Folder(dynamic svc, bool create)
    {
        try { return svc.GetFolder("\\" + ScheduleInfo.TaskFolder); }
        catch (Exception) when (create)
        {
            dynamic root = svc.GetFolder("\\");
            return root.CreateFolder(ScheduleInfo.TaskFolder, Type.Missing);
        }
        catch (Exception) { return null; }
    }

    public static List<ScheduledTaskState> GetAll() => Enum.GetValues<ScheduledJob>().Select(Get).ToList();

    public static ScheduledTaskState Get(ScheduledJob job)
    {
        try
        {
            dynamic svc = Connect();
            dynamic? folder = Folder(svc, create: false);
            if (folder is null) return new(job, false, false, null, null, null, null, null);
            dynamic task;
            try { task = folder.GetTask(ScheduleInfo.TaskName(job)); }
            catch (Exception) { return new(job, false, false, null, null, null, null, null); }

            string xml = task.Xml;
            DateTime? next = ToDate(task.NextRunTime), last = ToDate(task.LastRunTime);
            int? result = last is null ? null : (int)task.LastTaskResult;
            string? command = null;
            try
            {
                var x = System.Xml.Linq.XElement.Parse(xml);
                command = x.Descendants().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value;
            }
            catch (System.Xml.XmlException) { }
            return new(job, true, (bool)task.Enabled, ScheduleInfo.ParseTaskXml(job, xml), next, last, result, command);
        }
        catch (Exception)
        {
            return new(job, false, false, null, null, null, null, null);
        }
    }

    private static DateTime? ToDate(object? o) => o is DateTime d && d.Year > 1900 ? d : null;

    /// <summary>Registers (or replaces) the task for a job. Call only after the user confirmed.</summary>
    public static void Save(ScheduleDefinition def, string exePath)
    {
        string sid = WindowsIdentity.GetCurrent().User?.Value ?? throw new InvalidOperationException("SID pengguna tidak diketahui.");
        string xml = ScheduleInfo.BuildTaskXml(def, exePath, sid, DateTime.Now);
        dynamic svc = Connect();
        dynamic folder = Folder(svc, create: true) ?? throw new InvalidOperationException("Folder task tidak dapat dibuat.");
        folder.RegisterTask(ScheduleInfo.TaskName(def.Job), xml, TASK_CREATE_OR_UPDATE, Type.Missing, Type.Missing, TASK_LOGON_INTERACTIVE_TOKEN, Type.Missing);
    }

    public static void Delete(ScheduledJob job)
    {
        dynamic svc = Connect();
        dynamic? folder = Folder(svc, create: false);
        if (folder is null) return;
        try { folder.DeleteTask(ScheduleInfo.TaskName(job), 0); }
        catch (System.IO.FileNotFoundException) { }
        catch (System.Runtime.InteropServices.COMException e) when ((uint)e.HResult == 0x80070002) { }
    }

    public static void RunNow(ScheduledJob job)
    {
        dynamic svc = Connect();
        dynamic folder = Folder(svc, create: false) ?? throw new InvalidOperationException("Task belum dibuat.");
        dynamic task = folder.GetTask(ScheduleInfo.TaskName(job));
        task.Run(Type.Missing);
    }

    // ---- Real-time monitor task (logon trigger) ----

    public sealed record MonitorTaskState(bool Exists, bool Enabled, string? Command, DateTime? LastRun, int? LastResult);

    public static MonitorTaskState GetMonitor()
    {
        try
        {
            dynamic svc = Connect();
            dynamic? folder = Folder(svc, create: false);
            if (folder is null) return new(false, false, null, null, null);
            dynamic task;
            try { task = folder.GetTask(ScheduleInfo.MonitorTaskName); }
            catch (Exception) { return new(false, false, null, null, null); }
            string xml = task.Xml;
            string? command = null;
            try { command = System.Xml.Linq.XElement.Parse(xml).Descendants().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value; }
            catch (System.Xml.XmlException) { }
            DateTime? last = ToDate(task.LastRunTime);
            return new(true, (bool)task.Enabled, command, last, last is null ? null : (int)task.LastTaskResult);
        }
        catch (Exception) { return new(false, false, null, null, null); }
    }

    /// <summary>Registers the logon task that starts the monitor. Call only after the user confirmed.</summary>
    public static void SaveMonitor(string exePath)
    {
        string sid = WindowsIdentity.GetCurrent().User?.Value ?? throw new InvalidOperationException("SID pengguna tidak diketahui.");
        dynamic svc = Connect();
        dynamic folder = Folder(svc, create: true) ?? throw new InvalidOperationException("Folder task tidak dapat dibuat.");
        folder.RegisterTask(ScheduleInfo.MonitorTaskName, ScheduleInfo.BuildMonitorTaskXml(exePath, sid), TASK_CREATE_OR_UPDATE, Type.Missing, Type.Missing, TASK_LOGON_INTERACTIVE_TOKEN, Type.Missing);
    }

    public static void DeleteMonitor()
    {
        dynamic svc = Connect();
        dynamic? folder = Folder(svc, create: false);
        if (folder is null) return;
        try { folder.DeleteTask(ScheduleInfo.MonitorTaskName, 0); }
        catch (System.IO.FileNotFoundException) { }
        catch (System.Runtime.InteropServices.COMException e) when ((uint)e.HResult == 0x80070002) { }
    }

    public static string ResultText(int? code) => code switch
    {
        null => "Belum pernah berjalan",
        0 => "Berhasil",
        0x41301 => "Sedang berjalan",
        0x41303 => "Belum pernah berjalan",
        unchecked((int)0x800710E0) => "Ditolak (operator menolak / kondisi tidak terpenuhi)",
        unchecked((int)0x8004131F) => "Instance lain sedang berjalan",
        1 => "Selesai dengan temuan",
        _ => $"Kode 0x{code:X8}",
    };
}
