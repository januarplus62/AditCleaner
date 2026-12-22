using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Platform;
using Microsoft.Win32;

namespace AditCleaner.Windows;

/// <summary>
/// Reads the live network state through IP Helper (iphlpapi) and System.Net. Read-only: it never opens,
/// blocks or modifies connections.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class NetworkCollector
{
    private const int AF_INET = 2, AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5, UDP_TABLE_OWNER_PID = 1;
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;

    public Task<NetworkSnapshot> CollectAsync(bool checkSignatures, CancellationToken ct = default) =>
        Task.Run(() => Collect(checkSignatures, ct), ct);

    public NetworkSnapshot Collect(bool checkSignatures, CancellationToken ct)
    {
        var procs = new ProcessCache(checkSignatures);
        var conns = new List<NetConnection>();
        conns.AddRange(ReadTcp(AF_INET, procs));
        conns.AddRange(ReadTcp(AF_INET6, procs));
        conns.AddRange(ReadUdp(AF_INET, procs));
        conns.AddRange(ReadUdp(AF_INET6, procs));
        ct.ThrowIfCancellationRequested();
        return new NetworkSnapshot(conns, ReadAdapters(), ReadProxy(), ReadHosts(), ReadArp());
    }

    // ------------------------------------------------------------------ TCP / UDP tables

    private static byte[]? GetTable(Func<IntPtr, int, (uint rc, int size)> call)
    {
        int size = 0;
        var (rc, needed) = call(IntPtr.Zero, 0);
        for (int attempt = 0; attempt < 5; attempt++)
        {
            size = Math.Max(needed, 4096) + 4096;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                (rc, needed) = call(buf, size);
                if (rc == 0)
                {
                    var bytes = new byte[size];
                    Marshal.Copy(buf, bytes, 0, size);
                    return bytes;
                }
                if (rc != ERROR_INSUFFICIENT_BUFFER) return null;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return null;
    }

    private static string TcpState(uint s) => s switch
    {
        1 => "Closed", 2 => "Listen", 3 => "SynSent", 4 => "SynReceived", 5 => "Established", 6 => "FinWait1",
        7 => "FinWait2", 8 => "CloseWait", 9 => "Closing", 10 => "LastAck", 11 => "TimeWait", 12 => "DeleteTcb",
        _ => "Unknown",
    };

    private static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    private IEnumerable<NetConnection> ReadTcp(int family, ProcessCache procs)
    {
        var t = GetTable((buf, size) =>
        {
            int s = size;
            uint rc = GetExtendedTcpTable(buf, ref s, true, family, TCP_TABLE_OWNER_PID_ALL, 0);
            return (rc, s);
        });
        if (t is null) yield break;
        int n = (int)BinaryPrimitives.ReadUInt32LittleEndian(t);
        int rowSize = family == AF_INET ? 24 : 56;
        for (int i = 0; i < n; i++)
        {
            int o = 4 + i * rowSize;
            if (o + rowSize > t.Length) yield break;
            IPAddress la, ra; uint lp, rp, state, pid;
            if (family == AF_INET)
            {
                state = Rd(t, o);
                la = new IPAddress(t.AsSpan(o + 4, 4)); lp = Rd(t, o + 8);
                ra = new IPAddress(t.AsSpan(o + 12, 4)); rp = Rd(t, o + 16);
                pid = Rd(t, o + 20);
            }
            else
            {
                la = new IPAddress(t.AsSpan(o, 16).ToArray(), Rd(t, o + 16)); lp = Rd(t, o + 20);
                ra = new IPAddress(t.AsSpan(o + 24, 16).ToArray(), Rd(t, o + 40)); rp = Rd(t, o + 44);
                state = Rd(t, o + 48); pid = Rd(t, o + 52);
            }
            string st = TcpState(state);
            var (name, path, sig) = procs.Get((int)pid);
            bool listen = st == "Listen";
            yield return new NetConnection
            {
                Protocol = "TCP", LocalAddress = la, LocalPort = Port(lp),
                RemoteAddress = listen ? null : ra, RemotePort = listen ? null : Port(rp),
                State = st, Pid = (int)pid, ProcessName = name, ExecutablePath = path, Signature = sig,
            };
        }
    }

    private IEnumerable<NetConnection> ReadUdp(int family, ProcessCache procs)
    {
        var t = GetTable((buf, size) =>
        {
            int s = size;
            uint rc = GetExtendedUdpTable(buf, ref s, true, family, UDP_TABLE_OWNER_PID, 0);
            return (rc, s);
        });
        if (t is null) yield break;
        int n = (int)BinaryPrimitives.ReadUInt32LittleEndian(t);
        int rowSize = family == AF_INET ? 12 : 28;
        for (int i = 0; i < n; i++)
        {
            int o = 4 + i * rowSize;
            if (o + rowSize > t.Length) yield break;
            IPAddress la; uint lp, pid;
            if (family == AF_INET) { la = new IPAddress(t.AsSpan(o, 4)); lp = Rd(t, o + 4); pid = Rd(t, o + 8); }
            else { la = new IPAddress(t.AsSpan(o, 16).ToArray(), Rd(t, o + 16)); lp = Rd(t, o + 20); pid = Rd(t, o + 24); }
            var (name, path, sig) = procs.Get((int)pid);
            yield return new NetConnection
            {
                Protocol = "UDP", LocalAddress = la, LocalPort = Port(lp), State = "-",
                Pid = (int)pid, ProcessName = name, ExecutablePath = path, Signature = sig,
            };
        }
    }

    private static uint Rd(byte[] b, int o) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o, 4));

    // ------------------------------------------------------------------ processes

    private sealed class ProcessCache(bool checkSignatures)
    {
        private readonly Dictionary<int, (string? Name, string? Path, SignatureStatus Sig)> _map = new();

        public (string? Name, string? Path, SignatureStatus Sig) Get(int pid)
        {
            if (_map.TryGetValue(pid, out var v)) return v;
            if (pid == 0) return _map[pid] = ("System Idle Process", null, SignatureStatus.SystemCatalog);
            if (pid == 4) return _map[pid] = ("System", null, SignatureStatus.SystemCatalog);
            string? name = null, path = null;
            try { using var p = Process.GetProcessById(pid); name = p.ProcessName; } catch { }
            path = QueryImagePath(pid);
            var sig = checkSignatures && path is not null ? Authenticode.Check(path) : SignatureStatus.Unknown;
            return _map[pid] = (name, path, sig);
        }
    }

    public static string? QueryImagePath(int pid)
    {
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var buf = new char[1024];
            uint size = (uint)buf.Length;
            unsafe
            {
                fixed (char* p = buf)
                    return QueryFullProcessImageName(h, 0, p, ref size) ? new string(buf, 0, (int)size) : null;
            }
        }
        finally { CloseHandle(h); }
    }

    // ------------------------------------------------------------------ adapters, proxy, hosts, ARP

    public static List<AdapterInfo> ReadAdapters()
    {
        var list = new List<AdapterInfo>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            try
            {
                var ip = ni.GetIPProperties();
                var mac = ni.GetPhysicalAddress().GetAddressBytes();
                long rx = 0, tx = 0;
                try { var s = ni.GetIPStatistics(); rx = s.BytesReceived; tx = s.BytesSent; } catch (NetworkInformationException) { }
                list.Add(new AdapterInfo(
                    ni.Name, ni.Description, ni.NetworkInterfaceType.ToString(), ni.OperationalStatus.ToString(),
                    mac.Length == 0 ? null : string.Join("-", mac.Select(b => b.ToString("X2"))),
                    ip.UnicastAddresses.Select(a => a.Address.ToString()).ToList(),
                    ip.GatewayAddresses.Select(g => g.Address.ToString()).Where(g => g != "0.0.0.0").ToList(),
                    ip.DnsAddresses.Select(d => d.ToString()).ToList(),
                    rx, tx));
            }
            catch (NetworkInformationException) { }
        }
        return list.OrderByDescending(a => a.Status == "Up").ThenBy(a => a.Name).ToList();
    }

    public static ProxySettings? ReadProxy()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (k is null) return null;
            return new ProxySettings(
                Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0) == 1,
                k.GetValue("ProxyServer") as string,
                k.GetValue("AutoConfigURL") as string,
                k.GetValue("ProxyOverride") as string);
        }
        catch (Exception) { return null; }
    }

    public static string? ReadHosts()
    {
        try { return File.ReadAllText(Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts")); }
        catch (Exception) { return null; }
    }

    public static List<ArpEntry> ReadArp()
    {
        var list = new List<ArpEntry>();
        int size = 0;
        GetIpNetTable(IntPtr.Zero, ref size, false);
        if (size <= 0) return list;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(buf, ref size, true) != 0) return list;
            var t = new byte[size];
            Marshal.Copy(buf, t, 0, size);
            int n = (int)Rd(t, 0);
            for (int i = 0; i < n; i++)
            {
                int o = 4 + i * 24;
                if (o + 24 > t.Length) break;
                int macLen = (int)Math.Min(Rd(t, o + 4), 8u);
                string mac = string.Join("-", t.AsSpan(o + 8, macLen).ToArray().Select(b => b.ToString("X2")));
                var addr = new IPAddress(t.AsSpan(o + 16, 4));
                string type = Rd(t, o + 20) switch { 3 => "Dynamic", 4 => "Static", 2 => "Invalid", _ => "Other" };
                if (type == "Invalid") continue;
                list.Add(new ArpEntry(addr, mac, type));
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }

    // ------------------------------------------------------------------ actions

    /// <summary>Processes the app refuses to terminate (stopping them crashes or destabilizes Windows).</summary>
    public static readonly HashSet<string> CriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "System Idle Process", "Registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
        "svchost", "fontdrvhost", "dwm", "explorer", "MsMpEng", "NisSrv", "SecurityHealthService", "MemCompression", "spoolsv",
        "AditCleaner",
    };

    public static void TerminateProcess(int pid, string? name)
    {
        if (pid <= 4 || (name is not null && CriticalProcesses.Contains(name)))
            throw new InvalidOperationException("Proses ini penting bagi Windows dan tidak boleh dihentikan.");
        using var p = Process.GetProcessById(pid);
        p.Kill(entireProcessTree: false);
    }

    // ------------------------------------------------------------------ P/Invoke

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial uint GetExtendedTcpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int af, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial uint GetExtendedUdpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int af, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetIpNetTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(IntPtr process, uint flags, char* buffer, ref uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr h);
}
