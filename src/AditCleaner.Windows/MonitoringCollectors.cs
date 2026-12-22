using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;
using AditCleaner.Core.Monitoring;

namespace AditCleaner.Windows;

/// <summary>Reads the inputs for interception monitoring and system snapshots. Read-only.</summary>
[SupportedOSPlatform("windows")]
public static class MonitoringCollectors
{
    /// <summary>
    /// Trusted root certificates. The CurrentUser root store also shows the machine's roots, so only certificates
    /// that exist for this user alone are reported with Store = CurrentUser.
    /// </summary>
    public static (List<RootCertInfo> Roots, bool Ok) ReadRootCertificates(IAppLogger? log = null)
    {
        var list = new List<RootCertInfo>();
        bool ok = true;
        var machine = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var loc in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using var store = new X509Store(StoreName.Root, loc);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var c in store.Certificates)
                {
                    using (c)
                    {
                        if (loc == StoreLocation.LocalMachine) machine.Add(c.Thumbprint);
                        else if (machine.Contains(c.Thumbprint)) continue;
                        int? keySize = null;
                        try { using var rsa = c.GetRSAPublicKey(); keySize = rsa?.KeySize; } catch (CryptographicException) { }
                        try { if (keySize is null) { using var ec = c.GetECDsaPublicKey(); keySize = ec?.KeySize; } } catch (CryptographicException) { }
                        list.Add(new RootCertInfo
                        {
                            Store = loc.ToString(),
                            Thumbprint = c.Thumbprint,
                            Subject = c.Subject,
                            Issuer = c.Issuer,
                            NotBefore = c.NotBefore,
                            NotAfter = c.NotAfter,
                            KeyAlgorithm = c.PublicKey.Oid.FriendlyName,
                            KeySize = keySize,
                            FriendlyName = string.IsNullOrEmpty(c.FriendlyName) ? null : c.FriendlyName,
                        });
                    }
                }
            }
            catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException)
            {
                ok = false;
                log?.Warn("Root store read failed", new { loc, ex.Message });
            }
        }
        return (list, ok);
    }

    public static async Task<NetworkState> ReadNetworkStateAsync(IAppLogger? log = null, CancellationToken ct = default)
    {
        var snap = await new NetworkCollector().CollectAsync(checkSignatures: false, ct);
        var (roots, ok) = ReadRootCertificates(log);
        return NetworkState.From(snap, roots, ok, DateTimeOffset.Now);
    }

    /// <summary>Startup entries, installed software, listening TCP ports, services, scheduled tasks and root certificates.</summary>
    public static async Task<SystemSnapshot> ReadSystemSnapshotAsync(IAppLogger? log = null, CancellationToken ct = default)
    {
        var snap = new SystemSnapshot { At = DateTimeOffset.Now };
        void Try(string cat, Action a)
        {
            try { a(); }
            catch (Exception ex) { snap.Unreadable.Add(cat); log?.Warn("Snapshot category failed", new { cat, ex.Message }); }
        }

        await Task.Run(() =>
        {
            Try(SystemSnapshot.Categories.Startup, () =>
            {
                foreach (var s in OptimizationCollectors.ReadStartupItems())
                    snap.Items.Add(new(SystemSnapshot.Categories.Startup, $"{s.Source}|{s.Name}", s.Name,
                        $"{s.Command}{(s.Enabled ? "" : " (nonaktif)")}", RiskLevel.Medium));
            });
            Try(SystemSnapshot.Categories.Software, () =>
            {
                foreach (var a in OptimizationCollectors.ReadInstalledApps(checkSignatures: false))
                    snap.Items.Add(new(SystemSnapshot.Categories.Software, $"{a.Name}|{a.Architecture}", a.Name,
                        a.Version ?? "-", AditCleaner.Core.Software.SoftwareAnalyzer.HighRiskNames.Any(n => a.Name.Contains(n, StringComparison.OrdinalIgnoreCase)) ? RiskLevel.High : RiskLevel.Low));
            });
            Try(SystemSnapshot.Categories.Service, () =>
            {
                foreach (var s in OptimizationCollectors.ReadServices())
                    snap.Items.Add(new(SystemSnapshot.Categories.Service, s.Name, string.IsNullOrEmpty(s.DisplayName) ? s.Name : s.DisplayName,
                        $"{s.StartType} | {s.ImagePath}", s.IsWindows ? RiskLevel.Low : RiskLevel.Medium));
            });
            Try(SystemSnapshot.Categories.Task, () =>
            {
                foreach (var g in SecurityAuditCollector.ReadScheduledTasks().GroupBy(t => t.Path, StringComparer.OrdinalIgnoreCase))
                {
                    var t = g.First();
                    string cmd = string.Join(" ; ", g.Select(x => (x.Command + " " + x.Arguments).Trim()));
                    snap.Items.Add(new(SystemSnapshot.Categories.Task, g.Key, g.Key, cmd + (t.Enabled ? "" : " (nonaktif)"),
                        g.Key.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) ? RiskLevel.Low : RiskLevel.Medium));
                }
            });
            Try(SystemSnapshot.Categories.RootCert, () =>
            {
                var (roots, ok) = ReadRootCertificates(log);
                if (!ok) throw new InvalidOperationException("root store");
                foreach (var r in roots)
                {
                    var cls = RootCertificateAuditor.Classify(r);
                    var risk = cls.Category switch
                    {
                        RootCategory.KnownMalicious => RiskLevel.Critical,
                        RootCategory.InterceptionTool => RiskLevel.High,
                        RootCategory.Unknown => RiskLevel.Medium,
                        _ => RiskLevel.Low,
                    };
                    snap.Items.Add(new(SystemSnapshot.Categories.RootCert, $"{r.Store}|{r.Key}", r.SimpleName, $"{r.StoreText} • {r.Thumbprint}", risk));
                }
            });
        }, ct);

        try
        {
            var net = await new NetworkCollector().CollectAsync(checkSignatures: false, ct);
            foreach (var c in net.Connections.Where(c => c.Protocol == "TCP" && c.State == "Listen"))
            {
                bool loopback = System.Net.IPAddress.IsLoopback(c.LocalAddress);
                string proc = c.ProcessName ?? $"PID {c.Pid}";
                // Dynamic ports change between boots; compare them by process instead of number.
                string key = c.LocalPort >= 49152 ? $"tcp:dyn:{proc}:{(loopback ? "lo" : "any")}" : $"tcp:{c.LocalPort}:{(loopback ? "lo" : "any")}";
                string label = c.LocalPort >= 49152 ? $"TCP port dinamis ({proc})" : $"TCP {c.LocalPort}";
                snap.Items.Add(new(SystemSnapshot.Categories.Port, key, label + (loopback ? " (lokal saja)" : ""),
                    c.LocalPort >= 49152 ? proc : $"{proc} • {c.ExecutablePath}", loopback ? RiskLevel.Low : RiskLevel.Medium));
            }
        }
        catch (Exception ex)
        {
            snap.Unreadable.Add(SystemSnapshot.Categories.Port);
            log?.Warn("Snapshot ports failed", new { ex.Message });
        }
        return snap;
    }
}
