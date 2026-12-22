using System.Net;
using System.Net.NetworkInformation;

namespace AditCleaner.Core.Platform;

/// <summary>Network throughput and connectivity for the dashboard, using only System.Net APIs.</summary>
public sealed class NetworkSampler
{
    private long _lastRx, _lastTx;
    private DateTime _lastAt;

    public sealed record Throughput(double RxBytesPerSec, double TxBytesPerSec, int ActiveAdapters);

    public Throughput? Sample()
    {
        try
        {
            long rx = 0, tx = 0;
            int active = 0;
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                active++;
                var s = ni.GetIPStatistics();
                rx += s.BytesReceived;
                tx += s.BytesSent;
            }
            var now = DateTime.UtcNow;
            Throughput? result = null;
            if (_lastAt != default)
            {
                double secs = (now - _lastAt).TotalSeconds;
                if (secs > 0) result = new Throughput(Math.Max(0, (rx - _lastRx) / secs), Math.Max(0, (tx - _lastTx) / secs), active);
            }
            (_lastRx, _lastTx, _lastAt) = (rx, tx, now);
            return result;
        }
        catch (NetworkInformationException) { return null; }
    }

    public enum Connectivity { Unknown, NoNetwork, LocalOnly, Internet }

    /// <summary>
    /// Network available + a gateway exists = LocalOnly. If allowed, a DNS lookup of Windows' own
    /// connectivity-test host (the same one Windows NCSI uses) upgrades it to Internet. No data is sent.
    /// </summary>
    public static async Task<Connectivity> CheckConnectivityAsync(bool allowDnsProbe, CancellationToken ct = default)
    {
        try
        {
            if (!NetworkInterface.GetIsNetworkAvailable()) return Connectivity.NoNetwork;
            bool gateway = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .Any(n => n.GetIPProperties().GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any)));
            if (!gateway) return Connectivity.LocalOnly;
            if (!allowDnsProbe) return Connectivity.Unknown;

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(3));
            var addrs = await Dns.GetHostAddressesAsync("www.msftconnecttest.com", cts.Token).ConfigureAwait(false);
            return addrs.Length > 0 ? Connectivity.Internet : Connectivity.LocalOnly;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Connectivity.LocalOnly;
        }
    }
}
