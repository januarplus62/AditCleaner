using System.Net;
using System.Net.Sockets;

namespace AditCleaner.Core.Audit;

public static class IpClassifier
{
    public static IPAddress Normalize(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    public static bool IsUnspecified(IPAddress a)
    {
        a = Normalize(a);
        return a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any);
    }

    public static bool IsLoopback(IPAddress a) => IPAddress.IsLoopback(Normalize(a));

    public static bool IsPrivate(IPAddress a)
    {
        a = Normalize(a);
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)   // carrier-grade NAT
                || (b[0] == 169 && b[1] == 254);                // link-local
        }
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = a.GetAddressBytes();
            return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || (b[0] & 0xFE) == 0xFC; // fc00::/7 unique local
        }
        return false;
    }

    public static bool IsMulticastOrBroadcast(IPAddress a)
    {
        a = Normalize(a);
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            return b[0] >= 224 || a.Equals(IPAddress.Broadcast);
        }
        return a.IsIPv6Multicast;
    }

    /// <summary>A routable, public internet address.</summary>
    public static bool IsExternal(IPAddress a) =>
        !IsUnspecified(a) && !IsLoopback(a) && !IsPrivate(a) && !IsMulticastOrBroadcast(a);
}
