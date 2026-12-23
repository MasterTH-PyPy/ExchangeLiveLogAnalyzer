using System.Net;
using System.Net.Sockets;

namespace ExchangeLiveLogAnalyzer.Core;

public static class IpUtil
{
    /// <summary>Normalisiert "1.2.3.4:443", "[::1]:25", "fe80::1%4" und ::ffff:1.2.3.4 zu einer reinen IP.</summary>
    public static bool TryNormalize(string? text, out string ip)
    {
        ip = "";
        if (string.IsNullOrWhiteSpace(text)) return false;
        var s = text.Trim().Trim('"');
        if (s.StartsWith('['))
        {
            int e = s.IndexOf(']');
            if (e < 0) return false;
            s = s[1..e];
        }
        else if (s.Count(c => c == ':') == 1) s = s[..s.IndexOf(':')];
        int z = s.IndexOf('%');
        if (z > 0) s = s[..z];
        // IPAddress.Parse akzeptiert auch "1" oder "0x7f.1" - hier nur echte Schreibweisen zulassen.
        if (!s.Contains(':') && s.Count(c => c == '.') != 3) return false;
        if (!IPAddress.TryParse(s, out var a)) return false;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        ip = a.ToString();
        return true;
    }

    public static bool IsPrivate(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return true;
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any)) return true;
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
            return a.IsIPv6LinkLocal || a.IsIPv6UniqueLocal || a.IsIPv6Multicast || a.IsIPv6SiteLocal;
        var b = a.GetAddressBytes();
        return b[0] is 10 or 0 or >= 224
            || (b[0] == 172 && b[1] is >= 16 and <= 31)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 100 && b[1] is >= 64 and <= 127);
    }
}

/// <summary>Liste aus Einzel-IPs und CIDR-Netzen.</summary>
public sealed class IpList
{
    private readonly List<IPNetwork> _nets = [];
    public List<string> Invalid { get; } = [];

    public IpList(IEnumerable<string> entries)
    {
        foreach (var raw in entries)
        {
            var e = raw.Split('#')[0].Trim();
            if (e.Length == 0) continue;
            if (TryNet(e, out var n)) _nets.Add(n); else Invalid.Add(e);
        }
    }

    private static bool TryNet(string e, out IPNetwork net)
    {
        net = default;
        var p = e.Split('/');
        if (p.Length > 2 || !IpUtil.TryNormalize(p[0], out var ip)) return false;
        var a = IPAddress.Parse(ip);
        int max = a.AddressFamily == AddressFamily.InterNetwork ? 32 : 128, len = max;
        if (p.Length == 2 && (!int.TryParse(p[1], out len) || len < 0 || len > max)) return false;
        var b = a.GetAddressBytes();
        for (int i = 0; i < b.Length; i++)      // Hostbits löschen: 10.0.0.5/24 -> 10.0.0.0/24
        {
            int keep = Math.Clamp(len - i * 8, 0, 8);
            b[i] &= (byte)(0xFF << (8 - keep));
        }
        net = new IPNetwork(new IPAddress(b), len);
        return true;
    }

    public bool Contains(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false;
        foreach (var n in _nets)
            if (n.BaseAddress.AddressFamily == a.AddressFamily && n.Contains(a)) return true;
        return false;
    }
}
