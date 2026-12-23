namespace ExchangeLiveLogAnalyzer.Core;

/// <summary>Datenquelle des Graphen. Getrennt, weil HttpProxy und IIS dieselben Anfragen protokollieren.</summary>
public enum TrafficKind { HttpProxy, Iis, Mail }

public sealed record TrafficPoint(DateTime Utc, long In, long Out, long Count);
public sealed record TrafficTop(string Name, long In, long Out, long Count);
public sealed record TrafficResult(List<TrafficPoint> Points, List<TrafficTop> TopIps, List<TrafficTop> TopServers, TimeSpan Bucket);

/// <summary>Minutengenaue Summen je Server und IP für 24 Stunden, unabhängig vom Eintragslimit der Live-Ansicht.</summary>
public sealed class TrafficStore
{
    private sealed class Sum { public long In, Out, Count; }
    private readonly SortedDictionary<long, Dictionary<(TrafficKind, string Server, string Ip), Sum>> _min = [];
    private const int Keep = 24 * 60, MaxPerMinute = 5000;

    public void Add(LogEvent e)
    {
        if (e.Backend || e.Bytes < 0) return;
        TrafficKind? k = e.Kind switch { LogKind.HttpProxy => TrafficKind.HttpProxy, LogKind.Iis => TrafficKind.Iis, LogKind.MessageTracking => TrafficKind.Mail, _ => null };
        if (k is not { } kind) return;
        long m = e.Utc.Ticks / TimeSpan.TicksPerMinute;
        lock (_min)
        {
            if (!_min.TryGetValue(m, out var d))
            {
                _min[m] = d = [];
                long limit = _min.Keys.Last() - Keep;
                while (_min.Keys.First() < limit) _min.Remove(_min.Keys.First());
            }
            var key = (kind, e.Server, e.ClientIp);
            if (!d.TryGetValue(key, out var s))
            {
                if (d.Count >= MaxPerMinute) key = (kind, e.Server, "(weitere)");
                if (!d.TryGetValue(key, out s)) d[key] = s = new Sum();
            }
            s.In += Math.Max(0, e.BytesIn); s.Out += Math.Max(0, e.BytesOut); s.Count++;
        }
    }

    public List<TrafficKind> Available() { lock (_min) return [.. _min.Values.SelectMany(d => d.Keys.Select(k => k.Item1)).Distinct().Order()]; }
    public List<string> Servers() { lock (_min) return [.. _min.Values.SelectMany(d => d.Keys.Select(k => k.Server)).Distinct().Order()]; }
    public void Clear() { lock (_min) _min.Clear(); }

    /// <summary>Endet beim neuesten Eintrag, damit auch importierte ältere Logs sinnvoll dargestellt werden.</summary>
    public TrafficResult Query(TrafficKind kind, int minutes, string? server, Func<string, bool>? hideIp)
    {
        int step = minutes switch { <= 120 => 1, <= 360 => 5, _ => 15 };
        lock (_min)
        {
            if (_min.Count == 0) return new([], [], [], TimeSpan.FromMinutes(step));
            long last = _min.Keys.Last() / step, first = last - minutes / step + 1;
            var pts = new Sum[last - first + 1];
            for (int i = 0; i < pts.Length; i++) pts[i] = new Sum();
            var ips = new Dictionary<string, Sum>(); var srv = new Dictionary<string, Sum>();
            foreach (var (m, d) in _min)
            {
                long b = m / step;
                if (b < first) continue;
                foreach (var ((k, s, ip), v) in d)
                {
                    if (k != kind || (server is not null && s != server) || (hideIp?.Invoke(ip) ?? false)) continue;
                    foreach (var t in (Sum[])[pts[b - first], Get(ips, ip.Length > 0 ? ip : "(ohne IP)"), Get(srv, s)]) { t.In += v.In; t.Out += v.Out; t.Count += v.Count; }
                }
            }
            static Sum Get(Dictionary<string, Sum> x, string n) => x.TryGetValue(n, out var s) ? s : x[n] = new Sum();
            static List<TrafficTop> Top(Dictionary<string, Sum> x) => [.. x.Select(p => new TrafficTop(p.Key, p.Value.In, p.Value.Out, p.Value.Count)).OrderByDescending(p => p.In + p.Out).Take(50)];
            return new([.. pts.Select((p, i) => new TrafficPoint(new DateTime((first + i) * step * TimeSpan.TicksPerMinute, DateTimeKind.Utc), p.In, p.Out, p.Count))], Top(ips), Top(srv), TimeSpan.FromMinutes(step));
        }
    }

    public static string Format(double b)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"];
        int i = 0;
        while (b >= 1024 && i < u.Length - 1) { b /= 1024; i++; }
        return (i == 0 || b >= 100 ? b.ToString("N0") : b.ToString("N1")) + " " + u[i];
    }
}
