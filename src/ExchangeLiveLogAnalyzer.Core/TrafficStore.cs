namespace ExchangeLiveLogAnalyzer.Core;

/// <summary>Datenquelle des Graphen. Getrennt, weil HttpProxy und IIS dieselben Anfragen protokollieren.</summary>
public enum TrafficKind { HttpProxy, Iis, Mail }

public sealed record TrafficPoint(DateTime Utc, long In, long Out, long Count);
public sealed record TrafficTop(string Name, long In, long Out, long Count);
public sealed record TrafficResult(List<TrafficPoint> Points, List<TrafficTop> TopIps, List<TrafficTop> TopServers, TimeSpan Bucket);

/// <summary>Minutengenaue Summen je Server und IP für 24 Stunden, unabhängig vom Eintragslimit der Live-Ansicht.</summary>
public sealed class TrafficStore
{
    private struct Sum { public long In, Out; public int Count; }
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
            // Verdichtete Zeiträume nicht wieder aufreißen: Nachzügler landen im passenden Block.
            long last = _min.Count > 0 ? Math.Max(_last, m) : m;
            m = Floor(m, last);
            if (m < last - Keep) return;
            if (last > _last) { _last = last; if (last >= _nextCompact) { Condense(); _nextCompact = last + 5; } }
            if (!_min.TryGetValue(m, out var d)) _min[m] = d = [];
            AddTo(d, (kind, e.Server, e.ClientIp), Math.Max(0, e.BytesIn), Math.Max(0, e.BytesOut), 1);
        }
    }

    private long _last = long.MinValue, _nextCompact;

    /// <summary>Bis 130 Minuten minutengenau, bis 6 Stunden in 5-Minuten-, danach in 15-Minuten-Blöcken, passend zu den Stufen des Graphen.</summary>
    private static long Floor(long m, long last) => last - m <= 130 ? m : last - m <= 375 ? m - m % 5 : m - m % 15;

    private static void AddTo(Dictionary<(TrafficKind, string Server, string Ip), Sum> d, (TrafficKind, string, string) key, long i, long o, int n)
    {
        if (d.Count >= MaxPerMinute && !d.ContainsKey(key)) key.Item3 = "(weitere)";
        ref var s = ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(d, key, out _);
        s.In += i; s.Out += o; s.Count += n;
    }

    private void Condense()
    {
        foreach (var k in _min.Keys.ToList())
        {
            if (k < _last - Keep) { _min.Remove(k); continue; }
            long f = Floor(k, _last);
            if (f == k) continue;
            var src = _min[k]; _min.Remove(k);
            if (!_min.TryGetValue(f, out var dst)) { _min[f] = src; continue; }
            foreach (var (key, v) in src) AddTo(dst, key, v.In, v.Out, v.Count);
        }
    }

    public List<TrafficKind> Available() { lock (_min) return [.. _min.Values.SelectMany(d => d.Keys.Select(k => k.Item1)).Distinct().Order()]; }
    public List<string> Servers() { lock (_min) return [.. _min.Values.SelectMany(d => d.Keys.Select(k => k.Server)).Distinct().Order()]; }
    public void Clear() { lock (_min) { _min.Clear(); _last = long.MinValue; _nextCompact = 0; } }

    /// <summary>Endet beim neuesten Eintrag, damit auch importierte ältere Logs sinnvoll dargestellt werden.</summary>
    public TrafficResult Query(TrafficKind kind, int minutes, string? server, Func<string, bool>? hideIp)
    {
        int step = minutes switch { <= 120 => 1, <= 360 => 5, _ => 15 };
        lock (_min)
        {
            if (_min.Count == 0) return new([], [], [], TimeSpan.FromMinutes(step));
            long last = _last / step, first = last - minutes / step + 1;
            var pts = new Sum[last - first + 1];
            var ips = new Dictionary<string, Sum>(); var srv = new Dictionary<string, Sum>();
            foreach (var (m, d) in _min)
            {
                long b = m / step;
                if (b < first) continue;
                foreach (var ((k, s, ip), v) in d)
                {
                    if (k != kind || (server is not null && s != server) || (hideIp?.Invoke(ip) ?? false)) continue;
                    Plus(ref pts[b - first], v);
                    Plus(ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(ips, ip.Length > 0 ? ip : "(ohne IP)", out _), v);
                    Plus(ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(srv, s, out _), v);
                }
            }
            static void Plus(ref Sum t, in Sum v) { t.In += v.In; t.Out += v.Out; t.Count += v.Count; }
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
