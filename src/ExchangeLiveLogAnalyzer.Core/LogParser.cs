using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace ExchangeLiveLogAnalyzer.Core;

/// <summary>Regeln zur Ermittlung der echten Client-IP hinter einem Reverse-Proxy.</summary>
public sealed class ClientIpResolver(IpList trustedProxies, string xffField)
{
    private volatile IpList trustedProxies = trustedProxies;
    private volatile string _xff = xffField;
    public string XffField => _xff;

    /// <summary>Übernimmt geänderte Proxys ohne Neustart des Mitlesens.</summary>
    public void Update(IpList proxies, string xffField) { trustedProxies = proxies; _xff = xffField; }

    /// <summary>Bewertet bereits gelesene Zeilen neu, wenn sich die Proxyliste geändert hat.</summary>
    public void Reapply(LogEvent e)
    {
        if (e.Kind is not (LogKind.Iis or LogKind.HttpErr or LogKind.SmtpReceive or LogKind.SmtpSend)) return;
        var peer = e.Kind switch { LogKind.Iis or LogKind.HttpErr => e.Get("c-ip"), LogKind.SmtpReceive or LogKind.SmtpSend => e.Get("remote-endpoint"), _ => "" };
        if (peer.Length == 0) return;
        e.IpIsProxy = e.IpVerified = false;
        var x = e.Kind == LogKind.Iis ? e.Get(XffField) : "";
        Resolve(e, peer, x == "-" ? "" : x);
    }

    public void Resolve(LogEvent ev, string peer, string xff)
    {
        if (!IpUtil.TryNormalize(peer, out var ip)) return;
        if (!trustedProxies.Contains(ip)) { ev.ClientIp = ip; ev.IpVerified = true; return; }

        // Von rechts lesen: Nur den Eintrag, den der eigene Proxy angehängt hat, kann der Client nicht fälschen.
        var parts = xff.Replace("+", "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = parts.Length - 1; i >= 0; i--)
        {
            if (!IpUtil.TryNormalize(parts[i], out var c)) break;
            if (trustedProxies.Contains(c)) continue;
            ev.ClientIp = c; ev.IpVerified = true; return;
        }
        ev.ClientIp = ip; ev.IpIsProxy = true;
    }
}

/// <summary>Zustandsbehafteter Parser für genau eine Datei (IIS/W3C und Exchange-CSV).</summary>
public sealed partial class LogParser(LogKind kind, string server, string source, bool backend, ClientIpResolver ips)
{
    private FieldSchema? _schema;
    private bool _csv = kind is not (LogKind.Iis or LogKind.HttpErr);
    public string File { get; set; } = "";

    [GeneratedRegex(@"(?:for user|for)\s+['""<]?([^\s'"">,]+)", RegexOptions.IgnoreCase)]
    private static partial Regex SmtpUser();

    public LogEvent? Parse(string line)
    {
        line = line.TrimEnd('\r');
        if (line.Length == 0) return null;
        if (line[0] == '\uFEFF') line = line[1..];
        if (line.StartsWith('#'))
        {
            if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
            {
                var f = line[8..].Trim();
                _csv = f.Contains(',');
                _schema = new FieldSchema(f.Split(_csv ? ',' : ' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), _csv);
            }
            return null;
        }
        if (_csv && IsHeader(line))
        {
            _schema = new FieldSchema(line.Split(',', StringSplitOptions.TrimEntries), true);
            return null;
        }
        if (_schema is null) return null;

        var v = Split(line, _csv);
        if (v.Length < Math.Min(3, _schema.Names.Length)) return null;
        var ev = new LogEvent { Server = server, Source = source, Kind = kind, Backend = backend, Raw = line, Schema = _schema, Values = v, File = File };
        if (!FillTime(ev)) return null;
        switch (kind)
        {
            case LogKind.Iis: Iis(ev); break;
            case LogKind.HttpErr: HttpErr(ev); break;
            case LogKind.HttpProxy: Proxy(ev); break;
            case LogKind.SmtpReceive or LogKind.SmtpSend: Smtp(ev); break;
            case LogKind.MessageTracking: Tracking(ev); break;
            default: Generic(ev); break;
        }
        return ev;
    }

    private static bool IsHeader(string l) =>
        l.StartsWith("DateTime,", StringComparison.OrdinalIgnoreCase) || l.StartsWith("TimeStamp,", StringComparison.OrdinalIgnoreCase)
        || l.StartsWith("date-time,", StringComparison.OrdinalIgnoreCase);

    private static bool FillTime(LogEvent ev)
    {
        var d = ev.Get("date");
        string t = d.Length > 0 ? d + " " + ev.Get("time") : "";
        if (t.Length == 0) foreach (var n in (string[])["date-time", "DateTime", "TimeStamp"])
            if ((t = ev.Get(n)).Length > 0) break;
        if (!DateTime.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var utc)) return false;
        ev.Utc = utc;
        return true;
    }

    private static string Dash(string s) => s == "-" ? "" : s;
    private static int Int(string s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : 0;
    private static long Lng(string s) => long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : 0;

    private static long Size(string s) => long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var i) ? i : -1;

    private void Iis(LogEvent ev)
    {
        ev.BytesIn = Size(ev.Get("cs-bytes")); ev.BytesOut = Size(ev.Get("sc-bytes"));
        ips.Resolve(ev, ev.Get("c-ip"), Dash(ev.Get(ips.XffField)));
        ev.User = Dash(ev.Get("cs-username"));
        ev.Method = Dash(ev.Get("cs-method"));
        var q = Dash(ev.Get("cs-uri-query"));
        ev.Target = ev.Get("cs-uri-stem") + (q.Length > 0 ? "?" + q : "");
        ev.Status = Int(ev.Get("sc-status"));
        ev.SubStatus = Int(ev.Get("sc-substatus"));
        ev.Win32 = Lng(ev.Get("sc-win32-status"));
        ev.UserAgent = Dash(ev.Get("cs(User-Agent)")).Replace('+', ' ');
        var tt = ev.Get("time-taken");
        ev.DurationMs = tt.Length > 0 ? Lng(tt) : -1;
    }

    private void HttpErr(LogEvent ev)
    {
        ips.Resolve(ev, ev.Get("c-ip"), "");
        ev.Method = Dash(ev.Get("cs-method"));
        ev.Target = Dash(ev.Get("cs-uri")) is { Length: > 0 } u ? u : Dash(ev.Get("s-reason"));
        ev.Status = Int(ev.Get("sc-status"));
    }

    private static void Proxy(LogEvent ev)
    {
        // ClientIpAddress kann aus einem vom Client gesetzten Header stammen -> nie als verifiziert werten.
        if (IpUtil.TryNormalize(ev.Get("ClientIpAddress"), out var ip)) ev.ClientIp = ip;
        ev.User = Dash(ev.Get("AuthenticatedUser"));
        ev.Method = ev.Get("Method");
        var q = ev.Get("UrlQuery");
        ev.Target = ev.Get("UrlStem") + (q.Length > 0 ? (q.StartsWith('?') ? "" : "?") + q : "");
        ev.Status = Int(ev.Get("HttpStatus"));
        ev.UserAgent = ev.Get("UserAgent");
        ev.BytesIn = Size(ev.Get("RequestBytes")); ev.BytesOut = Size(ev.Get("ResponseBytes"));
        var tt = ev.Get("TotalRequestTime");
        ev.DurationMs = tt.Length > 0 ? Lng(tt.Split('.')[0]) : -1;
    }

    private void Smtp(LogEvent ev)
    {
        ips.Resolve(ev, ev.Get("remote-endpoint"), "");
        var data = ev.Get("data");
        var ctx = ev.Get("context");
        var dir = ev.Get("event");
        ev.Method = dir switch { "<" => "<", ">" => ">", "+" => "Verbunden", "-" => "Getrennt", _ => dir };
        ev.Target = data.Length > 0 ? (ctx.Length > 0 ? data + "  |  " + ctx : data) : ctx;
        // Antwortcode: beim Empfang sendet der Server (">"), beim Versand antwortet die Gegenstelle ("<").
        if (dir == (kind == LogKind.SmtpReceive ? ">" : "<") && data.Length >= 3) ev.Status = Int(data[..3]);
        if (ctx.Contains("authenticat", StringComparison.OrdinalIgnoreCase) && SmtpUser().Match(ctx) is { Success: true } m) ev.User = m.Groups[1].Value;
    }

    private static void Tracking(LogEvent ev)
    {
        foreach (var f in (string[])["original-client-ip", "client-ip"])
            if (IpUtil.TryNormalize(ev.Get(f), out var ip)) { ev.ClientIp = ip; break; }
        ev.User = ev.Get("sender-address");
        ev.Method = ev.Get("event-id");
        // Eine Mail durchläuft viele Ereignisse; nur Annahme und Versand zählen als Verkehr.
        if (ev.Method.Equals("RECEIVE", StringComparison.OrdinalIgnoreCase)) ev.BytesIn = Size(ev.Get("total-bytes"));
        else if (ev.Method.Equals("SEND", StringComparison.OrdinalIgnoreCase)) ev.BytesOut = Size(ev.Get("total-bytes"));
        ev.Target = $"{ev.Get("recipient-address")}  |  {ev.Get("message-subject")}";
    }

    private static void Generic(LogEvent ev)
    {
        foreach (var f in (string[])["ClientIpAddress", "ClientIP", "client-ip"])
            if (IpUtil.TryNormalize(ev.Get(f), out var ip)) { ev.ClientIp = ip; break; }
        ev.Target = ev.Raw.Length > 600 ? ev.Raw[..600] : ev.Raw;
    }

    public static string[] Split(string line, bool csv) => csv ? SplitCsv(line) : line.Split(' ');

    public static string[] SplitCsv(string line)
    {
        if (!line.Contains('"')) return line.Split(',');
        var res = new List<string>(32);
        var sb = new StringBuilder();
        bool q = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (q)
            {
                if (c != '"') sb.Append(c);
                else if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else q = false;
            }
            else if (c == '"') q = true;
            else if (c == ',') { res.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        res.Add(sb.ToString());
        return [.. res];
    }
}
