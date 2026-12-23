using System.Text.RegularExpressions;

namespace ExchangeLiveLogAnalyzer.Core;

/// <summary>
/// Filtersprache der Live-Ansicht, Begriffe werden UND-verknüpft:
///   text   -text   ip:1.2.3   ip:10.0.0.0/8   user:mueller   status:&gt;=400   status:5xx   src:smtp   server:exse
///   angriff:*   angriff:"Brute Force"   ua:curl   url:/owa   feld:Wert (beliebige Logspalte)   /regex/   "text mit leerzeichen"
/// </summary>
public sealed partial class EventFilter
{
    private readonly List<Func<LogEvent, bool>> _terms = [];
    public string? Error { get; private set; }
    public bool IsEmpty => _terms.Count == 0;

    [GeneratedRegex("""-?(?:/(?:\\.|[^/\\])+/(?=\s|$)|[\w()-]+:"[^"]*"|"[^"]*"|\S+)""")]
    private static partial Regex Token();
    [GeneratedRegex(@"^(>=|<=|>|<|=)?(\d+)$")]
    private static partial Regex Num();

    public static EventFilter Parse(string text)
    {
        var f = new EventFilter();
        foreach (Match m in Token().Matches(text))
        {
            var t = m.Value;
            bool neg = t.Length > 1 && t[0] == '-';
            if (neg) t = t[1..];
            Func<LogEvent, bool>? p;
            try { p = f.Term(t); }
            catch (ArgumentException ex) { f.Error = "Ungültiger Ausdruck: " + ex.Message; continue; }
            if (p is not null) f._terms.Add(neg ? e => !p(e) : p);
        }
        return f;
    }

    public bool Match(LogEvent e)
    {
        foreach (var t in _terms) if (!t(e)) return false;
        return true;
    }

    private static bool Has(string s, string v) => s.Contains(v, StringComparison.OrdinalIgnoreCase);

    private Func<LogEvent, bool>? Term(string t)
    {
        if (t.Length > 2 && t[0] == '/' && t[^1] == '/' && !t.StartsWith("/owa/") && !t.StartsWith("/ecp/"))
        {
            // NonBacktracking: Logzeilen sind Fremddaten, ein Ausdruck darf die Anzeige nicht aufhängen.
            var r = new Regex(t[1..^1], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
            return e => r.IsMatch(e.Raw);
        }
        int c = t.IndexOf(':');
        if (c > 0 && !t.StartsWith('"'))
        {
            var k = t[..c].ToLowerInvariant();
            var v = t[(c + 1)..].Trim('"');
            if (v.Length == 0) return null;
            switch (k)
            {
                case "ip" when v.Contains('/'):
                    var net = new IpList([v]);
                    if (net.Invalid.Count > 0) throw new ArgumentException(v);
                    return e => net.Contains(e.ClientIp);
                case "ip": return e => e.ClientIp.StartsWith(v, StringComparison.OrdinalIgnoreCase);
                case "user": return e => Has(e.User, v);
                case "server": return e => Has(e.Server, v);
                case "src": return e => Has(e.Source, v) || Has(e.Kind.ToString(), v);
                case "ua": return e => Has(e.UserAgent, v);
                case "url": return e => Has(e.Target, v);
                case "method": return e => e.Method.Equals(v, StringComparison.OrdinalIgnoreCase);
                case "status": return Status(v);
                case "angriff": return e => e.IsAttack && (v == "*" || Has(e.Attack, v) || Has(e.AttackCategory, v));
                default: return e => (e.Schema?.IndexOf(k) ?? -1) >= 0 ? Has(e.Get(k), v) : Has(e.Raw, t);
            }
        }
        var s = t.Trim('"');
        return s.Length == 0 ? null : e => Has(e.Raw, s) || Has(e.Server, s) || Has(e.ClientIp, s);
    }

    private static Func<LogEvent, bool> Status(string v)
    {
        if (v.Length == 3 && v.EndsWith("xx", StringComparison.OrdinalIgnoreCase) && char.IsDigit(v[0])) { int h = v[0] - '0'; return e => e.Status / 100 == h; }
        var m = Num().Match(v);
        if (!m.Success) throw new ArgumentException("status:" + v);
        int n = int.Parse(m.Groups[2].Value);
        return m.Groups[1].Value switch
        {
            ">=" => e => e.Status >= n,
            "<=" => e => e.Status > 0 && e.Status <= n,
            ">" => e => e.Status > n,
            "<" => e => e.Status > 0 && e.Status < n,
            _ => e => e.Status == n,
        };
    }
}
