using System.Text.RegularExpressions;

namespace ExchangeLiveLogAnalyzer.Core;

public enum ExcludeField { IpSubnetz, ZielUrl, Benutzer, Quelle, Server, UserAgent, Text }

public sealed class ExcludeRule
{
    public bool Enabled { get; set; } = true;
    public ExcludeField Field { get; set; }
    /// <summary>IP/CIDR (mehrere mit Komma) bzw. Text; * als Platzhalter, ohne * genügt "enthält".</summary>
    public string Value { get; set; } = "";
    public string Note { get; set; } = "";

    /// <summary>Fehlertext oder null, wenn der Wert gültig ist.</summary>
    public string? Check() => Value.Trim().Length == 0 ? "Wert fehlt"
        : Field == ExcludeField.IpSubnetz && new IpList(Value.Split(',')).Invalid is { Count: > 0 } bad ? "Ungültige IP oder ungültiges Subnetz: " + string.Join(", ", bad) : null;

    public Func<LogEvent, bool> Compile()
    {
        var v = Value.Trim();
        if (Field == ExcludeField.IpSubnetz) { var l = new IpList(v.Split(',')); return e => e.ClientIp.Length > 0 && l.Contains(e.ClientIp); }
        Func<string, bool> m;
        if (v.Contains('*'))
        {
            var r = new Regex("^" + Regex.Escape(v).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline | RegexOptions.NonBacktracking);
            m = r.IsMatch;
        }
        else m = s => s.Contains(v, StringComparison.OrdinalIgnoreCase);
        return Field switch
        {
            ExcludeField.ZielUrl => e => m(e.Target),
            ExcludeField.Benutzer => e => m(e.User),
            ExcludeField.Quelle => e => m(e.Source),
            ExcludeField.Server => e => m(e.Server),
            ExcludeField.UserAgent => e => m(e.UserAgent),
            _ => e => m(e.Raw),
        };
    }
}

/// <summary>Blendet Einträge nur aus der Anzeige aus. Die Angriffserkennung sieht weiterhin alles.</summary>
public sealed class ExcludeSet
{
    private readonly List<Func<LogEvent, bool>> _rules;
    private readonly IpList _ips;
    public int Count => _rules.Count;

    public ExcludeSet(IEnumerable<ExcludeRule> rules)
    {
        var act = rules.Where(r => r.Enabled && r.Check() is null).ToList();
        _rules = [.. act.Select(r => r.Compile())];
        _ips = new IpList(act.Where(r => r.Field == ExcludeField.IpSubnetz).SelectMany(r => r.Value.Split(',')));
    }

    public bool Hides(LogEvent e)
    {
        foreach (var r in _rules) if (r(e)) return true;
        return false;
    }

    public bool HidesIp(string ip) => _ips.Contains(ip);
}
