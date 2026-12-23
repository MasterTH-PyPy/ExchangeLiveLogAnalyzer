using System.Text;

namespace ExchangeLiveLogAnalyzer.Core;

public static class Export
{
    /// <summary>CSV-Zelle. Werte, die Excel als Formel ausführen würde, werden entschärft (Loginhalte stammen von außen).</summary>
    public static string Cell(string s)
    {
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t') s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
    }

    public static void Csv(string path, IEnumerable<LogEvent> events)
    {
        using var w = new StreamWriter(path, false, new UTF8Encoding(true));
        w.WriteLine("Zeit;Server;Quelle;IP;Benutzer;Methode;Status;Dauer ms;Ziel;User-Agent;Rohzeile");
        foreach (var e in events)
            w.WriteLine(string.Join(';', ((string[])[e.Local.ToString("yyyy-MM-dd HH:mm:ss.fff"), e.Server, e.Source, e.ClientIp, e.User, e.Method,
                e.Status == 0 ? "" : e.Status.ToString(), e.DurationMs < 0 ? "" : e.DurationMs.ToString(), e.Target, e.UserAgent, e.Raw]).Select(Cell)));
    }

    public static void Cves(string path, IEnumerable<(string Server, ServerAssessment A)> rows)
    {
        using var w = new StreamWriter(path, false, new UTF8Encoding(true));
        w.WriteLine("Server;Build;Produkt;CVE;Status;CVSS;KEV;Typ;Behoben ab;Hinweis;Link");
        foreach (var (srv, a) in rows)
            foreach (var c in a.Cves)
                w.WriteLine(string.Join(';', ((string[])[srv, a.Build?.ToString() ?? "", a.Branch?.Product ?? "", c.Cve.Id, c.State.ToString(), c.Cve.Cvss?.ToString("0.0") ?? "",
                    c.Cve.Kev ? "ja" : "", c.Cve.Type, c.FixHint, c.Cve.Note, c.Cve.Url]).Select(Cell)));
    }
}
