using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ExchangeLiveLogAnalyzer.Core;

/// <summary>Signaturregel aus rules.json. Alle gesetzten Bedingungen müssen zutreffen.</summary>
public sealed class Rule
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Category { get; set; } = "Exploit";
    public bool Enabled { get; set; } = true;
    public Severity Severity { get; set; } = Severity.Medium;
    /// <summary>Stufe, wenn der Server mit 2xx geantwortet hat (Angriff vermutlich nicht abgewehrt).</summary>
    public Severity? SuccessSeverity { get; set; }
    public List<LogKind> Kinds { get; set; } = [];
    public string Description { get; set; } = "";
    public string Recommendation { get; set; } = "";
    public string? Url { get; set; }
    public string? NotUrl { get; set; }
    public string? UserAgent { get; set; }
    public string? UrlOrAgent { get; set; }
    public string? Raw { get; set; }
    public string? Field { get; set; }
    public string? FieldRegex { get; set; }
    public string? Method { get; set; }
    public bool AnonymousOnly { get; set; }
    public bool ExternalOnly { get; set; }
    public bool AutoBlock { get; set; }

    private Regex? _url, _notUrl, _ua, _urlUa, _raw, _field;

    public void Compile()
    {
        // NonBacktracking: Logzeilen bestimmt der Angreifer, eine Regel darf dadurch nicht ausgebremst werden.
        static Regex? R(string? p) => string.IsNullOrEmpty(p) ? null : new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline | RegexOptions.NonBacktracking);
        _url = R(Url); _notUrl = R(NotUrl); _ua = R(UserAgent); _urlUa = R(UrlOrAgent); _raw = R(Raw); _field = R(FieldRegex);
        if (_url is null && _ua is null && _urlUa is null && _raw is null && _field is null) throw new ArgumentException($"Regel '{Id}' hat keine Bedingung.");
    }

    public bool Match(LogEvent e, string url)
    {
        if (!Enabled || (Kinds.Count > 0 && !Kinds.Contains(e.Kind))) return false;
        if (Method is not null && !e.Method.Equals(Method, StringComparison.OrdinalIgnoreCase)) return false;
        if (AnonymousOnly && e.User.Length > 0) return false;
        if (ExternalOnly && (e.ClientIp.Length == 0 || e.IpIsProxy || IpUtil.IsPrivate(e.ClientIp))) return false;
        return (_url is null || _url.IsMatch(url)) && (_ua is null || _ua.IsMatch(e.UserAgent))
            && (_urlUa is null || _urlUa.IsMatch(url) || _urlUa.IsMatch(WebUtility.UrlDecode(e.UserAgent)))
            && (_raw is null || _raw.IsMatch(e.Raw)) && (_field is null || _field.IsMatch(e.Get(Field ?? "")))
            && (_notUrl is null || !_notUrl.IsMatch(url));
    }
}

public static class RuleSet
{
    /// <summary>Eingebaute Regeln, überschrieben bzw. ergänzt durch die eigene rules.json (gleiche Id ersetzt).</summary>
    public static List<Rule> Load(string? userFile, out string? error)
    {
        error = null;
        using var s = typeof(RuleSet).Assembly.GetManifestResourceStream("rules.json")!;
        var rules = JsonSerializer.Deserialize<List<Rule>>(s, AppConfig.Json)!;
        rules.ForEach(r => r.Compile());
        if (userFile is null || !File.Exists(userFile)) return rules;
        try
        {
            var own = JsonSerializer.Deserialize<List<Rule>>(File.ReadAllText(userFile), AppConfig.Json) ?? [];
            foreach (var r in own)
            {
                var old = rules.FindIndex(x => x.Id == r.Id);
                if (!r.Enabled && old >= 0) { rules.RemoveAt(old); continue; }
                r.Compile();
                if (r.Title.Length == 0) r.Title = r.Id;
                if (old >= 0) rules[old] = r; else rules.Add(r);
            }
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or IOException) { error = "rules.json: " + ex.Message; }
        return rules;
    }
}

public sealed class Finding
{
    public string RuleId { get; init; } = "";
    public string Title { get; init; } = "";
    public string Category { get; init; } = "";
    public string Description { get; init; } = "";
    public string Recommendation { get; init; } = "";
    public Severity Severity { get; set; }
    public string ClientIp { get; init; } = "";
    public string User { get; set; } = "";
    public string Server { get; set; } = "";
    public DateTime FirstUtc { get; set; }
    public DateTime LastUtc { get; set; }
    public long Count { get; set; }
    public string Detail { get; set; } = "";
    public bool IpVerified { get; set; }
    public bool Acknowledged { get; set; }
    public bool AutoBlock { get; init; }
    /// <summary>Anmelderegeln sperren nicht automatisch, wenn von der IP auch gültige Anmeldungen kommen.</summary>
    public bool LoginRule { get; init; }
    public Queue<LogEvent> Samples { get; } = new();
}

/// <summary>Threadsicherer Sammelspeicher, eine Zeile je Regel und IP (bzw. Benutzer/Server).</summary>
public sealed class FindingStore
{
    private const int MaxFindings = 5000, MaxSamples = 25;
    private readonly Dictionary<string, Finding> _d = [];
    public long Version { get; private set; }

    public (Finding F, bool Escalated) Add(string subject, Rule r, Severity sev, LogEvent e, string detail, bool login, int firstCount = 1)
    {
        lock (_d)
        {
            var key = r.Id + "\n" + subject;
            bool isNew = !_d.TryGetValue(key, out var f);
            if (isNew)
            {
                if (_d.Count >= MaxFindings) _d.Remove(_d.MinBy(x => x.Value.LastUtc).Key);
                _d[key] = f = new Finding
                {
                    RuleId = r.Id, Title = r.Title, Category = r.Category, Description = r.Description, Recommendation = r.Recommendation,
                    ClientIp = e.IpIsProxy ? "" : e.ClientIp, Severity = sev, FirstUtc = e.Utc, LastUtc = e.Utc, AutoBlock = r.AutoBlock, LoginRule = login,
                };
            }
            bool esc = isNew || sev > f!.Severity;
            if (sev > f!.Severity) { f.Severity = sev; f.Acknowledged = false; }
            f.Count += isNew ? firstCount : 1;
            if (e.Utc < f.FirstUtc) f.FirstUtc = e.Utc;
            if (e.Utc > f.LastUtc) f.LastUtc = e.Utc;
            if (e.User.Length > 0) f.User = e.User;
            if (!f.Server.Contains(e.Server, StringComparison.Ordinal)) f.Server = f.Server.Length == 0 ? e.Server : f.Server + ", " + e.Server;
            f.IpVerified |= e.IpVerified;
            if (detail.Length > 0) f.Detail = detail;
            f.Samples.Enqueue(e);
            if (f.Samples.Count > MaxSamples) f.Samples.Dequeue();
            Version++;
            return (f, esc);
        }
    }

    public List<Finding> Snapshot() { lock (_d) return [.. _d.Values.OrderByDescending(f => f.LastUtc)]; }
    public List<LogEvent> SamplesOf(Finding f) { lock (_d) return [.. f.Samples]; }
    /// <summary>Entfernt Funde einer IP, die sich als eigener Proxy herausgestellt hat.</summary>
    public void RemoveIp(string ip) { lock (_d) { foreach (var k in _d.Where(x => x.Value.ClientIp == ip).Select(x => x.Key).ToList()) _d.Remove(k); Version++; } }
    public void Clear() { lock (_d) { _d.Clear(); Version++; } }
}

/// <summary>Signatur- und Verhaltenserkennung. Eine Instanz je Datenstrom, nicht threadsicher.</summary>
public sealed class DetectionEngine(List<Rule> rules, Thresholds t, IpList whitelist, FindingStore store)
{
    private const int MaxPerKey = 2000;
    private sealed class Win { public readonly Queue<(DateTime Utc, string Tag, LogEvent Ev)> Q = new(); public DateTime Last; }

    private readonly Dictionary<string, Win> _win = [];
    private readonly Dictionary<string, DateTime> _success = [];
    private DateTime _max;
    private int _n;
    private TimeSpan Window => TimeSpan.FromMinutes(Math.Max(1, t.WindowMinutes));

    /// <summary>Wird bei jedem Treffer ausgelöst (Finding, auslösendes Ereignis).</summary>
    public event Action<Finding, LogEvent>? Hit;

    private static Rule B(string id, string title, string cat, Severity s, string desc, string todo, bool block) =>
        new() { Id = id, Title = title, Category = cat, Severity = s, Description = desc, Recommendation = todo, AutoBlock = block };

    private static readonly Rule
        Brute = B("brute", "Brute Force", "Anmeldung", Severity.High, "Viele fehlgeschlagene Anmeldungen von einer IP.", "IP sperren. Bei interner IP das Gerät mit altem Kennwort suchen.", true),
        BruteUser = B("brute-user", "Brute Force auf ein Konto (IP unbekannt)", "Anmeldung", Severity.High, "Viele Fehlversuche für ein Konto. Die echte IP ist nicht bekannt, weil im Log nur der Reverse-Proxy steht.", "X-Forwarded-For am Proxy und im IIS aktivieren (siehe README), dann ist der Angreifer sichtbar und sperrbar.", false),
        Spray = B("spray", "Password Spraying", "Anmeldung", Severity.High, "Fehlgeschlagene Anmeldungen für viele verschiedene Benutzer von einer IP.", "IP sperren, betroffene Konten auf schwache Kennwörter prüfen.", true),
        Distributed = B("distributed", "Verteilter Angriff auf ein Konto", "Anmeldung", Severity.High, "Ein Benutzer wird von vielen IPs angegriffen.", "Kennwort und MFA des Kontos prüfen.", false),
        Breach = B("breach", "Erfolgreiche Anmeldung nach Angriff", "Anmeldung", Severity.Critical, "Nach vielen Fehlversuchen kam von derselben IP eine gültige Anmeldung.", "Konto sofort prüfen: Kennwort zurücksetzen, Sitzungen und Posteingangsregeln kontrollieren.", false),
        NotFound = B("scan404", "Verzeichnis-Scan", "Scan", Severity.Medium, "Auffällig viele nicht vorhandene Seiten von einer IP.", "IP beobachten oder sperren.", true),
        Relay = B("relay", "Relay-Versuch", "SMTP-Missbrauch", Severity.High, "Wiederholter Versuch, Mails an fremde Domänen über den Server zu verschicken.", "IP sperren. Interne IP: Gerät braucht einen passenden Empfangsconnector.", true),
        Burst = B("mailburst", "Massenversand", "SMTP-Missbrauch", Severity.Medium, "Ein internes Konto verschickt ungewöhnlich viele Mails.", "Prüfen, ob es ein Verteiler oder ein übernommenes Konto ist.", false);

    public static string[] Categories { get; } = ["Exploit", "Webshell", "Anmeldung", "Scan", "SMTP-Missbrauch", "Admin-Aktion"];

    /// <summary>Win32-Codes echter Kennwort-/Kontofehler. Ein nacktes 401 gehört dagegen zum normalen NTLM-Ablauf.</summary>
    private static bool IsLogonError(long c) => c is 1326 or 1327 or 1328 or 1329 or 1330 or 1331 or 1907 or 1909 or 2148074252;

    public void Process(LogEvent e)
    {
        if (e.Utc > _max) _max = e.Utc;
        if (++_n % 5000 == 0) Cleanup();
        if (e.ClientIp.Length > 0 && whitelist.Contains(e.ClientIp)) return;
        if (e.User.Contains("HealthMailbox", StringComparison.OrdinalIgnoreCase)) return;

        bool http = e.Kind is LogKind.Iis or LogKind.HttpProxy or LogKind.HttpErr;
        var url = http ? Decode(e.Target) : "";
        foreach (var r in rules)
        {
            if (!r.Match(e, url)) continue;
            bool ok = e.Status is >= 200 and < 300;
            Report(r, ok && r.SuccessSeverity is { } s ? s : r.Severity, e.IpIsProxy ? e.Server + "|proxy" : e.ClientIp.Length > 0 ? e.ClientIp : e.Server, e, http && ok ? $"Server antwortete mit {e.Status}: {Cut(e.Target)}" : Cut(e.Target), false);
        }
        if (!e.Backend) Behaviour(e);
    }

    private static string Cut(string s) => s.Length > 300 ? s[..300] + "…" : s;

    private static string Decode(string s)
    {
        s = WebUtility.UrlDecode(s);
        return s.Contains('%') ? WebUtility.UrlDecode(s) : s;   // doppelt kodierte Umgehungsversuche
    }

    private void Behaviour(LogEvent e)
    {
        bool ipOk = e.ClientIp.Length > 0 && !e.IpIsProxy && !IPAddress.IsLoopback(IPAddress.Parse(e.ClientIp)) && e.ClientIp != e.Get("s-ip");
        switch (e.Kind)
        {
            case LogKind.Iis:
                bool fail = (e.Status == 401 && IsLogonError(e.Win32))
                    || (e.Target.StartsWith("/owa/auth/logon.aspx", StringComparison.OrdinalIgnoreCase) && e.Target.Contains("reason=2", StringComparison.OrdinalIgnoreCase));
                if (fail) LoginFailed(e, ipOk, true);
                else if (ipOk && e.User.Length > 0 && e.Status is >= 200 and < 400) LoginOk(e);
                if (ipOk && e.Status == 404 && Push("404|" + e.ClientIp, "", e) is var w && w.Q.Count >= t.ScanNotFound)
                    ReportAll(NotFound, e, w, $"{w.Q.Count} × 404 in {t.WindowMinutes} min", false);
                break;
            case LogKind.SmtpReceive:
                if (e.Status == 535) LoginFailed(e, ipOk, true);
                else if (e.User.Length > 0 && e.Target.Contains("fail", StringComparison.OrdinalIgnoreCase)) LoginFailed(e, ipOk, false);
                else if (e.Status == 235 && ipOk) LoginOk(e);
                if (ipOk && e.Status == 550 && e.Target.Contains("Unable to relay", StringComparison.OrdinalIgnoreCase)
                    && Push("relay|" + e.ClientIp, "", e) is var rw && rw.Q.Count >= t.RelayAttempts)
                    ReportAll(Relay, e, rw, $"{rw.Q.Count} Versuche in {t.WindowMinutes} min", false);
                break;
            case LogKind.MessageTracking:
                if (e.Method.Equals("RECEIVE", StringComparison.OrdinalIgnoreCase) && e.Get("source").Equals("STOREDRIVER", StringComparison.OrdinalIgnoreCase) && e.User.Length > 0)
                {
                    // Je Empfänger ein Eintrag, damit eine Mail an 500 Empfänger genauso zählt wie 500 Mails.
                    int rcpt = Math.Clamp(int.TryParse(e.Get("recipient-count"), out var n) ? n : 1, 1, MaxPerKey);
                    Win m = null!;
                    for (int i = 0; i < rcpt; i++) m = Push("mail|" + e.User.ToLowerInvariant(), "", e);
                    if (m.Q.Count >= t.MailBurstRecipients) Report(Burst, Burst.Severity, e.User, e, $"{m.Q.Count} Empfänger in {t.WindowMinutes} min", false);
                }
                break;
        }
    }

    private void LoginFailed(LogEvent e, bool ipOk, bool count)
    {
        var user = e.User.ToLowerInvariant();
        if (ipOk)
        {
            var w = Push("fail|" + e.ClientIp, user, e);
            int fails = count ? CountFails(w) : 0;
            var users = w.Q.Select(x => x.Tag).Where(x => x.Length > 0).Distinct().Take(50).ToList();
            if (users.Count >= t.SprayUsers) ReportAll(Spray, e, w, $"{users.Count} Benutzer in {t.WindowMinutes} min: {string.Join(", ", users.Take(8))}", true);
            else if (fails >= t.BruteForceFailures) ReportAll(Brute, e, w, $"{fails} Fehlversuche in {t.WindowMinutes} min" + (users.Count > 0 ? ": " + string.Join(", ", users.Take(5)) : ""), true);
        }
        if (e.IpIsProxy && count && user.Length > 0)
        {
            var w = Push("pfail|" + user, "", e);
            if (w.Q.Count >= t.BruteForceFailures)
            {
                foreach (var x in w.Q) x.Ev.MarkAttack(BruteUser.Title, BruteUser.Category, BruteUser.Severity);
                Report(BruteUser, BruteUser.Severity, user, e, $"{w.Q.Count} Fehlversuche in {t.WindowMinutes} min", true, w.Q.Count);
            }
        }
        if (user.Length > 0 && ipOk)
        {
            var w = Push("user|" + user, e.ClientIp, e);
            int ips = w.Q.Select(x => x.Tag).Distinct().Count();
            if (ips >= t.DistributedIpsPerUser)
            {
                foreach (var x in w.Q) x.Ev.MarkAttack(Distributed.Title, Distributed.Category, Distributed.Severity);
                Report(Distributed, Distributed.Severity, user, e, $"{ips} IPs in {t.WindowMinutes} min", true);
            }
        }
    }

    private static int CountFails(Win w) => w.Q.Count(x => x.Ev.Status is 401 or 535 || x.Ev.Kind == LogKind.Iis);

    private void LoginOk(LogEvent e)
    {
        _success[e.ClientIp] = e.Utc;
        if (!_win.TryGetValue("fail|" + e.ClientIp, out var w)) return;
        Prune(w, e.Utc);
        if (CountFails(w) < t.BruteForceFailures) return;
        var u = e.User.ToLowerInvariant();
        bool same = w.Q.Any(x => x.Tag == u);
        Report(Breach, same ? Severity.Critical : Severity.High, e.ClientIp + "|" + u, e, $"Anmeldung von {e.User} nach {CountFails(w)} Fehlversuchen" + (same ? "" : " (für andere oder unbekannte Benutzer)"), true);
    }

    /// <summary>Kam von dieser IP in den letzten 24 Stunden eine gültige Anmeldung?</summary>
    public bool HasRecentSuccess(string ip) => _success.TryGetValue(ip, out var d) && _max - d < TimeSpan.FromHours(24);

    private Win Push(string key, string tag, LogEvent e)
    {
        if (!_win.TryGetValue(key, out var w)) _win[key] = w = new Win();
        Prune(w, e.Utc);
        w.Q.Enqueue((e.Utc, tag, e));
        if (w.Q.Count > MaxPerKey) w.Q.Dequeue();
        if (e.Utc > w.Last) w.Last = e.Utc;
        return w;
    }

    private void Prune(Win w, DateTime now) { while (w.Q.Count > 0 && now - w.Q.Peek().Utc > Window) w.Q.Dequeue(); }

    private void Cleanup()
    {
        foreach (var k in _win.Where(x => _max - x.Value.Last > Window * 2).Select(x => x.Key).ToList()) _win.Remove(k);
        foreach (var k in _success.Where(x => _max - x.Value > TimeSpan.FromHours(24)).Select(x => x.Key).ToList()) _success.Remove(k);
    }

    /// <summary>Markiert rückwirkend auch die Zeilen, die zur Schwelle geführt haben.</summary>
    private void ReportAll(Rule r, LogEvent e, Win w, string detail, bool login)
    {
        foreach (var x in w.Q) x.Ev.MarkAttack(r.Title, r.Category, r.Severity);
        Report(r, r.Severity, e.ClientIp, e, detail, login, w.Q.Count);
    }

    private void Report(Rule r, Severity sev, string subject, LogEvent e, string detail, bool login, int firstCount = 1)
    {
        e.MarkAttack(r.Title, r.Category, sev);
        var (f, _) = store.Add(subject, r, sev, e, detail, login, firstCount);
        Hit?.Invoke(f, e);
    }
}
