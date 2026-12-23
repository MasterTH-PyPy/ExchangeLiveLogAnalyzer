namespace ExchangeLiveLogAnalyzer.Core;

public enum Severity { Info, Low, Medium, High, Critical }

public enum LogKind { Iis, HttpErr, HttpProxy, EcpServer, SmtpReceive, SmtpSend, MessageTracking, EventLog, Other }

/// <summary>Spaltendefinition einer Logdatei (#Fields-Zeile), wird von allen Zeilen einer Datei geteilt.</summary>
public sealed class FieldSchema(string[] names, bool csv = false)
{
    public bool Csv { get; } = csv;
    private readonly Dictionary<string, int> _index = Build(names);
    public string[] Names { get; } = names;
    public int IndexOf(string name) => _index.GetValueOrDefault(name, -1);

    private static Dictionary<string, int> Build(string[] names)
    {
        var d = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < names.Length; i++) d.TryAdd(names[i], i);
        return d;
    }
}

/// <summary>Teilt gleiche Texte (IPs, Benutzer, User-Agents, URLs) zwischen Einträgen. Nicht threadsicher.</summary>
public sealed class StringPool
{
    private const int Max = 20_000;
    private readonly Dictionary<string, string> _d = [];
    public string Get(string s)
    {
        if (s.Length == 0) return "";
        if (_d.TryGetValue(s, out var x)) return x;
        if (_d.Count >= Max) _d.Clear();
        return _d[s] = s;
    }
}

public sealed class LogEvent
{
    private static long _next;
    public long Id { get; } = Interlocked.Increment(ref _next);
    public DateTime Utc { get; set; }
    public string Server { get; set; } = "";
    public string Source { get; set; } = "";
    public LogKind Kind { get; set; }
    /// <summary>Backend-Site (W3SVC2): Client ist dort der Exchange selbst.</summary>
    public bool Backend { get; set; }
    public string ClientIp { get; set; } = "";
    /// <summary>
    /// True nur, wenn die IP vom Angreifer nicht frei wählbar ist (direkte TCP-Gegenstelle oder
    /// vom vertrauenswürdigen Proxy angehängter X-Forwarded-For-Eintrag).
    /// </summary>
    public bool IpVerified { get; set; }
    /// <summary>Client-IP ist nur der Reverse-Proxy, die echte IP fehlt im Log.</summary>
    public bool IpIsProxy { get; set; }
    /// <summary>Verfügbarkeitsprüfung des Reverse-Proxys selbst (z. B. HAProxy "OPTIONS /"), dahinter steckt kein Client.</summary>
    public bool IsProxyCheck => IpIsProxy && User.Length == 0
        && (Method is "OPTIONS" or "HEAD" || Target.Contains("/healthcheck.htm", StringComparison.OrdinalIgnoreCase));
    public string User { get; set; } = "";
    public string Method { get; set; } = "";
    public string Target { get; set; } = "";
    public int Status { get; set; }
    public int SubStatus { get; set; }
    public long Win32 { get; set; }
    public string UserAgent { get; set; } = "";
    public long DurationMs { get; set; } = -1;
    /// <summary>Zum Server gesendete Bytes, -1 = nicht im Log.</summary>
    public long BytesIn { get; set; } = -1;
    /// <summary>Vom Server gesendete Bytes, -1 = nicht im Log.</summary>
    public long BytesOut { get; set; } = -1;
    public long Bytes => BytesIn < 0 && BytesOut < 0 ? -1 : Math.Max(0, BytesIn) + Math.Max(0, BytesOut);
    private string? _raw = "";
    private byte[]? _packed;
    private string[]? _values = [];

    /// <summary>Originalzeile. Nach <see cref="Compact"/> nur noch als UTF-8 im Speicher.</summary>
    public string Raw { get => _raw ?? System.Text.Encoding.UTF8.GetString(_packed!); set { _raw = value; _packed = null; } }
    public string File { get; set; } = "";
    public FieldSchema? Schema { get; set; }
    /// <summary>Einzelfelder. Nach <see cref="Compact"/> werden sie bei jedem Zugriff neu zerlegt, in Schleifen also einmal holen.</summary>
    public string[] Values { get => _values ?? LogParser.Split(Raw, Schema!.Csv); set => _values = value; }

    /// <summary>
    /// Nach der Auswertung aufrufen: verwirft die zerlegten Felder, packt die Rohzeile als UTF-8 und
    /// teilt sich wiederholende Texte. Spart rund drei Viertel des Speichers.
    /// </summary>
    public void Compact(StringPool pool)
    {
        if (_packed is not null) return;
        ClientIp = pool.Get(ClientIp); User = pool.Get(User); Method = pool.Get(Method); UserAgent = pool.Get(UserAgent); Target = pool.Get(Target);
        // Ereignisse haben keine zerlegbare Rohzeile, ihre wenigen Felder bleiben erhalten.
        if (Kind != LogKind.EventLog && Schema is not null) _values = null;
        _packed = System.Text.Encoding.UTF8.GetBytes(_raw!);
        _raw = null;
    }

    /// <summary>Einfache Einstufung für die Farbgebung, noch keine Angriffserkennung.</summary>
    public Severity Level => Status switch
    {
        >= 500 when Kind is LogKind.Iis or LogKind.HttpProxy or LogKind.HttpErr => Severity.High,
        >= 500 when Kind is LogKind.SmtpReceive or LogKind.SmtpSend => Severity.Medium,
        >= 400 => Severity.Low,
        _ => EventLevel,
    };
    public Severity EventLevel { get; set; }

    /// <summary>Von der Angriffserkennung markiert.</summary>
    public bool IsAttack { get; private set; }
    public Severity AttackLevel { get; private set; }
    /// <summary>Getroffene Regeln, durch ", " getrennt.</summary>
    public string Attack { get; private set; } = "";
    public string AttackCategory { get; private set; } = "";

    public void MarkAttack(string title, string category, Severity level)
    {
        if (!Attack.Contains(title, StringComparison.Ordinal)) Attack = Attack.Length == 0 ? title : Attack + ", " + title;
        if (!AttackCategory.Contains(category, StringComparison.Ordinal)) AttackCategory = AttackCategory.Length == 0 ? category : AttackCategory + ", " + category;
        if (level > AttackLevel) AttackLevel = level;
        IsAttack = true;
    }

    public string Get(string field)
    {
        int i = Schema?.IndexOf(field) ?? -1;
        if (i < 0) return "";
        var v = Values;
        return i < v.Length ? v[i] : "";
    }

    public DateTime Local => Utc.ToLocalTime();
}
