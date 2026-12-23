using System.Text.Json;
using System.Text.Json.Serialization;

namespace ExchangeLiveLogAnalyzer.Core;

public sealed class ExchangeServer
{
    public string Name { get; set; } = "";
    public string Fqdn { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string InstallPath { get; set; } = @"C:\Program Files\Microsoft\Exchange Server\V15";
    public string IisLogPath { get; set; } = @"C:\inetpub\logs\LogFiles";
    public string Dag { get; set; } = "";
    public string Site { get; set; } = "";
    /// <summary>Version laut AD (nur CU-Stand, enthält keine SUs).</summary>
    public string AdVersion { get; set; } = "";
    public string Origin { get; set; } = "Manuell";
    public string Host => Fqdn.Length > 0 ? Fqdn : Name;
}

public sealed class SourceTemplate
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public LogKind Kind { get; set; }
    /// <summary>Platzhalter: {Install}, {IisLogs}, {Server}. Bei EventLog: Name des Kanals.</summary>
    public string Path { get; set; } = "";
    public string Pattern { get; set; } = "*.log";
    public bool Recursive { get; set; }
    public bool Backend { get; set; }
    public bool Enabled { get; set; } = true;

    public static List<SourceTemplate> Defaults() =>
    [
        new() { Id = "iis-fe", Name = "IIS Frontend", Kind = LogKind.Iis, Path = @"{IisLogs}\W3SVC1", Pattern = "u_ex*.log" },
        new() { Id = "iis-be", Name = "IIS Backend", Kind = LogKind.Iis, Path = @"{IisLogs}\W3SVC2", Pattern = "u_ex*.log", Backend = true, Enabled = false },
        new() { Id = "httperr", Name = "HTTP.sys Fehler", Kind = LogKind.HttpErr, Path = @"C:\Windows\System32\LogFiles\HTTPERR", Pattern = "httperr*.log" },
        new() { Id = "httpproxy", Name = "HttpProxy", Kind = LogKind.HttpProxy, Path = @"{Install}\Logging\HttpProxy", Pattern = "*.LOG", Recursive = true },
        new() { Id = "ecp", Name = "ECP Server", Kind = LogKind.EcpServer, Path = @"{Install}\Logging\ECP\Server", Pattern = "*.LOG" },
        new() { Id = "smtp-fe-in", Name = "SMTP Eingang (Frontend)", Kind = LogKind.SmtpReceive, Path = @"{Install}\TransportRoles\Logs\FrontEnd\ProtocolLog\SmtpReceive", Pattern = "*.LOG" },
        new() { Id = "smtp-hub-in", Name = "SMTP Eingang (Hub)", Kind = LogKind.SmtpReceive, Path = @"{Install}\TransportRoles\Logs\Hub\ProtocolLog\SmtpReceive", Pattern = "*.LOG", Backend = true, Enabled = false },
        new() { Id = "smtp-out", Name = "SMTP Ausgang", Kind = LogKind.SmtpSend, Path = @"{Install}\TransportRoles\Logs\Hub\ProtocolLog\SmtpSend", Pattern = "*.LOG" },
        new() { Id = "tracking", Name = "Message Tracking", Kind = LogKind.MessageTracking, Path = @"{Install}\TransportRoles\Logs\MessageTracking", Pattern = "MSGTRK*.LOG" },
        new() { Id = "ev-mgmt", Name = "Ereignisse: Exchange-Cmdlets", Kind = LogKind.EventLog, Path = "MSExchange Management", Pattern = "*" },
        new() { Id = "ev-app", Name = "Ereignisse: Anwendung (Fehler/Warnungen)", Kind = LogKind.EventLog, Path = "Application",
                Pattern = "*[System[(Level=1 or Level=2 or Level=3) or (Provider[@Name='MSExchange Mitigation Service'])]]" },
    ];
}

public sealed class Thresholds
{
    public int WindowMinutes { get; set; } = 10;
    public int BruteForceFailures { get; set; } = 15;
    public int SprayUsers { get; set; } = 6;
    public int DistributedIpsPerUser { get; set; } = 8;
    public int ScanNotFound { get; set; } = 60;
    public int RelayAttempts { get; set; } = 3;
    public int MailBurstRecipients { get; set; } = 300;
}

public enum FirewallType { OPNsense, PfSense, SophosXG }

public sealed class FirewallTarget
{
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = "";
    public FirewallType Type { get; set; }
    /// <summary>z. B. https://10.0.0.1 oder https://10.0.0.1:4444 (Sophos).</summary>
    public string Url { get; set; } = "";
    /// <summary>OPNsense: API-Key, Sophos: Benutzer, pfSense: leer.</summary>
    public string User { get; set; } = "";
    /// <summary>Verschlüsselt: OPNsense API-Secret, pfSense API-Key, Sophos Kennwort.</summary>
    public string SecretEnc { get; set; } = "";
    /// <summary>Alias bzw. IP-Hostgruppe.</summary>
    public string Alias { get; set; } = "ELLA_Blocklist";
    /// <summary>Interface bzw. Zone (Sophos).</summary>
    public string Interface { get; set; } = "wan";
    /// <summary>SHA-256 eines ausdrücklich akzeptierten Zertifikats (selbstsigniert).</summary>
    public string CertSha256 { get; set; } = "";
}

public sealed class BlockSettings
{
    public bool AutoBlock { get; set; }
    /// <summary>Probelauf: Sperren werden nur angezeigt, nicht an Firewalls gesendet.</summary>
    public bool DryRun { get; set; } = true;
    public Severity MinSeverity { get; set; } = Severity.High;
    public int DurationHours { get; set; } = 24;
    public int MaxAutoPerHour { get; set; } = 50;
}

public sealed class AppConfig
{
    public List<ExchangeServer> Servers { get; set; } = [];
    public List<SourceTemplate> Sources { get; set; } = SourceTemplate.Defaults();
    public List<string> TrustedProxies { get; set; } = [];
    public string ForwardedForField { get; set; } = "X-Forwarded-For";
    /// <summary>Wird nie gesperrt, zusätzlich zu privaten Netzen, Proxys und den Exchange-Servern.</summary>
    public List<string> Whitelist { get; set; } = [];
    public Thresholds Thresholds { get; set; } = new();
    public List<ExcludeRule> Excludes { get; set; } = [];
    public bool ExcludesActive { get; set; } = true;
    public BlockSettings Block { get; set; } = new();
    public List<FirewallTarget> Firewalls { get; set; } = [];
    public int PollMs { get; set; } = 1000;
    public int BackfillKb { get; set; } = 256;
    public int MaxEvents { get; set; } = 200_000;
    public string AdServer { get; set; } = "";
    public string AdUser { get; set; } = "";
    public string AdPasswordEnc { get; set; } = "";
    public int CveMonths { get; set; } = 3;
    public bool CveUpdateOnStart { get; set; }

    /// <summary>Eingetragene Proxys plus die eigenen Firewalls: Deren Adresse ist nie der eigentliche Client.</summary>
    public IpList EffectiveProxies() => new([.. TrustedProxies, .. Firewalls.Select(f => Uri.TryCreate(f.Url, UriKind.Absolute, out var u) ? u.Host.Trim('[', ']') : "").Where(h => IpUtil.TryNormalize(h, out _))]);

    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static AppConfig Load(string path)
    {
        if (!File.Exists(path)) return new AppConfig();
        var c = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(path), Json) ?? new AppConfig();
        // Neue Standardquellen späterer Versionen ergänzen, ohne eigene Anpassungen anzufassen.
        foreach (var d in SourceTemplate.Defaults())
            if (c.Sources.All(s => s.Id != d.Id)) c.Sources.Add(d);
        return c;
    }

    public void Save(string path) => AtomicFile.Write(path, JsonSerializer.Serialize(this, Json));

    /// <summary>Löst die Pfadvorlage für einen Server auf; lokale Pfade werden zu \\server\c$\...</summary>
    public static string Resolve(string template, ExchangeServer s, bool isLocal)
    {
        var p = template.Replace("{Install}", s.InstallPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                        .Replace("{IisLogs}", s.IisLogPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                        .Replace("{Server}", s.Host, StringComparison.OrdinalIgnoreCase);
        if (!isLocal && p.Length >= 3 && p[1] == ':' && p[2] == '\\') p = $@"\\{s.Host}\{p[0]}${p[2..]}";
        return p;
    }
}

public static class AtomicFile
{
    public static void Write(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, text);
        File.Move(tmp, path, true);
    }
}
