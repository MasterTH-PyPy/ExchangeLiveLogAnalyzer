using System.Security.Cryptography;
using System.Text;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

/// <summary>Gemeinsamer Zustand aller Reiter.</summary>
internal sealed class AppState
{
    public static string Folder { get; } = Directory.CreateDirectory(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ExchangeLiveLogAnalyzer")).FullName;
    public static string ConfigPath => Path.Combine(Folder, "config.json");
    public static string CvePath => Path.Combine(Folder, "exchange-cves.json");

    public AppConfig Config { get; }
    public string? LoadError { get; }
    public FindingStore Findings { get; } = new();
    public TrafficStore Traffic { get; } = new();
    public BlockManager Blocks { get; }
    public static string RulesPath => Path.Combine(Folder, "rules.json");
    /// <summary>Server oder Quellen haben sich geändert.</summary>
    public event Action? ConfigChanged;

    public AppState()
    {
        try { Config = AppConfig.Load(ConfigPath); }
        catch (Exception ex)
        {
            // Defekte Datei nicht überschreiben, sondern zur Seite legen.
            LoadError = ex.Message;
            Config = new AppConfig();
            try { File.Copy(ConfigPath, ConfigPath + ".defekt", true); } catch (IOException) { }
        }
        var blocks = Path.Combine(Folder, "blocks.json");
        IFirewall Fw(FirewallTarget t) => Firewalls.Create(t, Unprotect(t.SecretEnc));
        try { Blocks = new BlockManager(Config, blocks, Fw); }
        catch (System.Text.Json.JsonException ex)
        {
            LoadError = "Sperrliste: " + ex.Message;
            File.Move(blocks, blocks + ".defekt", true);
            Blocks = new BlockManager(Config, blocks, Fw);
        }
        Blocks.Start();
    }

    /// <summary>Neue Erkennungsinstanz. Nur beim Live-Mitlesen wird automatisch gesperrt, nie beim Import alter Logs.</summary>
    public DetectionEngine CreateDetector(bool live, out string? ruleError)
    {
        var d = new DetectionEngine(RuleSet.Load(RulesPath, out ruleError), Config.Thresholds, new IpList(Config.Whitelist), Findings);
        if (live) d.Hit += (f, e) => { if (e.ClientIp.Length > 0) Blocks.TryAuto(f, e, d.HasRecentSuccess(e.ClientIp)); };
        return d;
    }

    /// <summary>Speichert Anzeigeeinstellungen, ohne das Mitlesen neu zu starten.</summary>
    /// <summary>Trägt eine IP als Reverse-Proxy ein und verwirft die ihr fälschlich zugeordneten Funde.</summary>
    public void AddProxy(string ip)
    {
        if (!Config.TrustedProxies.Contains(ip)) Config.TrustedProxies = [.. Config.TrustedProxies, ip];
        Findings.RemoveIp(ip);
        Blocks.Unblock(ip);
        Save();
    }

    public void SaveQuiet() => Config.Save(ConfigPath);

    /// <summary>Sperrt nach Rückfrage. Liefert false, wenn abgelehnt oder abgebrochen.</summary>
    public bool AskBlock(IWin32Window owner, string ip, string reason, bool verified)
    {
        if (ip.Length == 0) return false;
        if (Blocks.Protected(ip) is { } p) { Ui.Error(owner, $"{ip} wird nicht gesperrt: {p}."); return false; }
        var b = Config.Block;
        int n = Config.Firewalls.Count(f => f.Enabled);
        if (!b.DryRun && n == 0) { Ui.Error(owner, "Keine aktive Firewall eingerichtet (Reiter „Firewall“)."); return false; }
        var t = $"{ip} für {b.DurationHours} Stunden sperren?\n\n" + (b.DryRun ? "Probelauf ist aktiv: Es wird nichts an die Firewalls gesendet." : $"Die Sperre geht an {n} Firewall(s).")
            + (verified ? "" : "\n\nAchtung: Diese IP stammt aus einem Logfeld, das der Client möglicherweise selbst setzen konnte.");
        if (MessageBox.Show(owner, t, "IP sperren", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return false;
        if (Blocks.Block(ip, reason, false, b.DurationHours) is { } err) { Ui.Error(owner, err); return false; }
        return true;
    }

    public void Save() { Config.Save(ConfigPath); ConfigChanged?.Invoke(); }

    public static bool IsLocal(ExchangeServer s) =>
        s.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        s.Host.Split('.')[0].Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    public ClientIpResolver CreateResolver() => new(Config.EffectiveProxies(), Config.ForwardedForField);

    /// <summary>Je Logdatei der zuletzt verarbeitete Zeitpunkt, damit ein Neustart des Mitlesens nichts doppelt zählt.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> LastSeen { get; } = new();

    public static string Protect(string s) => s.Length == 0 ? "" :
        Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(s), null, DataProtectionScope.CurrentUser));

    public static string Unprotect(string s)
    {
        if (s.Length == 0) return "";
        try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(s), null, DataProtectionScope.CurrentUser)); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { return ""; }
    }
}
