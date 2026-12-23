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
    }

    public void Save() { Config.Save(ConfigPath); ConfigChanged?.Invoke(); }

    public static bool IsLocal(ExchangeServer s) =>
        s.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        s.Host.Split('.')[0].Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    public ClientIpResolver CreateResolver() => new(new IpList(Config.TrustedProxies), Config.ForwardedForField);

    public static string Protect(string s) => s.Length == 0 ? "" :
        Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(s), null, DataProtectionScope.CurrentUser));

    public static string Unprotect(string s)
    {
        if (s.Length == 0) return "";
        try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(s), null, DataProtectionScope.CurrentUser)); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { return ""; }
    }
}
