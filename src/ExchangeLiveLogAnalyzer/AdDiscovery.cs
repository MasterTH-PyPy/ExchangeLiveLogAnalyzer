using System.DirectoryServices;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

/// <summary>Liest alle Exchange-Server aus der Konfigurationspartition des AD.</summary>
internal static class AdDiscovery
{
    public static List<ExchangeServer> Find(string server, string user, string password)
    {
        var prefix = server.Length > 0 ? $"LDAP://{server}/" : "LDAP://";
        DirectoryEntry Open(string dn) => user.Length > 0
            ? new DirectoryEntry(prefix + dn, user, password, AuthenticationTypes.Secure | AuthenticationTypes.Sealing | AuthenticationTypes.Signing)
            : new DirectoryEntry(prefix + dn);

        using var dse = Open("RootDSE");
        var cfg = dse.Properties["configurationNamingContext"].Value as string
            ?? throw new InvalidOperationException("configurationNamingContext nicht lesbar.");
        using var root = Open(cfg);
        using var ds = new DirectorySearcher(root, "(objectClass=msExchExchangeServer)",
            ["name", "networkAddress", "serialNumber", "msExchInstallPath", "msExchServerSite", "msExchMDBAvailabilityGroupLink"], SearchScope.Subtree) { PageSize = 200 };
        using var res = ds.FindAll();

        var list = new List<ExchangeServer>();
        foreach (SearchResult r in res)
        {
            var s = new ExchangeServer { Name = Text(r, "name"), Origin = "AD", AdVersion = Text(r, "serialNumber"), Site = Cn(Text(r, "msExchServerSite")), Dag = Cn(Text(r, "msExchMDBAvailabilityGroupLink")) };
            foreach (var a in r.Properties["networkAddress"])
                if (a is string t && t.StartsWith("ncacn_ip_tcp:", StringComparison.OrdinalIgnoreCase)) s.Fqdn = t[13..];
            if (Text(r, "msExchInstallPath") is { Length: > 0 } p) s.InstallPath = p.TrimEnd('\\');
            list.Add(s);
        }
        return [.. list.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)];
    }

    private static string Text(SearchResult r, string p) => r.Properties[p].Count > 0 ? r.Properties[p][0]?.ToString() ?? "" : "";
    private static string Cn(string dn) => dn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? dn[3..].Split(',')[0] : dn;
}
