using System.Diagnostics;
using System.Text.RegularExpressions;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed record ProbeResult(Version? Build, string Origin, string Error, string Mitigation);

internal static partial class BuildProbe
{
    [GeneratedRegex(@"Version (\d+)\.(\d+) \(Build (\d+)\.(\d+)\)")]
    private static partial Regex AdVersion();

    public static ProbeResult Probe(ExchangeServer s)
    {
        bool local = AppState.IsLocal(s);
        var mit = Mitigation(s, local);
        string err;
        try
        {
            // ExSetup.exe trägt als einzige verlässliche Stelle auch den SU-Stand.
            var v = FileVersionInfo.GetVersionInfo(AppConfig.Resolve(@"{Install}\Bin\ExSetup.exe", s, local));
            if (v.FileMajorPart > 0) return new(new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart, v.FilePrivatePart), "ExSetup.exe", "", mit);
            err = "ExSetup.exe ohne Versionsangabe";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { err = ex.Message; }

        var m = AdVersion().Match(s.AdVersion);
        if (!m.Success) return new(null, "", err, mit);
        int b = int.Parse(m.Groups[3].Value);
        if (b >= 30000) b -= 30000;     // AD speichert z. B. 32562 für 2562
        return new(new Version(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), b, int.Parse(m.Groups[4].Value)), "AD (nur CU, ohne SU!)", err, mit);
    }

    /// <summary>Sucht die CSP-Regel der Mitigation M2 (EEMS/EOMT) in den IIS-Konfigurationen.</summary>
    private static string Mitigation(ExchangeServer s, bool local)
    {
        int read = 0;
        foreach (var t in (string[])[@"C:\Windows\System32\inetsrv\config\applicationHost.config", @"{Install}\FrontEnd\HttpProxy\owa\web.config"])
            try
            {
                var text = File.ReadAllText(AppConfig.Resolve(t, s, local));
                read++;
                if (text.Contains("script-src-attr", StringComparison.OrdinalIgnoreCase)) return "Regel gefunden";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return read == 2 ? "NICHT gefunden" : "nicht prüfbar";
    }
}
