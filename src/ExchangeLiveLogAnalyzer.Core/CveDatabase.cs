using System.Globalization;
using System.Text.Json;

namespace ExchangeLiveLogAnalyzer.Core;

public sealed class BuildEntry
{
    public int Rev { get; set; }
    public DateOnly Date { get; set; }
    public string Kb { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>Abweichender Stand der enthaltenen Fixes. SE CU1 erschien im Dezember 2026, enthält aber nur Fixes bis Oktober.</summary>
    public DateOnly? SecurityThrough { get; set; }
}

public sealed class BranchEntry
{
    /// <summary>z. B. 15.2.2562 (= ein bestimmtes CU).</summary>
    public string Branch { get; set; } = "";
    public string Product { get; set; } = "";
    public bool Supported { get; set; } = true;
    public List<BuildEntry> Builds { get; set; } = [];
}

public sealed class CveEntry
{
    public string Id { get; set; } = "";
    public string Type { get; set; } = "";
    public double? Cvss { get; set; }
    /// <summary>Datum des Fixes bzw. der Veröffentlichung.</summary>
    public DateOnly Date { get; set; }
    /// <summary>Erster behobener Build je CU, z. B. 15.2.2562.58.</summary>
    public List<string> Fixed { get; set; } = [];
    public bool Kev { get; set; }
    public string Mitigation { get; set; } = "";
    public string Note { get; set; } = "";
    public string Url => "https://msrc.microsoft.com/update-guide/vulnerability/" + Id;
}

public enum CveState { Offen, KeinFix, NurMitigation, Behoben }

public sealed record CveResult(CveEntry Cve, CveState State, string FixHint);

public sealed class ServerAssessment
{
    public Version? Build { get; set; }
    public BranchEntry? Branch { get; set; }
    public BuildEntry? Installed { get; set; }
    public BuildEntry? Latest { get; set; }
    public List<BuildEntry> Missing { get; } = [];
    public List<CveResult> Cves { get; } = [];
    public string Summary { get; set; } = "";
}

public sealed class CveDatabase
{
    public string AsOf { get; set; } = "";
    public List<BranchEntry> Branches { get; set; } = [];
    public List<CveEntry> Cves { get; set; } = [];

    /// <summary>Lädt die per Online-Update gespeicherte Datenbank, sonst (oder wenn die eingebaute neuer ist) die eingebaute.</summary>
    public static CveDatabase Load(string? cachePath = null)
    {
        using var s = typeof(CveDatabase).Assembly.GetManifestResourceStream("exchange-cves.json")!;
        var builtin = JsonSerializer.Deserialize<CveDatabase>(s, AppConfig.Json)!;
        try
        {
            if (cachePath is not null && File.Exists(cachePath)
                && JsonSerializer.Deserialize<CveDatabase>(File.ReadAllText(cachePath), AppConfig.Json) is { } c
                && c.Branches.Count > 0 && string.CompareOrdinal(c.AsOf, builtin.AsOf) >= 0) return c;
        }
        catch (JsonException) { }
        return builtin;
    }

    public void Save(string path) => AtomicFile.Write(path, JsonSerializer.Serialize(this, AppConfig.Json));

    public static bool TryParseBuild(string? text, out Version v)
    {
        v = new Version();
        var p = (text ?? "").Trim().Split('.');
        if (p.Length != 4) return false;
        var n = new int[4];
        for (int i = 0; i < 4; i++)
            if (!int.TryParse(p[i], NumberStyles.None, CultureInfo.InvariantCulture, out n[i])) return false;
        v = new Version(n[0], n[1], n[2], n[3]);
        return true;
    }

    public static string BranchOf(Version v) => $"{v.Major}.{v.Minor}.{v.Build}";

    public ServerAssessment Assess(Version build)
    {
        var a = new ServerAssessment { Build = build };
        var bs = BranchOf(build);
        a.Branch = Branches.FirstOrDefault(b => b.Branch == bs);
        var builds = a.Branch?.Builds.OrderBy(b => b.Rev).ToList() ?? [];
        a.Installed = builds.LastOrDefault(b => b.Rev <= build.Revision);
        a.Latest = builds.LastOrDefault();
        a.Missing.AddRange(builds.Where(b => b.Rev > build.Revision));

        // Unbekanntes CU: neuer als alles Bekannte -> Datenbank veraltet, sonst altes, nicht mehr gepflegtes CU.
        bool newer = a.Branch is null && Branches.All(b => Compare(bs, b.Branch) > 0);
        if (newer)
        {
            a.Summary = "Build ist neuer als die CVE-Datenbank, bitte online aktualisieren";
            return a;
        }
        var through = a.Installed?.SecurityThrough ?? a.Installed?.Date ?? DateOnly.MinValue;
        // Zwischen-Build ohne eigenen Eintrag oder altes CU ohne Builddaten: nur explizite Fix-Builds zählen.
        foreach (var c in Cves.OrderByDescending(c => c.Kev).ThenByDescending(c => c.Cvss ?? 0).ThenByDescending(c => c.Date))
        {
            var fix = c.Fixed.Select(f => TryParseBuild(f, out var v) ? v : null).FirstOrDefault(v => v is not null && BranchOf(v) == bs);
            if (fix is not null)
            {
                a.Cves.Add(build.Revision >= fix.Revision
                    ? new(c, CveState.Behoben, "")
                    : new(c, CveState.Offen, $"{fix.Major}.{fix.Minor}.{fix.Build}.{fix.Revision} {builds.FirstOrDefault(b => b.Rev == fix.Revision)?.Kb}".Trim()));
                continue;
            }
            if (c.Fixed.Count == 0 && c.Mitigation.Length > 0) { a.Cves.Add(new(c, CveState.NurMitigation, "Mitigation " + c.Mitigation)); continue; }
            if (through >= c.Date) { a.Cves.Add(new(c, CveState.Behoben, "")); continue; }
            // Kein Fix-Build für dieses CU gelistet: erstes späteres Update desselben CU suchen.
            var later = a.Missing.FirstOrDefault(b => (b.SecurityThrough ?? b.Date) >= c.Date);
            a.Cves.Add(later is not null ? new(c, CveState.Offen, $"{bs}.{later.Rev} {later.Kb}".Trim())
                                         : new(c, CveState.KeinFix, "Kein Fix für dieses CU, neueres CU/SE nötig"));
        }
        int open = a.Cves.Count(c => c.State is CveState.Offen or CveState.KeinFix), kev = a.Cves.Count(c => c.State != CveState.Behoben && c.Cve.Kev);
        a.Summary = open == 0 ? "Keine CVE durch fehlende Updates offen" : $"{open} CVEs offen";
        if (kev > 0) a.Summary += $", {kev} aktiv ausgenutzt (KEV)";
        if (a.Branch is null) a.Summary += ", CU veraltet";
        else if (!a.Branch.Supported) a.Summary += ", Produkt ohne Support";
        return a;
    }

    private static int Compare(string a, string b) => new Version(a).CompareTo(new Version(b));
}

/// <summary>Aktualisiert die Datenbank über die öffentliche MSRC-CVRF-API und den CISA-KEV-Katalog.</summary>
public sealed class CveUpdater(HttpClient http)
{
    public const string MsrcUrl = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/";
    public const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    public async Task<string> UpdateAsync(CveDatabase db, int months, DateTime todayUtc, IProgress<string>? progress, CancellationToken ct)
    {
        int added = 0, changed = 0, ok = 0;
        var errors = new List<string>();
        for (int i = months - 1; i >= 0; i--)
        {
            var id = todayUtc.AddMonths(-i).ToString("yyyy-MMM", CultureInfo.InvariantCulture);
            progress?.Report($"MSRC {id} …");
            try
            {
                using var doc = await GetAsync(MsrcUrl + id, ct);
                var (a, c) = MergeCvrf(db, doc.RootElement);
                added += a; changed += c; ok++;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound && i == 0) { }  // Monat noch nicht veröffentlicht
            catch (Exception ex) when (ex is HttpRequestException or JsonException || (ex is TaskCanceledException && !ct.IsCancellationRequested)) { errors.Add($"MSRC {id}: {ex.Message}"); }
        }
        progress?.Report("CISA KEV …");
        try
        {
            using var doc = await GetAsync(KevUrl, ct);
            changed += MergeKev(db, doc.RootElement); ok++;
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException || (ex is TaskCanceledException && !ct.IsCancellationRequested)) { errors.Add("KEV: " + ex.Message); }

        // Nur bei vollständigem Abruf als aktuell kennzeichnen.
        if (errors.Count == 0 && ok > 0) db.AsOf = todayUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return $"{added} neue CVEs, {changed} geändert" + (errors.Count > 0 ? "\nFehler:\n" + string.Join("\n", errors) : "");
    }

    private async Task<JsonDocument> GetAsync(string url, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Accept.ParseAdd("application/json");
        using var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        await using var s = await res.Content.ReadAsStreamAsync(ct);
        return await JsonDocument.ParseAsync(s, cancellationToken: ct);
    }

    private static IEnumerable<JsonElement> Arr(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array ? a.EnumerateArray() : [];

    private static string Str(JsonElement e, params string[] path)
    {
        foreach (var p in path) if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(p, out e)) return "";
        return e.ValueKind switch { JsonValueKind.String => e.GetString() ?? "", JsonValueKind.Number => e.GetRawText(), _ => "" };
    }

    public static (int Added, int Changed) MergeCvrf(CveDatabase db, JsonElement root)
    {
        int added = 0, changed = 0;
        var exch = new HashSet<string>();
        var names = new Dictionary<string, string>();
        if (root.TryGetProperty("ProductTree", out var tree))
            foreach (var p in Arr(tree, "FullProductName"))
                if (Str(p, "Value").Contains("Exchange Server", StringComparison.OrdinalIgnoreCase)) { exch.Add(Str(p, "ProductID")); names[Str(p, "ProductID")] = Str(p, "Value"); }
        if (!DateOnly.TryParse(Str(root, "DocumentTracking", "InitialReleaseDate").Split('T')[0], CultureInfo.InvariantCulture, out var docDate)) docDate = DateOnly.FromDateTime(DateTime.UtcNow);

        foreach (var v in Arr(root, "Vulnerability"))
        {
            var id = Str(v, "CVE");
            if (!id.StartsWith("CVE-", StringComparison.Ordinal)) continue;
            if (!Arr(v, "ProductStatuses").SelectMany(s => Arr(s, "ProductID")).Any(p => exch.Contains(p.GetString() ?? ""))) continue;

            var date = Arr(v, "RevisionHistory").Select(r => DateOnly.TryParse(Str(r, "Date").Split('T')[0], CultureInfo.InvariantCulture, out var d) ? d : docDate).DefaultIfEmpty(docDate).Min();
            var e = db.Cves.FirstOrDefault(c => c.Id == id);
            if (e is null)
            {
                var title = Str(v, "Title", "Value");
                e = new CveEntry { Id = id, Date = date, Type = title.Replace("Microsoft Exchange Server ", "").Replace(" Vulnerability", "") };
                db.Cves.Add(e); added++;
            }
            foreach (var s in Arr(v, "CVSSScoreSets"))
                if (double.TryParse(Str(s, "BaseScore"), NumberStyles.Float, CultureInfo.InvariantCulture, out var score)) e.Cvss = Math.Max(e.Cvss ?? 0, score);

            foreach (var r in Arr(v, "Remediations"))
            {
                var ids = Arr(r, "ProductID").Select(p => p.GetString() ?? "").Where(exch.Contains).ToList();
                if (ids.Count == 0 || !CveDatabase.TryParseBuild(Str(r, "FixedBuild"), out var fix)) continue;
                var branch = CveDatabase.BranchOf(fix);
                var have = e.Fixed.FindIndex(f => CveDatabase.TryParseBuild(f, out var x) && CveDatabase.BranchOf(x) == branch);
                if (have < 0) { e.Fixed.Add(fix.ToString()); changed++; }
                AddBuild(db, fix, branch, names[ids[0]], Str(r, "Description", "Value"), date);
            }
        }
        return (added, changed);
    }

    /// <summary>Neue SUs automatisch in die Buildliste aufnehmen, damit "aktuell" auch ohne Programmupdate stimmt.</summary>
    private static void AddBuild(CveDatabase db, Version fix, string branch, string product, string kb, DateOnly date)
    {
        var b = db.Branches.FirstOrDefault(x => x.Branch == branch);
        if (b is null) db.Branches.Add(b = new BranchEntry { Branch = branch, Product = product.Replace("Microsoft ", "") });
        if (b.Builds.Any(x => x.Rev == fix.Revision)) return;
        kb = kb.All(char.IsAsciiDigit) && kb.Length > 0 ? "KB" + kb : "";
        b.Builds.Add(new BuildEntry { Rev = fix.Revision, Date = date, Kb = kb, Name = date.ToString("MMMyy", CultureInfo.InvariantCulture) + "SU" });
    }

    public static int MergeKev(CveDatabase db, JsonElement root)
    {
        var kev = Arr(root, "vulnerabilities").Select(v => Str(v, "cveID")).ToHashSet();
        int n = 0;
        foreach (var c in db.Cves) if (!c.Kev && kev.Contains(c.Id)) { c.Kev = true; n++; }
        return n;
    }
}
