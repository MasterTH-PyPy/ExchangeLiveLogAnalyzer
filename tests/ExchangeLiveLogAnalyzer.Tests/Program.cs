// Selbsttest ohne NuGet-Pakete: dotnet run --project tests/ExchangeLiveLogAnalyzer.Tests
using System.Text.Json;
using ExchangeLiveLogAnalyzer.Core;

int fail = 0, count = 0;
void Eq<T>(string name, T actual, T expected)
{
    count++;
    if (EqualityComparer<T>.Default.Equals(actual, expected)) return;
    fail++; Console.WriteLine($"FEHLER {name}: erwartet '{expected}', erhalten '{actual}'");
}

var ips = new ClientIpResolver(new IpList(["10.0.0.5/32", "10.0.1.0/24"]), "X-Forwarded-For");
LogParser P(LogKind k) => new(k, "exse-25-1", k.ToString(), false, ips);

// --- IIS inkl. Proxy/X-Forwarded-For
const string IisHead = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For";
var iis = P(LogKind.Iis);
iis.Parse(IisHead);
var a = iis.Parse(@"2026-12-23 11:00:01 10.0.0.10 POST /owa/auth.owa a=b 443 PFUNGSTADT\mueller 10.0.0.5 Mozilla/5.0+(X) - 302 0 0 15 6.6.6.6,+203.0.113.7")!;
Eq("iis ip", a.ClientIp, "203.0.113.7"); Eq("iis verifiziert", a.IpVerified, true); Eq("iis user", a.User, @"PFUNGSTADT\mueller");
Eq("iis ziel", a.Target, "/owa/auth.owa?a=b"); Eq("iis status", a.Status, 302); Eq("iis ua", a.UserAgent, "Mozilla/5.0 (X)"); Eq("iis utc", a.Utc, new DateTime(2026, 12, 23, 11, 0, 1, DateTimeKind.Utc));
var b = iis.Parse("2026-12-23 11:00:02 10.0.0.10 GET / - 443 - 10.0.0.5 - - 500 0 0 1 -")!;
Eq("proxy-check", iis.Parse("2026-12-23 11:00:02 10.0.0.10 OPTIONS / &cafeReqId=1 443 - 10.0.0.5 - - 302 0 0 1 -")!.IsProxyCheck && !b.IsProxyCheck, true);
Eq("proxy ohne xff", b.IpIsProxy, true); Eq("500 = High", b.Level, Severity.High);
var c = iis.Parse("2026-12-23 11:00:02 10.0.0.10 GET / - 443 - 198.51.100.1 - - 200 0 0 1 1.1.1.1")!;
Eq("fremder xff ignoriert", c.ClientIp, "198.51.100.1");
Eq("kaputte zeile", iis.Parse("müll"), null);

// --- SMTP
var smtp = P(LogKind.SmtpReceive);
smtp.Parse("#Fields: date-time,connector-id,session-id,sequence-number,local-endpoint,remote-endpoint,event,data,context");
var s = smtp.Parse("2026-12-23T11:00:03.123Z,EXSE\\Client Frontend,08DD,5,10.0.0.10:587,[2001:db8::1]:50123,>,535 5.7.3 Authentication unsuccessful,")!;
Eq("smtp ip", s.ClientIp, "2001:db8::1"); Eq("smtp status", s.Status, 535);
var s2 = smtp.Parse("2026-12-23T11:00:03.123Z,c,08DD,4,10.0.0.10:587,192.0.2.9:50123,*,,\"Inbound authentication failed with error LogonDenied for User mueller, x\"")!;
Eq("smtp user", s2.User, "mueller");

// --- Message Tracking (CSV mit Anführungszeichen) und HttpProxy
var mt = P(LogKind.MessageTracking);
mt.Parse("#Fields: date-time,client-ip,event-id,recipient-address,message-subject,sender-address");
Eq("tracking betreff", mt.Parse("2026-12-23T11:00:04Z,192.0.2.1,DELIVER,a@x.de,\"Hallo, \"\"Welt\"\"\",b@x.de")!.Get("message-subject"), "Hallo, \"Welt\"");
var hp = P(LogKind.HttpProxy);
hp.Parse("DateTime,RequestId,ClientIpAddress,AuthenticatedUser,Method,UrlStem,UrlQuery,HttpStatus,UserAgent,TotalRequestTime");
var h = hp.Parse("2026-12-23T11:00:05.000Z,1,9.9.9.9,,GET,/owa/,?x=1,200,curl,12.5")!;
Eq("proxylog ziel", h.Target, "/owa/?x=1"); Eq("proxylog nie verifiziert", h.IpVerified, false); Eq("proxylog dauer", h.DurationMs, 12L);

// --- Filter
bool F(string f, LogEvent e) => EventFilter.Parse(f).Match(e);
Eq("f1", F("ip:203. status:3xx", a), true); Eq("f2", F("-src:iis", a), false); Eq("f3", F("status:>=500", a), false); Eq("f4", F("/auth\\.\\w+/", a), true);
Eq("f5", F("url:/owa user:mueller -curl", a), true); Eq("f6", F("/owa/auth.owa", a), true); Eq("f7", F("s-port:443", a), true); Eq("f8", F("connector-id:\"Client Frontend\"", s), true);
Eq("f9", EventFilter.Parse("/(/").Error is not null, true); Eq("f10", F("src:\"Iis\"", a), true);

// --- Tailer: Rückblick, unvollständige Zeile, Rotation
var dir = Directory.CreateTempSubdirectory("ella").FullName;
var f1 = Path.Combine(dir, "u_ex261223.log");
string L(int i) => $"2026-12-23 11:00:{i:00} 10.0.0.10 GET /{i} - 443 - 198.51.100.1 - - 200 0 0 1 -\r\n";
File.WriteAllText(f1, "#Software: IIS\r\n" + IisHead + "\r\n" + string.Concat(Enumerable.Range(0, 50).Select(L)));
var tail = new LogTailer(dir, "u_ex*.log", false, 200, () => P(LogKind.Iis));
var first = tail.Poll();
Eq("backfill letzte", first[^1].Target, "/49"); Eq("backfill begrenzt", first.Count is > 0 and < 4, true);
File.AppendAllText(f1, L(50) + L(51)[..20]); Eq("unvollständig", tail.Poll().Count, 1);
File.AppendAllText(f1, L(51)[20..]); Eq("vervollständigt", tail.Poll().Single().Target, "/51");
Eq("nichts neues", tail.Poll().Count, 0);
Directory.Delete(dir, true); Eq("verzeichnis weg", tail.Poll().Count, 0); Eq("fehler gemeldet", tail.LastError is not null, true);

// --- CVE-Bewertung
var db = CveDatabase.Load();
int Open(string v) { CveDatabase.TryParseBuild(v, out var x); return db.Assess(x).Cves.Count(r => r.State is CveState.Offen or CveState.KeinFix); }
Eq("SE RTM Dez", Open("15.2.2562.58"), 0); Eq("SE RTM Nov", Open("15.02.2562.057"), 13); Eq("SE RTM Okt", Open("15.2.2562.56"), 22);
Eq("CU1 Dez", Open("15.2.2956.6"), 0); Eq("CU1 ohne SU", Open("15.2.2956.4"), 22); Eq("2019 CU15 Okt", Open("15.2.1748.55"), 22);
Eq("2019 CU15 kein Fix", db.Assess(new Version(15, 2, 1748, 55)).Cves.Count(r => r.State == CveState.KeinFix), 22);
Eq("Zero-Day bleibt", db.Assess(new Version(15, 2, 2956, 6)).Cves.Single(r => r.Cve.Id == "CVE-2026-145693").State, CveState.NurMitigation);
var cu11 = db.Assess(new Version(15, 2, 986, 5));
Eq("CU11 ProxyShell behoben", cu11.Cves.Single(r => r.Cve.Id == "CVE-2021-34473").State, CveState.Behoben);
Eq("CU11 ProxyNotShell offen", cu11.Cves.Single(r => r.Cve.Id == "CVE-2022-41040").State, CveState.Offen);
Eq("zukunft", db.Assess(new Version(15, 2, 3500, 1)).Summary.Contains("neuer"), true);

// --- Online-Merge (nachgestelltes CVRF-Dokument)
const string cvrf = """
{"DocumentTracking":{"InitialReleaseDate":"2027-01-12T08:00:00"},"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Microsoft Exchange Server Subscription Edition CU1"},{"ProductID":"2","Value":"Windows"}]},
"Vulnerability":[{"CVE":"CVE-2026-145693","Title":{"Value":"x"},"ProductStatuses":[{"ProductID":["1"]}],"CVSSScoreSets":[{"BaseScore":9.3}],"RevisionHistory":[{"Date":"2026-12-06T08:00:00"}],
"Remediations":[{"Description":{"Value":"5140000"},"Type":2,"ProductID":["1"],"FixedBuild":"15.02.2956.010"}]},{"CVE":"CVE-2027-1","Title":{"Value":"Windows"},"ProductStatuses":[{"ProductID":["2"]}]}]}
""";
using (var doc = JsonDocument.Parse(cvrf)) Eq("merge", CveUpdater.MergeCvrf(db, doc.RootElement), (0, 1));
Eq("nach Fix offen", Open("15.2.2956.6"), 1); Eq("nach Fix behoben", Open("15.2.2956.10"), 0);

Eq("csv formel", Export.Cell("=cmd|x"), "\"'=cmd|x\"");
Eq("pfad", AppConfig.Resolve(@"{Install}\Bin", new ExchangeServer { Name = "ex", InstallPath = @"D:\Ex" }, false), @"\\ex\D$\Ex\Bin");
Eq("config roundtrip", JsonSerializer.Deserialize<AppConfig>(JsonSerializer.Serialize(new AppConfig(), AppConfig.Json), AppConfig.Json)!.Sources.Count, SourceTemplate.Defaults().Count);


// --- Angriffserkennung
var rules = RuleSet.Load(null, out _);
(DetectionEngine D, FindingStore S) Det() { var st = new FindingStore(); return (new DetectionEngine(rules, new Thresholds(), new IpList(["198.51.100.99"]), st), st); }
const string H2 = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken";
var ip2 = P(LogKind.Iis); ip2.Parse(H2);
int sec = 0;
LogEvent W(string method, string stem, string q, int st, string ip = "203.0.113.50", string user = "-", long win = 0, string ua = "Mozilla/5.0")
{ sec++; return ip2.Parse($"2026-12-23 12:{sec / 60 % 60:00}:{sec % 60:00} 10.0.0.10 {method} {stem} {q} 443 {user} {ip} {ua} - {st} 0 {win} 1000 200 5")!; }
string Hits(LogEvent e) { var (d, st) = Det(); d.Process(e); return string.Join(",", st.Snapshot().Select(f => f.RuleId + ":" + f.Severity).Order()); }

Eq("proxyshell", Hits(W("GET", "/autodiscover/autodiscover.json", "@evil.com/mapi/nspi/?&Email=autodiscover/autodiscover.json%3F@evil.com", 404)), "proxyshell:High");
Eq("proxyshell 200", Hits(W("GET", "/autodiscover/autodiscover.json", "a=x@e.com/Powershell/", 200)), "proxyshell:Critical");
Eq("autodiscover v2 legitim", Hits(W("GET", "/autodiscover/autodiscover.json", "Email=max@pfungstadt.de&Protocol=EWS&RedirectCount=1", 200)), "");
Eq("autodiscover v2 pfad legitim", Hits(W("GET", "/autodiscover/autodiscover.json/v1.0/max@pfungstadt.de", "Protocol=ActiveSync", 200)), "");
Eq("owa logon legitim", Hits(W("GET", "/owa/auth/logon.aspx", "url=https://x/owa/&reason=0", 200)), "");
Eq("webshell", Hits(W("POST", "/owa/auth/RedirSuiteServerProxy.aspx", "-", 200)), "webshell-auth:Critical");
Eq("aspnet_client", Hits(W("POST", "/aspnet_client/system_web/x.aspx", "-", 404)), "webshell-client:High");
Eq("doppelt kodiert", Hits(W("GET", "/owa/%252e%252e/%252e%252e/web.config", "-", 404)), "traversal:High");
Eq("jndi ua", Hits(W("GET", "/", "-", 200, ua: "${jndi:ldap://x}")), "jndi:High");
Eq("whitelist", Hits(W("GET", "/.env", "-", 404, "198.51.100.99")), "");
Eq("powershell intern", Hits(W("POST", "/powershell", "-", 200, "10.1.1.1")), "");
Eq("powershell extern", Hits(W("POST", "/powershell", "-", 401)), "ps-extern:Medium");

var (bd, bs) = Det();
var evs = Enumerable.Range(0, 15).Select(i => W("POST", "/Microsoft-Server-ActiveSync", "-", 401, user: "mueller", win: 1326)).ToList();
evs.ForEach(bd.Process);
Eq("brute", string.Join(",", bs.Snapshot().Select(f => f.RuleId)), "brute"); Eq("brute anzahl", bs.Snapshot()[0].Count, 15L); Eq("rückwirkend markiert", evs[0].IsAttack, true);
Eq("filter angriff", F("angriff:brute", evs[0]) && F("angriff:anmeldung", evs[0]) && !F("angriff:*", a), true);
bd.Process(W("GET", "/owa/", "-", 200, user: "mueller")); Eq("breach", bs.Snapshot().Any(f => f.RuleId == "breach" && f.Severity == Severity.Critical), true);
Eq("erfolg bekannt", bd.HasRecentSuccess("203.0.113.50"), true);
var (nd, ns) = Det(); for (int i = 0; i < 100; i++) nd.Process(W("GET", "/mapi/emsmdb/", "-", 401, win: 2148074254)); Eq("NTLM-Handshake kein Angriff", ns.Snapshot().Count, 0);
var (sd, ss) = Det(); for (int i = 0; i < 6; i++) sd.Process(W("POST", "/EWS/Exchange.asmx", "-", 401, user: "u" + i, win: 1326)); Eq("spray", ss.Snapshot().Single().RuleId, "spray");
var (pd, ps) = Det(); for (int i = 0; i < 100; i++) pd.Process(iis.Parse($"2026-12-23 12:00:{i % 60:00} 10.0.0.10 GET /x - 443 - 10.0.0.5 - - 404 0 1326 1 -")!); Eq("proxy ohne XFF nicht beschuldigt", ps.Snapshot().Count, 0);
var (ud, us) = Det(); for (int i = 0; i < 15; i++) ud.Process(iis.Parse($"2026-12-23 12:00:{i:00} 10.0.0.10 POST /x - 443 mueller 10.0.0.5 - - 401 0 1326 1 -")!);
Eq("proxy ohne XFF: Konto gemeldet, Proxy nicht", us.Snapshot().Select(f => (f.RuleId, f.ClientIp)).Single(), ("brute-user", ""));
var pe = iis.Parse("2026-12-23 12:00:00 10.0.0.10 GET /.env - 443 - 10.0.0.5 - - 404 0 0 1 -")!; var (xd, xs) = Det(); xd.Process(pe); Eq("signatur hinter Proxy ohne IP", xs.Snapshot().Single().ClientIp, "");
var late = new ClientIpResolver(new IpList([]), "X-Forwarded-For"); var lp = new LogParser(LogKind.Iis, "s", "q", false, late); lp.Parse(IisHead);
var le = lp.Parse("2026-12-23 12:00:00 10.0.0.10 GET / - 443 - 10.0.0.5 - - 200 0 0 1 203.0.113.7")!; Eq("vor Eintrag", le.ClientIp, "10.0.0.5");
late.Update(new AppConfig { Firewalls = [new FirewallTarget { Url = "https://10.0.0.5:4444" }] }.EffectiveProxies(), "X-Forwarded-For"); late.Reapply(le); Eq("nach Eintrag (Firewall gilt als Proxy)", (le.ClientIp, le.IpVerified), ("203.0.113.7", true));
var (md, ms) = Det();
for (int i = 0; i < 15; i++) md.Process(smtp.Parse($"2026-12-23T11:01:{i:00}.000Z,c,08DD,5,10.0.0.10:587,192.0.2.77:50123,>,535 5.7.3 Authentication unsuccessful,")!);
Eq("smtp brute", ms.Snapshot().Single().RuleId, "brute");

// --- Ausschlüsse und Traffic
bool X(ExcludeField f, string v, LogEvent e) => new ExcludeSet([new ExcludeRule { Field = f, Value = v }]).Hides(e);
Eq("x1", X(ExcludeField.IpSubnetz, "10.0.0.0/8, 203.0.113.0/24", a), true); Eq("x2", X(ExcludeField.IpSubnetz, "10.0.0.0/8", a), false);
Eq("x3", X(ExcludeField.ZielUrl, "/owa/*", a), true); Eq("x4", X(ExcludeField.ZielUrl, "auth.owa", a), true); Eq("x5", X(ExcludeField.ZielUrl, "/ews*", a), false);
Eq("x6 ungültig", new ExcludeRule { Value = "10.0.0.0/99" }.Check() is not null, true); Eq("ip cidr filter", F("ip:203.0.113.0/24", a) && !F("-ip:203.0.113.0/24", a), true);
var ts = new TrafficStore(); foreach (var e in evs) ts.Add(e); ts.Add(W("GET", "/", "-", 200, "10.2.2.2"));
var q1 = ts.Query(TrafficKind.Iis, 60, null, null);
Eq("traffic summe", (q1.Points.Sum(p => p.In), q1.Points.Sum(p => p.Out), q1.Points.Count), (3200L, 16000L, 60));
Eq("traffic ausschluss", ts.Query(TrafficKind.Iis, 60, null, i => i == "10.2.2.2").Points.Sum(p => p.Out), 15000L);
Eq("format", TrafficStore.Format(512), "512 B");

// --- Speicherschonende Ablage verhält sich wie das Original
var pool = new StringPool();
foreach (var (parser, line) in new[] { (iis, a.Raw), (smtp, s2.Raw), (hp, h.Raw), (mt, "2026-12-23T11:00:04Z,192.0.2.1,DELIVER,a@x.de,\"Hallo, \"\"Wält\"\"\",b@x.de") })
{
    var o = parser.Parse(line)!; var k = parser.Parse(line)!; k.Compact(pool); k.Compact(pool);
    Eq("compact raw", k.Raw, o.Raw); Eq("compact felder", string.Join("|", k.Values), string.Join("|", o.Values)); Eq("compact ziel", k.Target, o.Target);
}
Eq("compact filter", F("s-port:443", Pack(iis.Parse(a.Raw)!)) && F("/auth\\.owa/", Pack(iis.Parse(a.Raw)!)), true);
LogEvent Pack(LogEvent e) { e.Compact(pool); return e; }
var tl = new TrafficStore(); var tb = new DateTime(2026, 12, 23, 0, 0, 0, DateTimeKind.Utc);
for (int m = 0; m < 1440; m++) tl.Add(new LogEvent { Kind = LogKind.Iis, Utc = tb.AddMinutes(m), Server = "s", ClientIp = "1.1.1.1", BytesIn = 1, BytesOut = 2 });
foreach (var (min, n) in new[] { (30, 30L), (120, 120L), (360, 360L), (1440, 1440L) })
{ var q = tl.Query(TrafficKind.Iis, min, null, null); Eq($"verdichtet {min}", (q.Points.Sum(p => p.In), q.Points.Sum(p => p.Count), q.Points.Min(p => p.In) == q.Points.Max(p => p.In)), (n, n, true)); }
tl.Add(new LogEvent { Kind = LogKind.Iis, Utc = tb.AddMinutes(100), Server = "s", ClientIp = "1.1.1.1", BytesIn = 5, BytesOut = 0 }); Eq("nachzügler", tl.Query(TrafficKind.Iis, 1440, null, null).Points.Sum(p => p.In), 1445L);

// --- Firewalls gegen nachgestellte APIs
var cfg = new AppConfig { TrustedProxies = ["10.0.0.5"], Whitelist = ["198.51.100.0/24"] };
cfg.Block.DryRun = false; cfg.Block.AutoBlock = true;
foreach (var type in Enum.GetValues<FirewallType>())
{
    var fake = new FakeFw(type);
    var target = new FirewallTarget { Name = type.ToString(), Type = type, Url = "https://fw.test", User = "u" };
    IFirewall Fw(FirewallTarget t) => Firewalls.Create(t, "geheim&<>", fake);
    using (var fw = Fw(target))
    {
        Eq(type + " setup", (await fw.SetupAsync(default)).Contains("angelegt"), true);
        Eq(type + " setup idempotent", await fw.SetupAsync(default), "War bereits eingerichtet.");
        Eq(type + " test", (await fw.TestAsync(default)).Contains("fehlt"), false);
    }
    cfg.Firewalls = [target];
    var file = Path.GetTempFileName(); File.Delete(file);
    var now = DateTime.UtcNow;
    using var bm = new BlockManager(cfg, file, Fw, () => now);
    Eq("privat geschützt", bm.Block("10.1.1.1", "x", false, 1) is not null, true); Eq("whitelist geschützt", bm.Block("198.51.100.7", "x", false, 1) is not null, true);
    Eq("sperren", bm.Block("203.0.113.9", "x", false, 1), null); bm.Block("203.0.113.8", "x", false, 0);
    await bm.SyncAsync(default);
    Eq(type + " gesperrt", string.Join(",", fake.Ips.Order()), "203.0.113.8,203.0.113.9"); Eq(type + " status", bm.Snapshot().All(e => e.Targets[type.ToString()] == "ok"), true);
    fake.Ips.Remove("203.0.113.8"); await bm.SyncAsync(default); Eq(type + " nach Neustart nachgezogen", fake.Ips.Count, 2);
    now = now.AddHours(2); bm.Expire(); fake.Down = true; await bm.SyncAsync(default);
    Eq(type + " offline: Freigabe gemerkt", bm.Snapshot().Single(e => e.Ip == "203.0.113.9").Removing, true);
    fake.Down = false; await bm.SyncAsync(default); Eq(type + " abgelaufen", string.Join(",", fake.Ips), "203.0.113.8"); Eq(type + " ausgetragen", bm.Snapshot().Count, 1);
    using (var bm2 = new BlockManager(cfg, file, Fw)) Eq("persistiert", bm2.IsBlocked("203.0.113.8"), true);
}
{
    var bm = new BlockManager(cfg, Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json"), _ => throw new InvalidOperationException());
    var e = W("GET", "/.env", "-", 404); e.Utc = DateTime.UtcNow;
    Finding Fi(bool login) => new() { ClientIp = e.ClientIp, AutoBlock = true, Severity = Severity.High, LoginRule = login };
    Eq("auto mit gültigen anmeldungen", bm.TryAuto(Fi(true), e, true) is not null, true);
    e.IpVerified = false; Eq("auto unverifiziert", bm.TryAuto(Fi(false), e, false) is not null, true); e.IpVerified = true;
    Eq("auto ok", bm.TryAuto(Fi(false), e, true), null);
    Eq("auto doppelt", bm.TryAuto(Fi(false), e, true), "bereits gesperrt");
    cfg.Block.DryRun = true; bm.Block("203.0.113.50", "x", true, 1); cfg.Block.DryRun = false; Eq("Probelauf verhindert keine echte Sperre", bm.TryAuto(Fi(false), e, false), null);
    cfg.Block.DryRun = true; bm.Block("203.0.113.77", "x", true, 1); await bm.SyncAsync(default); Eq("probelauf", bm.Snapshot().Single(x => x.Ip == "203.0.113.77").DryRun, true);
}
var ownRules = Path.GetTempFileName(); File.WriteAllText(ownRules, """[{"id":"jndi","enabled":false},{"id":"neu","url":"/geheim"}]""");
Eq("eigene regeln", RuleSet.Load(ownRules, out var rerr).Count(r => r.Id is "jndi" or "neu"), 1); Eq("regelfehler", rerr, null);

Console.WriteLine($"{count - fail}/{count} Tests ok");
return fail == 0 ? 0 : 1;

/// <summary>Bildet das dokumentierte Verhalten der drei Firewall-APIs nach.</summary>
sealed class FakeFw(FirewallType type) : HttpMessageHandler
{
    public readonly HashSet<string> Ips = [];
    public bool Down;
    private bool _alias, _rule;
    private readonly HashSet<string> _hosts = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
    {
        if (Down) throw new HttpRequestException("offline");
        var body = r.Content is null ? "" : await r.Content.ReadAsStringAsync(ct);
        var p = r.RequestUri!.AbsolutePath;
        return new HttpResponseMessage { Content = new StringContent(type switch { FirewallType.OPNsense => Opn(p, body), FirewallType.PfSense => Pf(r.Method.Method, p, body), _ => Sophos(body) }) };
    }

    private string Opn(string p, string b)
    {
        if (p.Contains("getAliasUUID")) return _alias ? "{\"uuid\":\"1\"}" : "[]";
        if (p.EndsWith("addItem")) { _alias = b.Contains("external"); return "{\"result\":\"saved\"}"; }
        if (p.EndsWith("searchRule")) return _rule ? JsonSerializer.Serialize(new { rows = new[] { new { description = Firewalls.RuleName } } }) : "{\"rows\":[]}";
        if (p.EndsWith("addRule")) { _rule = true; return "{\"result\":\"saved\"}"; }
        if (p.Contains("alias_util/list")) return JsonSerializer.Serialize(new { rows = Ips.Select(i => new { ip = i }) });
        if (p.Contains("alias_util/")) { var ip = JsonDocument.Parse(b).RootElement.GetProperty("address").GetString()!; if (p.Contains("/add/")) Ips.Add(ip); else Ips.Remove(ip); return "{\"status\":\"done\"}"; }
        return "{\"status\":\"ok\"}";
    }

    private string Pf(string m, string p, string b)
    {
        if (m == "GET") return p.EndsWith("aliases") ? JsonSerializer.Serialize(new { data = _alias ? new[] { new { id = 3, name = "ELLA_Blocklist", address = Ips.Append(Firewalls.Placeholder) } } : [] })
            : JsonSerializer.Serialize(new { data = _rule ? new[] { new { descr = Firewalls.RuleName } } : [] });
        if (m == "POST") { if (p.EndsWith("alias")) _alias = true; else _rule = true; return "{\"code\":200}"; }
        var j = JsonDocument.Parse(b).RootElement;
        if (j.GetProperty("id").GetInt32() != 3) throw new Exception("falsche id");
        foreach (var i in j.GetProperty("address").EnumerateArray()) if (j.TryGetProperty("append", out _)) Ips.Add(i.GetString()!); else Ips.Remove(i.GetString()!);
        return "{\"code\":200}";
    }

    private string Sophos(string b)
    {
        var x = System.Xml.Linq.XElement.Parse(System.Net.WebUtility.UrlDecode(b["reqxml=".Length..]));
        if (x.Element("Login")!.Element("Password")!.Value != "geheim&<>") return "<Response><Login><status>Authentication Failure</status></Login></Response>";
        const string login = "<Login><status>Authentication Successful</status></Login>";
        string All(string s) => $"<Response>{login}{s}</Response>";
        if (x.Element("Get") is { } g)
            return g.Element("IPHostGroup") is not null
                ? All(_alias ? "<IPHostGroup><Name>ELLA_Blocklist</Name><HostList>" + string.Concat(Ips.Append(Firewalls.Placeholder).Select(h => $"<Host>ELLA_{h}</Host>")) + "</HostList></IPHostGroup>" : "<IPHostGroup><Status>No. of records Zero.</Status></IPHostGroup>")
                : All(_rule ? "<FirewallRule><Name>ELLA_Blocklist</Name></FirewallRule>" : "<FirewallRule><Status>No. of records Zero.</Status></FirewallRule>");
        if (x.Element("Set")?.Element("IPHostGroup") is { } gr)
        {
            _alias = true; _hosts.Clear(); foreach (var h in gr.Element("HostList")!.Elements("Host")) _hosts.Add(h.Value);
            Ips.Clear(); foreach (var h in _hosts) if (h[5..] != Firewalls.Placeholder) Ips.Add(h[5..]);
        }
        if (x.Element("Set")?.Element("FirewallRule") is not null) _rule = true;
        return All("<IPHost><Status code=\"200\">Configuration applied successfully.</Status></IPHost>");
    }
    protected override void Dispose(bool d) { }
}
