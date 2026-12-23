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

Console.WriteLine($"{count - fail}/{count} Tests ok");
return fail == 0 ? 0 : 1;
