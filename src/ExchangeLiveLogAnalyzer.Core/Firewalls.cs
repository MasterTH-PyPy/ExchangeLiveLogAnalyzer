using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace ExchangeLiveLogAnalyzer.Core;

public interface IFirewall : IDisposable
{
    /// <summary>Prüft Verbindung und Anmeldung, liefert einen Text zum Einrichtungsstand.</summary>
    Task<string> TestAsync(CancellationToken ct);
    /// <summary>Legt Alias/Gruppe und Block-Regel an, soweit noch nicht vorhanden.</summary>
    Task<string> SetupAsync(CancellationToken ct);
    Task<HashSet<string>> ListAsync(CancellationToken ct);
    Task AddAsync(IReadOnlyCollection<string> ips, CancellationToken ct);
    Task RemoveAsync(IReadOnlyCollection<string> ips, CancellationToken ct);
}

public sealed class FirewallException(string message) : Exception(message);

/// <summary>Zertifikat nicht vertrauenswürdig. Der Fingerabdruck kann nach Rückfrage hinterlegt werden.</summary>
public sealed class CertificateException(string sha256, string subject) : Exception($"Zertifikat nicht vertrauenswürdig: {subject}")
{
    public string Sha256 { get; } = sha256;
    public string Subject { get; } = subject;
}

public static partial class Firewalls
{
    public const string RuleName = "ELLA Blocklist (Exchange Live Log Analyzer)";
    /// <summary>TEST-NET-Adresse als Platzhalter, wo leere Listen nicht erlaubt sind.</summary>
    public const string Placeholder = "192.0.2.1";

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,30}$")]
    private static partial Regex AliasName();

    public static IFirewall Create(FirewallTarget t, string secret, HttpMessageHandler? handler = null)
    {
        if (!Uri.TryCreate(t.Url.Trim(), UriKind.Absolute, out var u) || u.Scheme != "https") throw new FirewallException("Adresse muss mit https:// beginnen.");
        if (!AliasName().IsMatch(t.Alias)) throw new FirewallException("Alias: nur Buchstaben, Ziffern und _, höchstens 31 Zeichen.");
        if (secret.Length == 0) throw new FirewallException("Kein Secret/Kennwort hinterlegt.");
        var api = new Api(new Uri(u.GetLeftPart(UriPartial.Authority)), t.CertSha256, handler);
        return t.Type switch
        {
            FirewallType.OPNsense => new OpnSense(api, t, secret),
            FirewallType.PfSense => new PfSense(api, t, secret),
            _ => new SophosXg(api, t, secret),
        };
    }

    /// <summary>HttpClient mit Zertifikats-Pinning statt abgeschalteter Prüfung.</summary>
    internal sealed class Api : IDisposable
    {
        private CertificateException? _cert;
        public HttpClient Http { get; }

        public Api(Uri baseUri, string pin, HttpMessageHandler? handler)
        {
            handler ??= new SocketsHttpHandler
            {
                AllowAutoRedirect = false,      // Zugangsdaten nie an andere Ziele weiterreichen
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, c, _, err) =>
                    {
                        if (err == SslPolicyErrors.None) return true;
                        if (c is null) return false;
                        var h = Convert.ToHexString(SHA256.HashData(c.GetRawCertData()));
                        if (pin.Length > 0 && h.Equals(pin, StringComparison.OrdinalIgnoreCase)) return true;
                        _cert = new CertificateException(h, c.Subject);
                        return false;
                    },
                },
            };
            Http = new HttpClient(handler) { BaseAddress = baseUri, Timeout = TimeSpan.FromSeconds(30) };
        }

        public async Task<string> SendAsync(HttpMethod m, string path, HttpContent? body, CancellationToken ct)
        {
            using var req = new HttpRequestMessage(m, path) { Content = body };
            _cert = null;
            try
            {
                using var res = await Http.SendAsync(req, ct).ConfigureAwait(false);
                var text = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                if (res.IsSuccessStatusCode) return text;
                throw new FirewallException((int)res.StatusCode switch
                {
                    401 or 403 => $"Zugriff verweigert ({(int)res.StatusCode}). Zugangsdaten und API-Rechte prüfen.",
                    404 => $"API-Pfad nicht gefunden: {path}. Ist die API bzw. das API-Paket installiert?",
                    _ => $"HTTP {(int)res.StatusCode}: {Short(text)}",
                });
            }
            catch (HttpRequestException) when (_cert is not null) { throw _cert; }
            catch (HttpRequestException ex) { throw new FirewallException("Nicht erreichbar: " + ex.Message); }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new FirewallException("Zeitüberschreitung."); }
        }

        public async Task<JsonNode?> JsonAsync(HttpMethod m, string path, JsonNode? body, CancellationToken ct)
        {
            var text = await SendAsync(m, path, body is null ? (m == HttpMethod.Post ? new StringContent("{}", Encoding.UTF8, "application/json") : null) : new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"), ct).ConfigureAwait(false);
            try { return JsonNode.Parse(text); }
            catch (JsonException) { throw new FirewallException("Unerwartete Antwort (kein JSON): " + Short(text)); }
        }

        public static string Short(string s) => s.Length > 300 ? s[..300] + "…" : s;
        public void Dispose() => Http.Dispose();
    }

    private static string S(JsonNode? n) => n is JsonValue v ? v.ToString() : "";
    private static IEnumerable<JsonNode> A(JsonNode? n) => n is JsonArray a ? a.OfType<JsonNode>() : [];
    private static JsonNode? P(JsonNode? n, string p) => n is JsonObject o ? o[p] : null;

    /// <summary>OPNsense: Alias vom Typ "external" über alias_util, Regel über die Filter-API.</summary>
    private sealed class OpnSense : IFirewall
    {
        private readonly Api _api; private readonly FirewallTarget _t;
        public OpnSense(Api api, FirewallTarget t, string secret)
        {
            _api = api; _t = t;
            api.Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{t.User}:{secret}")));
        }

        private async Task<bool> AliasExists(CancellationToken ct) => S(P(await _api.JsonAsync(HttpMethod.Get, $"/api/firewall/alias/getAliasUUID/{_t.Alias}", null, ct).ConfigureAwait(false), "uuid")).Length > 0;
        private async Task<bool> RuleExists(CancellationToken ct) =>
            A(P(await _api.JsonAsync(HttpMethod.Get, "/api/firewall/filter/searchRule?current=1&rowCount=5000&searchPhrase=ELLA", null, ct).ConfigureAwait(false), "rows")).Any(r => S(P(r, "description")) == RuleName);

        private static void Saved(JsonNode? r, string what)
        {
            if (S(P(r, "result")) != "saved") throw new FirewallException($"{what} nicht angelegt: {Api.Short(r?.ToJsonString() ?? "")}");
        }

        public async Task<string> TestAsync(CancellationToken ct)
        {
            bool a = await AliasExists(ct).ConfigureAwait(false), r = await RuleExists(ct).ConfigureAwait(false);
            return $"Verbindung ok. Alias {(a ? "vorhanden" : "fehlt")}, Block-Regel {(r ? "vorhanden" : "fehlt")}.";
        }

        public async Task<string> SetupAsync(CancellationToken ct)
        {
            var done = new List<string>();
            if (!await AliasExists(ct).ConfigureAwait(false))
            {
                Saved(await _api.JsonAsync(HttpMethod.Post, "/api/firewall/alias/addItem", new JsonObject
                {
                    ["alias"] = new JsonObject { ["enabled"] = "1", ["name"] = _t.Alias, ["type"] = "external", ["description"] = RuleName },
                }, ct).ConfigureAwait(false), "Alias");
                await _api.JsonAsync(HttpMethod.Post, "/api/firewall/alias/reconfigure", null, ct).ConfigureAwait(false);
                done.Add("Alias angelegt");
            }
            if (!await RuleExists(ct).ConfigureAwait(false))
            {
                Saved(await _api.JsonAsync(HttpMethod.Post, "/api/firewall/filter/addRule", new JsonObject
                {
                    ["rule"] = new JsonObject
                    {
                        ["enabled"] = "1", ["sequence"] = "1", ["action"] = "block", ["quick"] = "1", ["interface"] = _t.Interface, ["direction"] = "in", ["ipprotocol"] = "inet46",
                        ["protocol"] = "any", ["source_net"] = _t.Alias, ["destination_net"] = "any", ["log"] = "1", ["description"] = RuleName,
                    },
                }, ct).ConfigureAwait(false), "Block-Regel");
                await _api.JsonAsync(HttpMethod.Post, "/api/firewall/filter/apply", null, ct).ConfigureAwait(false);
                done.Add("Block-Regel angelegt");
            }
            return done.Count == 0 ? "War bereits eingerichtet." : string.Join(", ", done) + ".";
        }

        public async Task<HashSet<string>> ListAsync(CancellationToken ct) =>
            Normalize(A(P(await _api.JsonAsync(HttpMethod.Get, $"/api/firewall/alias_util/list/{_t.Alias}?current=1&rowCount=100000", null, ct).ConfigureAwait(false), "rows")).Select(r => S(P(r, "ip"))));

        private async Task Each(string cmd, IEnumerable<string> ips, CancellationToken ct)
        {
            foreach (var ip in ips)
            {
                var r = await _api.JsonAsync(HttpMethod.Post, $"/api/firewall/alias_util/{cmd}/{_t.Alias}", new JsonObject { ["address"] = ip }, ct).ConfigureAwait(false);
                if (S(P(r, "status")) != "done") throw new FirewallException($"{ip}: {Api.Short(r?.ToJsonString() ?? "")}");
            }
        }

        public Task AddAsync(IReadOnlyCollection<string> ips, CancellationToken ct) => Each("add", ips, ct);
        public Task RemoveAsync(IReadOnlyCollection<string> ips, CancellationToken ct) => Each("delete", ips, ct);
        public void Dispose() => _api.Dispose();
    }

    /// <summary>pfSense über das Paket pfSense-pkg-RESTAPI v2 (pfrest.org).</summary>
    private sealed class PfSense : IFirewall
    {
        private readonly Api _api; private readonly FirewallTarget _t;
        public PfSense(Api api, FirewallTarget t, string key) { _api = api; _t = t; api.Http.DefaultRequestHeaders.Add("X-API-Key", key); }

        private async Task<JsonNode?> Find(string list, string field, string value, CancellationToken ct) =>
            A(P(await _api.JsonAsync(HttpMethod.Get, $"/api/v2/firewall/{list}?limit=0", null, ct).ConfigureAwait(false), "data")).FirstOrDefault(x => S(P(x, field)) == value);

        private async Task<JsonNode> Alias(CancellationToken ct) =>
            await Find("aliases", "name", _t.Alias, ct).ConfigureAwait(false) ?? throw new FirewallException($"Alias {_t.Alias} fehlt, bitte „Einrichten“ ausführen.");

        public async Task<string> TestAsync(CancellationToken ct)
        {
            bool a = await Find("aliases", "name", _t.Alias, ct).ConfigureAwait(false) is not null, r = await Find("rules", "descr", RuleName, ct).ConfigureAwait(false) is not null;
            return $"Verbindung ok. Alias {(a ? "vorhanden" : "fehlt")}, Block-Regel {(r ? "vorhanden" : "fehlt")}.";
        }

        public async Task<string> SetupAsync(CancellationToken ct)
        {
            var done = new List<string>();
            if (await Find("aliases", "name", _t.Alias, ct).ConfigureAwait(false) is null)
            {
                await _api.JsonAsync(HttpMethod.Post, "/api/v2/firewall/alias", new JsonObject { ["name"] = _t.Alias, ["type"] = "host", ["descr"] = RuleName, ["address"] = new JsonArray(Placeholder), ["apply"] = true }, ct).ConfigureAwait(false);
                done.Add("Alias angelegt");
            }
            if (await Find("rules", "descr", RuleName, ct).ConfigureAwait(false) is null)
            {
                await _api.JsonAsync(HttpMethod.Post, "/api/v2/firewall/rule", new JsonObject
                {
                    ["type"] = "block", ["interface"] = new JsonArray(_t.Interface), ["ipprotocol"] = "inet46", ["protocol"] = null, ["source"] = _t.Alias, ["destination"] = "any",
                    ["descr"] = RuleName, ["log"] = true, ["placement"] = 0, ["apply"] = true,
                }, ct).ConfigureAwait(false);
                done.Add("Block-Regel an erster Stelle angelegt");
            }
            return done.Count == 0 ? "War bereits eingerichtet." : string.Join(", ", done) + ".";
        }

        public async Task<HashSet<string>> ListAsync(CancellationToken ct) => Normalize(A(P(await Alias(ct).ConfigureAwait(false), "address")).Select(S));

        private async Task Patch(string mode, IReadOnlyCollection<string> ips, CancellationToken ct)
        {
            if (ips.Count == 0) return;
            var id = P(await Alias(ct).ConfigureAwait(false), "id")!.DeepClone();     // Ids verschieben sich, daher immer frisch ermitteln
            await _api.JsonAsync(HttpMethod.Patch, "/api/v2/firewall/alias", new JsonObject { ["id"] = id, ["address"] = new JsonArray([.. ips.Select(i => JsonValue.Create(i))]), [mode] = true, ["apply"] = true }, ct).ConfigureAwait(false);
        }

        public Task AddAsync(IReadOnlyCollection<string> ips, CancellationToken ct) => Patch("append", ips, ct);
        public Task RemoveAsync(IReadOnlyCollection<string> ips, CancellationToken ct) => Patch("remove", ips, ct);
        public void Dispose() => _api.Dispose();
    }

    /// <summary>Sophos Firewall (XG/XGS) über die XML-API: je IP ein IPHost, gesammelt in einer IPHostGroup.</summary>
    private sealed class SophosXg(Api api, FirewallTarget t, string password) : IFirewall
    {
        private const string Prefix = "ELLA_";
        private static string HostName(string ip) => Prefix + ip;

        private async Task<XElement> Call(XElement op, CancellationToken ct)
        {
            var req = new XElement("Request", new XElement("Login", new XElement("Username", t.User), new XElement("Password", password)), op);
            using var body = new FormUrlEncodedContent([new("reqxml", req.ToString(SaveOptions.DisableFormatting))]);
            var text = await api.SendAsync(HttpMethod.Post, "/webconsole/APIController", body, ct).ConfigureAwait(false);
            XElement x;
            try { x = XElement.Parse(text); } catch (System.Xml.XmlException) { throw new FirewallException("Unerwartete Antwort (kein XML): " + Api.Short(text)); }
            var login = x.Element("Login")?.Element("status")?.Value ?? "";
            if (!login.Contains("Successful", StringComparison.OrdinalIgnoreCase))
                throw new FirewallException(login.Length > 0 ? "Anmeldung: " + login : "Keine Anmeldung möglich. Ist die API aktiv und diese IP dort erlaubt? " + Api.Short(x.Value));
            return x;
        }

        private async Task Change(XElement op, CancellationToken ct)
        {
            var x = await Call(op, ct).ConfigureAwait(false);
            var st = x.Elements().Where(e => e.Name != "Login").SelectMany(e => e.Elements("Status")).ToList();
            if (st.Count == 0) throw new FirewallException("Keine Statusmeldung erhalten.");
            foreach (var s in st) if ((string?)s.Attribute("code") is not ("200" or "201" or "202")) throw new FirewallException($"Sophos {(string?)s.Attribute("code")}: {s.Value}");
        }

        private async Task<XElement?> Get(string tag, string name, CancellationToken ct)
        {
            var x = await Call(new XElement("Get", new XElement(tag, new XElement("Filter", new XElement("key", new XAttribute("name", "Name"), new XAttribute("criteria", "="), name)))), ct).ConfigureAwait(false);
            return x.Elements(tag).FirstOrDefault(e => (string?)e.Element("Name") == name);
        }

        private static XElement Host(string ip) => new("IPHost", new XElement("Name", HostName(ip)), new XElement("IPFamily", "IPv4"), new XElement("HostType", "IP"), new XElement("IPAddress", ip));
        private XElement Group(IEnumerable<string> hosts) => new("IPHostGroup", new XElement("Name", t.Alias), new XElement("Description", RuleName),
            new XElement("HostList", hosts.Select(h => new XElement("Host", h))), new XElement("IPFamily", "IPv4"));
        private static XElement Set(string? op, params object[] items) => new("Set", op is null ? null : new XAttribute("operation", op), items);
        private static List<string> Hosts(XElement g) => [.. g.Element("HostList")?.Elements("Host").Select(h => h.Value) ?? []];

        private async Task<XElement> RequireGroup(CancellationToken ct) => await Get("IPHostGroup", t.Alias, ct).ConfigureAwait(false) ?? throw new FirewallException($"IP-Hostgruppe {t.Alias} fehlt, bitte „Einrichten“ ausführen.");

        public async Task<string> TestAsync(CancellationToken ct)
        {
            bool g = await Get("IPHostGroup", t.Alias, ct).ConfigureAwait(false) is not null, r = await Get("FirewallRule", t.Alias, ct).ConfigureAwait(false) is not null;
            return $"Verbindung ok. IP-Hostgruppe {(g ? "vorhanden" : "fehlt")}, Block-Regel {(r ? "vorhanden" : "fehlt")}.";
        }

        public async Task<string> SetupAsync(CancellationToken ct)
        {
            var done = new List<string>();
            if (await Get("IPHostGroup", t.Alias, ct).ConfigureAwait(false) is null)
            {
                await Change(Set(null, Host(Placeholder)), ct).ConfigureAwait(false);
                await Change(Set("add", Group([HostName(Placeholder)])), ct).ConfigureAwait(false);
                done.Add("IP-Hostgruppe angelegt");
            }
            if (await Get("FirewallRule", t.Alias, ct).ConfigureAwait(false) is null)
            {
                await Change(Set("add", new XElement("FirewallRule", new XElement("Name", t.Alias), new XElement("Description", RuleName), new XElement("IPFamily", "IPv4"),
                    new XElement("Status", "Enable"), new XElement("Position", "Top"), new XElement("PolicyType", "Network"),
                    new XElement("NetworkPolicy", new XElement("Action", "Drop"), new XElement("LogTraffic", "Enable"), new XElement("SkipLocalDestined", "Disable"),
                        new XElement("SourceZones", new XElement("Zone", t.Interface.ToUpperInvariant())), new XElement("Schedule", "All The Time"),
                        new XElement("SourceNetworks", new XElement("Network", t.Alias))))), ct).ConfigureAwait(false);
                done.Add("Block-Regel ganz oben angelegt");
            }
            return done.Count == 0 ? "War bereits eingerichtet." : string.Join(", ", done) + ".";
        }

        public async Task<HashSet<string>> ListAsync(CancellationToken ct) =>
            Normalize(Hosts(await RequireGroup(ct).ConfigureAwait(false)).Where(h => h.StartsWith(Prefix, StringComparison.Ordinal)).Select(h => h[Prefix.Length..]));

        public async Task AddAsync(IReadOnlyCollection<string> ips, CancellationToken ct)
        {
            if (ips.FirstOrDefault(i => i.Contains(':')) is { } v6) throw new FirewallException($"{v6}: IPv6 wird für Sophos noch nicht unterstützt.");
            if (ips.Count == 0) return;
            var hosts = Hosts(await RequireGroup(ct).ConfigureAwait(false));
            await Change(Set(null, [.. ips.Select(Host)]), ct).ConfigureAwait(false);       // ohne operation: anlegen oder aktualisieren
            await Change(Set("update", Group(hosts.Union(ips.Select(HostName)))), ct).ConfigureAwait(false);
        }

        public async Task RemoveAsync(IReadOnlyCollection<string> ips, CancellationToken ct)
        {
            if (ips.Count == 0) return;
            var names = ips.Select(HostName).ToHashSet();
            var rest = Hosts(await RequireGroup(ct).ConfigureAwait(false)).Where(h => !names.Contains(h)).ToList();
            if (rest.Count == 0) { await Change(Set(null, Host(Placeholder)), ct).ConfigureAwait(false); rest.Add(HostName(Placeholder)); }
            await Change(Set("update", Group(rest)), ct).ConfigureAwait(false);
            await Change(new XElement("Remove", names.Select(n => new XElement("IPHost", new XElement("Name", n)))), ct).ConfigureAwait(false);
        }

        public void Dispose() => api.Dispose();
    }

    private static HashSet<string> Normalize(IEnumerable<string> raw)
    {
        var h = new HashSet<string>();
        foreach (var r in raw) if (IpUtil.TryNormalize(r.Split('/')[0], out var ip) && ip != Placeholder) h.Add(ip);
        return h;
    }
}
