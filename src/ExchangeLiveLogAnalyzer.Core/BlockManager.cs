using System.Text.Json;

namespace ExchangeLiveLogAnalyzer.Core;

public sealed class BlockEntry
{
    public string Ip { get; set; } = "";
    public string Reason { get; set; } = "";
    public bool Auto { get; set; }
    public bool DryRun { get; set; }
    public DateTime FromUtc { get; set; }
    /// <summary>null = unbegrenzt.</summary>
    public DateTime? UntilUtc { get; set; }
    /// <summary>Wird gerade wieder freigegeben, bleibt bis zur Bestätigung aller Firewalls in der Liste.</summary>
    public bool Removing { get; set; }
    /// <summary>Firewall-Name -> "ok" oder Fehlermeldung.</summary>
    public Dictionary<string, string> Targets { get; set; } = [];
}

/// <summary>
/// Hält die Soll-Liste der Sperren und gleicht sie mit allen Firewalls ab. Durch den Abgleich überstehen Sperren auch
/// Firewall-Neustarts (OPNsense leert externe Aliase dabei) und Zeiten, in denen eine Firewall nicht erreichbar war.
/// </summary>
public sealed class BlockManager : IDisposable
{
    private readonly AppConfig _cfg;
    private readonly string _file;
    private readonly Func<FirewallTarget, IFirewall> _factory;
    private readonly Func<DateTime> _now;
    private readonly Dictionary<string, BlockEntry> _entries = [];
    private readonly Queue<DateTime> _autoTimes = new();
    private readonly SemaphoreSlim _sync = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly AutoResetEvent _wake = new(false);
    public event Action? Changed;

    public BlockManager(AppConfig cfg, string file, Func<FirewallTarget, IFirewall> factory, Func<DateTime>? now = null)
    {
        _cfg = cfg; _file = file; _factory = factory; _now = now ?? (() => DateTime.UtcNow);
        if (File.Exists(file))
            foreach (var e in JsonSerializer.Deserialize<List<BlockEntry>>(File.ReadAllText(file), AppConfig.Json) ?? [])
                if (IpUtil.TryNormalize(e.Ip, out var ip) && ip == e.Ip) _entries[ip] = e;
    }

    /// <summary>Startet den Hintergrundabgleich: sofort bei Änderungen, sonst alle 5 Minuten; Ablauf jede Minute.</summary>
    public void Start() => new Thread(() =>
    {
        var next = DateTime.MinValue;
        while (!_cts.IsCancellationRequested)
        {
            bool woke = WaitHandle.WaitAny([_wake, _cts.Token.WaitHandle], next == DateTime.MinValue ? 0 : 60_000) == 0;
            if (_cts.IsCancellationRequested) return;
            bool expired = Expire();
            if (!woke && !expired && DateTime.UtcNow < next && !HasErrors()) continue;
            try { SyncAsync(_cts.Token).GetAwaiter().GetResult(); } catch (OperationCanceledException) { return; }
            next = DateTime.UtcNow.AddMinutes(5);
        }
    }) { IsBackground = true, Name = "Firewall-Abgleich" }.Start();

    public List<BlockEntry> Snapshot() { lock (_entries) return [.. _entries.Values.OrderByDescending(e => e.FromUtc)]; }
    public bool IsBlocked(string ip) { lock (_entries) return _entries.TryGetValue(ip, out var e) && !e.Removing && (!e.DryRun || _cfg.Block.DryRun); }
    private bool HasErrors() { lock (_entries) return _entries.Values.Any(e => !e.DryRun && (e.Removing || e.Targets.Values.Any(v => v != "ok"))); }

    /// <summary>Grund, warum diese IP nicht gesperrt werden darf, sonst null. Gilt auch für manuelle Sperren.</summary>
    public string? Protected(string ip)
    {
        if (!IpUtil.TryNormalize(ip, out var n) || n != ip) return "keine gültige IP-Adresse";
        if (IpUtil.IsPrivate(ip)) return "private oder lokale Adresse";
        if (new IpList(_cfg.TrustedProxies).Contains(ip)) return "eigener Reverse-Proxy";
        if (new IpList(_cfg.Whitelist).Contains(ip)) return "steht in der Whitelist";
        if (_cfg.Servers.Any(s => s.Fqdn == ip || s.Name == ip)) return "eigener Exchange-Server";
        if (_cfg.Firewalls.Any(f => Uri.TryCreate(f.Url, UriKind.Absolute, out var u) && u.Host.Trim('[', ']') == ip)) return "eigene Firewall";
        return null;
    }

    /// <summary>Automatische Sperre. Liefert den Ablehnungsgrund oder null bei Erfolg.</summary>
    public string? TryAuto(Finding f, LogEvent e, bool hasRecentSuccess)
    {
        var b = _cfg.Block;
        if (!b.AutoBlock || !f.AutoBlock || f.Severity < b.MinSeverity) return "nicht vorgesehen";
        if (IsBlocked(e.ClientIp)) return "bereits gesperrt";
        if (!e.IpVerified) return "IP nicht verifiziert";
        if (_now() - e.Utc > TimeSpan.FromHours(1)) return "Ereignis zu alt";
        if (f.LoginRule && hasRecentSuccess) return "auch gültige Anmeldungen von dieser IP";
        if (Protected(e.ClientIp) is { } p) return p;
        lock (_entries)
        {
            while (_autoTimes.Count > 0 && _now() - _autoTimes.Peek() > TimeSpan.FromHours(1)) _autoTimes.Dequeue();
            if (_autoTimes.Count >= b.MaxAutoPerHour) return "Stundenlimit erreicht";
            _autoTimes.Enqueue(_now());
        }
        return Block(e.ClientIp, f.Title, true, b.DurationHours);
    }

    /// <param name="hours">0 = unbegrenzt</param>
    public string? Block(string ip, string reason, bool auto, int hours)
    {
        if (Protected(ip) is { } p) return p;
        lock (_entries)
        {
            _entries[ip] = new BlockEntry { Ip = ip, Reason = reason, Auto = auto, DryRun = _cfg.Block.DryRun, FromUtc = _now(), UntilUtc = hours > 0 ? _now().AddHours(hours) : null };
            Save();
        }
        _wake.Set(); Changed?.Invoke();
        return null;
    }

    public void Unblock(string ip)
    {
        lock (_entries)
        {
            if (!_entries.TryGetValue(ip, out var e)) return;
            if (e.DryRun) _entries.Remove(ip); else e.Removing = true;
            Save();
        }
        _wake.Set(); Changed?.Invoke();
    }

    public void SyncNow() => _wake.Set();

    public bool Expire()
    {
        bool any = false;
        lock (_entries)
        {
            foreach (var e in _entries.Values.Where(e => !e.Removing && e.UntilUtc <= _now()).ToList())
            {
                any = true;
                if (e.DryRun) _entries.Remove(e.Ip); else e.Removing = true;
            }
            if (any) Save();
        }
        if (any) Changed?.Invoke();
        return any;
    }

    public async Task SyncAsync(CancellationToken ct)
    {
        await _sync.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var targets = _cfg.Firewalls.Where(f => f.Enabled).ToList();
            List<string> want, drop;
            lock (_entries)
            {
                // Im Probelauf wird nichts neu gesperrt, Freigaben älterer echter Sperren laufen aber weiter.
                want = _cfg.Block.DryRun ? [] : [.. _entries.Values.Where(e => !e.DryRun && !e.Removing).Select(e => e.Ip)];
                drop = [.. _entries.Values.Where(e => !e.DryRun && e.Removing).Select(e => e.Ip)];
            }
            if (want.Count + drop.Count == 0) return;
            var failed = new Dictionary<string, string>();
            await Task.WhenAll(targets.Select(async t =>
            {
                string res = "ok";
                try
                {
                    using var fw = _factory(t);
                    var have = await fw.ListAsync(ct).ConfigureAwait(false);
                    // Erst freigeben, dann sperren: Eine Freigabe soll nicht an einem Fehler beim Sperren hängen.
                    await fw.RemoveAsync([.. drop.Where(have.Contains)], ct).ConfigureAwait(false);
                    await fw.AddAsync([.. want.Where(i => !have.Contains(i))], ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { res = ex.Message; }
                lock (failed) if (res != "ok") failed[t.Name] = res;
            })).ConfigureAwait(false);

            lock (_entries)
            {
                foreach (var ip in want.Concat(drop))
                    if (_entries.TryGetValue(ip, out var e)) e.Targets = targets.ToDictionary(t => t.Name, t => failed.GetValueOrDefault(t.Name, "ok"));
                // Nur austragen, wenn wirklich überall freigegeben; zwischenzeitlich neu gesperrte bleiben.
                if (failed.Count == 0 && targets.Count > 0) foreach (var ip in drop) if (_entries.TryGetValue(ip, out var e) && e.Removing) _entries.Remove(ip);
                Save();
            }
            Changed?.Invoke();
        }
        finally { _sync.Release(); }
    }

    private void Save()
    {
        try { AtomicFile.Write(_file, JsonSerializer.Serialize(_entries.Values, AppConfig.Json)); }
        catch (IOException) { /* Liste bleibt im Speicher, nächste Änderung versucht es erneut */ }
    }

    public void Dispose() { _cts.Cancel(); _wake.Set(); }
}
