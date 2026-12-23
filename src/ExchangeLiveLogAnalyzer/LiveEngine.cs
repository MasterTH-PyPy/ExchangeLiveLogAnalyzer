using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class SourceStatus(string server, string source)
{
    public string Server { get; } = server;
    public string Source { get; } = source;
    public volatile string Error = "";
    public volatile bool Connected;
    public long Events;
}

/// <summary>Ein Thread je Server und Quelle, damit ein hängender Server die anderen nicht aufhält.</summary>
internal sealed class LiveEngine : IDisposable
{
    private const int MaxQueue = 100_000;
    private readonly CancellationTokenSource _cts = new();
    private readonly ClientIpResolver _ips;
    private volatile DetectionEngine _det;
    /// <summary>Alles, was einen echten Neustart erfordert. Bleibt es gleich, genügt <see cref="Refresh"/>.</summary>
    public string Signature { get; }

    public static string SignatureOf(AppConfig c) => System.Text.Json.JsonSerializer.Serialize(new { S = c.Servers.Where(s => s.Enabled).Select(s => new { s.Name, s.Fqdn, s.InstallPath, s.IisLogPath }), Q = c.Sources.Where(s => s.Enabled), c.PollMs, c.BackfillKb });

    /// <summary>Übernimmt Proxys, Whitelist, Schwellwerte und Regeln im laufenden Betrieb.</summary>
    public void Refresh(AppState app) { _ips.Update(app.Config.EffectiveProxies(), app.Config.ForwardedForField); _det = app.CreateDetector(true, out _); }
    private readonly BlockingCollection<List<LogEvent>> _raw = new(500);
    /// <summary>Fertig geprüfte Einträge für die Anzeige.</summary>
    public ConcurrentQueue<LogEvent> Queue { get; } = new();
    /// <summary>Je Datei der Stand beim Start: Ältere Zeilen hat ein vorheriger Lauf bereits verarbeitet.</summary>
    private readonly Dictionary<string, DateTime> _first = [];
    public string? RuleError { get; }
    public List<SourceStatus> Sources { get; } = [];

    public LiveEngine(AppState app)
    {
        var c = app.Config;
        Signature = SignatureOf(c);
        var ips = _ips = app.CreateResolver();
        var det = _det = app.CreateDetector(true, out var ruleErr);
        RuleError = ruleErr;
        new Thread(() => DetectLoop(app)) { IsBackground = true, Name = "Angriffserkennung" }.Start();
        foreach (var s in c.Servers.Where(s => s.Enabled && s.Host.Length > 0))
            foreach (var t in c.Sources.Where(t => t.Enabled))
            {
                var st = new SourceStatus(s.Name.Length > 0 ? s.Name : s.Host, t.Name);
                Sources.Add(st);
                bool local = AppState.IsLocal(s);
                ThreadStart run;
                if (t.Kind == LogKind.EventLog)
                {
                    var host = local ? null : s.Host;
                    run = () => EventLogLoop(st, host, t.Path, t.Pattern, Math.Max(3000, c.PollMs));
                }
                else
                {
                    var tail = new LogTailer(AppConfig.Resolve(t.Path, s, local), t.Pattern, t.Recursive, c.BackfillKb * 1024,
                        () => new LogParser(t.Kind, st.Server, t.Name, t.Backend, ips));
                    run = () => FileLoop(st, tail, Math.Max(250, c.PollMs));
                }
                new Thread(run, 256 * 1024) { IsBackground = true, Name = $"{st.Server}/{t.Id}" }.Start();
            }
    }

    private void Emit(SourceStatus st, List<LogEvent> evs)
    {
        if (evs.Count == 0) return;
        Interlocked.Add(ref st.Events, evs.Count);
        try { _raw.Add(evs, _cts.Token); } catch (OperationCanceledException) { }
    }

    /// <summary>Ein einziger Thread für die Erkennung, damit Zeitfenster ohne Sperren auskommen und die Oberfläche frei bleibt.</summary>
    private void DetectLoop(AppState app)
    {
        var pool = new StringPool();
        try
        {
            foreach (var batch in _raw.GetConsumingEnumerable(_cts.Token))
            {
                var det = _det;
                foreach (var e in batch)
                {
                    var key = e.File.Length > 0 ? e.File : e.Server + "|" + e.Source;
                    _first.TryAdd(key, app.LastSeen.GetValueOrDefault(key));
                    if (e.Utc <= _first[key]) continue;
                    if (e.Utc > app.LastSeen.GetValueOrDefault(key)) app.LastSeen[key] = e.Utc;
                    try { det.Process(e); app.Traffic.Add(e); }
                    catch (Exception ex) when (ex is FormatException or ArgumentException) { }   // eine kaputte Zeile darf die Erkennung nicht beenden
                    e.Compact(pool);
                    Queue.Enqueue(e);
                }
                while (Queue.Count > MaxQueue && !_cts.Token.WaitHandle.WaitOne(100)) { }
            }
        }
        catch (OperationCanceledException) { }
    }

    private void FileLoop(SourceStatus st, LogTailer tail, int ms)
    {
        do
        {
            try
            {
                Emit(st, tail.Poll());
                st.Error = tail.LastError ?? "";
                st.Connected = tail.LastError is null;
            }
            catch (Exception ex) { st.Error = ex.Message; st.Connected = false; }
        }
        while (!_cts.Token.WaitHandle.WaitOne(st.Connected ? ms : 10_000));   // bei Fehlern seltener versuchen
    }

    private void EventLogLoop(SourceStatus st, string? host, string channel, string query, int ms)
    {
        EventBookmark? mark = null;
        do
        {
            try
            {
                using var session = host is null ? new EventLogSession() : new EventLogSession(host);
                var batch = new List<LogEvent>();
                if (mark is null)
                {
                    using var r = new EventLogReader(new EventLogQuery(channel, PathType.LogName, query) { Session = session, ReverseDirection = true });
                    for (int i = 0; i < 100 && r.ReadEvent() is { } rec; i++) using (rec) { mark ??= rec.Bookmark; batch.Add(Map(st, rec)); }
                }
                else
                {
                    using var r = new EventLogReader(new EventLogQuery(channel, PathType.LogName, query) { Session = session }, mark);
                    for (int i = 0; i < 2000 && r.ReadEvent() is { } rec; i++) using (rec) { mark = rec.Bookmark; batch.Add(Map(st, rec)); }
                }
                Emit(st, batch);
                st.Error = ""; st.Connected = true;
            }
            catch (Exception ex) { st.Error = ex.Message; st.Connected = false; }
        }
        while (!_cts.Token.WaitHandle.WaitOne(st.Connected ? ms : 15_000));
    }

    private static readonly FieldSchema EventSchema = new(["Provider", "EventId", "RecordId"]);

    private static LogEvent Map(SourceStatus st, EventRecord rec)
    {
        string? text = null;
        try { text = rec.FormatDescription(); } catch (EventLogException) { }
        text ??= string.Join(" | ", rec.Properties.Select(p => p.Value?.ToString()));
        return new LogEvent
        {
            Utc = (rec.TimeCreated ?? DateTime.Now).ToUniversalTime(),
            Server = st.Server, Source = st.Source, Kind = LogKind.EventLog,
            Method = $"ID {rec.Id}",
            Target = $"{rec.ProviderName}: {text.ReplaceLineEndings(" ")}",
            Raw = text,
            EventLevel = rec.Level switch { 1 => Severity.Critical, 2 => Severity.High, 3 => Severity.Medium, _ => Severity.Info },
            Schema = EventSchema,
            Values = [rec.ProviderName ?? "", rec.Id.ToString(), rec.RecordId?.ToString() ?? ""],
        };
    }

    public void Dispose() => _cts.Cancel();
}
