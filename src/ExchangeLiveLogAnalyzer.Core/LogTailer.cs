using System.Text;

namespace ExchangeLiveLogAnalyzer.Core;

/// <summary>
/// Liest ein Logverzeichnis fortlaufend mit. Bewusst Polling statt FileSystemWatcher:
/// Exchange/IIS halten die Dateien offen, über SMB kommen Änderungsereignisse nicht zuverlässig an.
/// </summary>
public sealed class LogTailer(string directory, string pattern, bool recursive, int backfillBytes, Func<LogParser> parserFactory)
{
    private const int MaxChunk = 4 << 20, ActivePerDir = 3;
    private sealed class State { public long Offset; public required LogParser Parser; }

    private readonly Dictionary<string, State> _files = new(StringComparer.OrdinalIgnoreCase);
    private List<string> _active = [];
    private DateTime _nextScan = DateTime.MinValue;
    private bool _first = true;

    public string Directory { get; } = directory;
    public string? LastError { get; private set; }
    public DateTime LastOkUtc { get; private set; }

    /// <summary>Holt alle neuen Zeilen. Fehler (Server neu gestartet, Share weg) werden gemerkt und beim nächsten Lauf erneut versucht.</summary>
    public List<LogEvent> Poll()
    {
        var res = new List<LogEvent>();
        try
        {
            if (DateTime.UtcNow >= _nextScan) Scan();
            LastError = null;
            foreach (var f in _active)
            {
                try { ReadNew(f, res); }
                catch (FileNotFoundException) { _files.Remove(f); _nextScan = DateTime.MinValue; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { LastError = ex.Message; }
            }
            if (LastError is null) LastOkUtc = DateTime.UtcNow;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { LastError = ex.Message; }
        return res;
    }

    private void Scan()
    {
        var opt = new EnumerationOptions { RecurseSubdirectories = recursive, IgnoreInaccessible = recursive, MatchCasing = MatchCasing.CaseInsensitive };
        var info = new DirectoryInfo(Directory);
        if (!info.Exists) throw new DirectoryNotFoundException($"Nicht erreichbar oder nicht vorhanden: {Directory}");
        var act = new List<string>();
        foreach (var g in info.EnumerateFiles(pattern, opt).GroupBy(f => f.DirectoryName))
            foreach (var f in g.OrderByDescending(f => f.CreationTimeUtc > f.LastWriteTimeUtc ? f.CreationTimeUtc : f.LastWriteTimeUtc).ThenByDescending(f => f.Name).Take(ActivePerDir))
            {
                act.Add(f.FullName);
                if (_files.ContainsKey(f.FullName)) continue;
                var st = new State { Parser = parserFactory() };
                st.Parser.File = f.FullName;
                // Beim Start nur das Ende lesen, später auftauchende Dateien (Rotation) komplett.
                if (_first) st.Offset = -1;
                _files[f.FullName] = st;
            }
        foreach (var old in _files.Keys.Except(act, StringComparer.OrdinalIgnoreCase).ToList()) _files.Remove(old);
        _active = act;
        _first = false;
        _nextScan = DateTime.UtcNow.AddSeconds(10);
    }

    private void ReadNew(string file, List<LogEvent> res)
    {
        var st = _files[file];
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
        long len = fs.Length;
        bool partial = false;
        if (st.Offset < 0)
        {
            ReadHeader(fs, st.Parser);
            st.Offset = Math.Max(0, len - backfillBytes);
            partial = st.Offset > 0;
        }
        if (len < st.Offset) { st.Offset = 0; }   // Datei wurde gekürzt/neu angelegt
        if (len == st.Offset) return;

        fs.Position = st.Offset;
        var buf = new byte[(int)Math.Min(MaxChunk, len - st.Offset)];
        int n = fs.ReadAtLeast(buf, buf.Length, false);
        int end = Array.LastIndexOf(buf, (byte)'\n', n - 1);
        if (end < 0)
        {
            if (n == MaxChunk) st.Offset += n;     // Zeile > 4 MB: überspringen statt hängen bleiben
            return;                                 // unvollständige Zeile: beim nächsten Mal
        }
        st.Offset += end + 1;
        int start = 0;
        if (partial) start = Array.IndexOf(buf, (byte)'\n', 0, end + 1) + 1;
        foreach (var line in Encoding.UTF8.GetString(buf, start, end + 1 - start).Split('\n'))
            if (st.Parser.Parse(line) is { } ev) res.Add(ev);
    }

    private static void ReadHeader(FileStream fs, LogParser p)
    {
        fs.Position = 0;
        var buf = new byte[Math.Min(65536, fs.Length)];
        int n = fs.ReadAtLeast(buf, buf.Length, false);
        foreach (var line in Encoding.UTF8.GetString(buf, 0, n).Split('\n').Take(12)) p.Parse(line);
    }
}

public static class LogFileReader
{
    /// <summary>Erkennt den Logtyp anhand von Kopfzeile, Name und Pfad (für Import/Offline-Analyse).</summary>
    public static LogKind Detect(string file)
    {
        var name = Path.GetFileName(file);
        if (name.StartsWith("httperr", StringComparison.OrdinalIgnoreCase)) return LogKind.HttpErr;
        if (name.StartsWith("MSGTRK", StringComparison.OrdinalIgnoreCase)) return LogKind.MessageTracking;
        using var r = Open(file);
        for (int i = 0; i < 12 && r.ReadLine() is { } l; i++)
        {
            if (l.Contains("cs-uri-stem")) return LogKind.Iis;
            if (l.Contains("s-queuename")) return LogKind.HttpErr;
            if (l.Contains("remote-endpoint")) return l.Contains("SmtpSend") || file.Contains("SmtpSend", StringComparison.OrdinalIgnoreCase) || name.StartsWith("SEND", StringComparison.OrdinalIgnoreCase) ? LogKind.SmtpSend : LogKind.SmtpReceive;
            if (l.Contains("message-subject")) return LogKind.MessageTracking;
            if (l.Contains("AnchorMailbox") && l.Contains("ClientIpAddress")) return LogKind.HttpProxy;
        }
        return file.Contains(@"\ECP\", StringComparison.OrdinalIgnoreCase) || name.StartsWith("ECPServer", StringComparison.OrdinalIgnoreCase) ? LogKind.EcpServer : LogKind.Other;
    }

    private static StreamReader Open(string f) => new(new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20), Encoding.UTF8);

    public static IEnumerable<LogEvent> Read(string file, LogParser parser, DateTime? fromUtc, DateTime? toUtc)
    {
        parser.File = file;
        using var r = Open(file);
        while (r.ReadLine() is { } line)
            if (parser.Parse(line) is { } ev && (fromUtc is null || ev.Utc >= fromUtc) && (toUtc is null || ev.Utc <= toUtc))
                yield return ev;
    }
}
