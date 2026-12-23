using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class LivePanel : UserControl
{
    private readonly AppState _app;
    private readonly List<LogEvent> _all = [];
    private List<LogEvent> _view = [];
    private readonly HashSet<string> _hidden = [];
    private EventFilter _filter = EventFilter.Parse("");
    private LiveEngine? _engine;
    private LogEvent? _selected;
    private bool _syncing;
    private CancellationTokenSource? _import;

    private readonly Button _start;
    private readonly CheckBox _pause = new() { Text = "Pause", Appearance = Appearance.Button, AutoSize = true, MinimumSize = new Size(75, 27), TextAlign = ContentAlignment.MiddleCenter };
    private readonly CheckBox _scroll = new() { Text = "Mitlaufen", Checked = true, AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
    private readonly TextBox _search = new() { Width = 420, Margin = new Padding(3, 6, 3, 3) };
    private readonly Label _status = new() { Dock = DockStyle.Bottom, AutoSize = false, Height = 22, TextAlign = ContentAlignment.MiddleLeft };
    private readonly TreeView _tree = new() { Dock = DockStyle.Fill, CheckBoxes = true, ShowNodeToolTips = true, HideSelection = false };
    private readonly ListView _list = new() { Dock = DockStyle.Fill, View = View.Details, VirtualMode = true, FullRowSelect = true, HideSelection = false, MultiSelect = false };
    private readonly DataGridView _detail = Ui.Grid(true);
    private readonly TextBox _raw = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 250 };
    private readonly System.Windows.Forms.Timer _filterDelay = new() { Interval = 300 };
    private readonly ToolTip _tip = new();
    private DateTime _rateAt = DateTime.UtcNow;
    private long _rateCount;
    private double _rate;

    public LivePanel(AppState app)
    {
        _app = app;
        _start = Ui.Button("▶ Start", (_, _) => Toggle());
        var bar = Ui.Bar(_start, _pause, _scroll, Ui.Label("Filter:"), _search,
            Ui.Button("Dateien öffnen…", async (_, _) => await ImportAsync()), Ui.Button("CSV-Export…", (_, _) => ExportCsv()), Ui.Button("Leeren", (_, _) => { _all.Clear(); Rebuild(); }));
        _tip.AutoPopDelay = 30000;
        _tip.SetToolTip(_search, "Begriffe werden UND-verknüpft, mit - davor ausgeschlossen:\n" +
            "ip:203.0.113   user:mueller   status:5xx   status:>=400   src:smtp   server:exse   url:/ecp   ua:python\n" +
            "\"Text mit Leerzeichen\"   /regulärer.*ausdruck/   beliebige Logspalte, z. B. connector-id:Default");

        foreach (var (t, w) in new[] { ("Zeit", 140), ("Server", 90), ("Quelle", 140), ("IP", 120), ("Benutzer", 150), ("Methode", 80), ("Status", 60), ("ms", 60), ("Ziel", 700) })
            _list.Columns.Add(t, w);
        Ui.DoubleBuffer(_list);
        _list.RetrieveVirtualItem += (_, e) => e.Item = Item(_view[e.ItemIndex]);
        _list.SelectedIndexChanged += (_, _) =>
        {
            if (_syncing || _list.SelectedIndices.Count == 0) return;
            int i = _list.SelectedIndices[0];
            if (i < _view.Count) ShowDetail(_view[i]);
            if (i < _view.Count - 1) _scroll.Checked = false;   // wer nachliest, will nicht weggescrollt werden
        };
        var menu = new ContextMenuStrip();
        menu.Items.Add("Nach dieser IP filtern", null, (_, _) => AddFilter(e => e.ClientIp.Length > 0 ? "ip:" + e.ClientIp : ""));
        menu.Items.Add("Nach diesem Benutzer filtern", null, (_, _) => AddFilter(e => e.User.Length > 0 ? $"user:\"{e.User}\"" : ""));
        menu.Items.Add("Diese Quelle ausschließen", null, (_, _) => AddFilter(e => $"-src:\"{e.Source}\""));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Rohzeile kopieren", null, (_, _) => { if (_selected is { Raw.Length: > 0 } e) Clipboard.SetText(e.Raw); });
        menu.Items.Add("IP kopieren", null, (_, _) => { if (_selected is { ClientIp.Length: > 0 } e) Clipboard.SetText(e.ClientIp); });
        _list.ContextMenuStrip = menu;

        _detail.Columns.Add("F", "Feld"); _detail.Columns.Add("V", "Wert");
        _detail.Columns[0].Width = 180; _detail.Columns[1].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        var bottom = new SplitContainer { Dock = DockStyle.Fill };
        bottom.Panel1.Controls.Add(_detail); bottom.Panel2.Controls.Add(_raw); Ui.Split(bottom, 0.6);
        var right = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        right.Panel1.Controls.Add(_list); right.Panel2.Controls.Add(bottom); Ui.Split(right, 0.7);
        var main = new SplitContainer { Dock = DockStyle.Fill };
        main.Panel1.Controls.Add(_tree); main.Panel2.Controls.Add(right); Ui.Split(main, 0.18);
        Controls.Add(main); Controls.Add(bar); Controls.Add(_status);

        _search.TextChanged += (_, _) => { _filterDelay.Stop(); _filterDelay.Start(); };
        _filterDelay.Tick += (_, _) =>
        {
            _filterDelay.Stop();
            _filter = EventFilter.Parse(_search.Text);
            _search.BackColor = _filter.Error is null ? SystemColors.Window : Color.MistyRose;
            Rebuild();
        };
        _pause.CheckedChanged += (_, _) => { if (!_pause.Checked) Rebuild(); };
        _scroll.CheckedChanged += (_, _) => { if (_scroll.Checked) ToEnd(); };
        _tree.AfterCheck += (_, e) => TreeCheck(e);
        _timer.Tick += (_, _) => Tick();
        _app.ConfigChanged += () => { if (_engine is not null) { Stop(); StartEngine(); } };
        UpdateStatus();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _timer.Dispose(); _filterDelay.Dispose(); _engine?.Dispose(); _import?.Cancel(); _tip.Dispose(); }
        base.Dispose(disposing);
    }

    private void Toggle() { if (_engine is null) StartEngine(); else Stop(); }

    private void StartEngine()
    {
        var e = new LiveEngine(_app);
        if (e.Sources.Count == 0) { e.Dispose(); Ui.Error(this, "Keine aktiven Server oder Quellen. Bitte im Reiter „Server & Quellen“ anlegen oder aus dem AD lesen."); return; }
        _engine = e;
        _start.Text = "■ Stopp";
        BuildTree(e.Sources.Select(s => (s.Server, s.Source)));
        _timer.Start();
    }

    private void Stop()
    {
        Drain();
        _engine?.Dispose(); _engine = null;
        _timer.Stop(); _start.Text = "▶ Start";
        UpdateStatus();
    }

    private static string Key(string server, string source) => server + "\n" + source;

    private void BuildTree(IEnumerable<(string Server, string Source)> items)
    {
        _syncing = true;
        _tree.BeginUpdate(); _tree.Nodes.Clear();
        foreach (var g in items.Distinct().GroupBy(i => i.Server))
        {
            var n = _tree.Nodes.Add(g.Key);
            foreach (var (_, src) in g) { var c = n.Nodes.Add(src); c.Name = Key(g.Key, src); c.Checked = !_hidden.Contains(c.Name); }
            n.Checked = n.Nodes.Cast<TreeNode>().Any(c => c.Checked);
            n.Expand();
        }
        _tree.EndUpdate();
        _syncing = false;
    }

    private void TreeCheck(TreeViewEventArgs e)
    {
        if (_syncing || e.Node is null) return;
        _syncing = true;
        foreach (TreeNode c in e.Node.Nodes) c.Checked = e.Node.Checked;
        _syncing = false;
        _hidden.Clear();
        foreach (TreeNode n in _tree.Nodes) foreach (TreeNode c in n.Nodes) if (!c.Checked) _hidden.Add(c.Name);
        Rebuild();
    }

    private void Tick()
    {
        Drain();
        if (_engine is null) return;
        if ((DateTime.UtcNow - _rateAt).TotalSeconds >= 2)
        {
            _rate = _rateCount / (DateTime.UtcNow - _rateAt).TotalSeconds; _rateCount = 0; _rateAt = DateTime.UtcNow;
            foreach (var s in _engine.Sources)
                if (_tree.Nodes.Find(Key(s.Server, s.Source), true) is [var n, ..])
                {
                    var t = $"{s.Source} ({Interlocked.Read(ref s.Events):N0})";
                    if (n.Text != t) n.Text = t;
                    var col = s.Error.Length > 0 ? Color.Firebrick : s.Connected ? SystemColors.WindowText : SystemColors.GrayText;
                    if (n.ForeColor != col) n.ForeColor = col;
                    n.ToolTipText = s.Error;
                }
        }
        UpdateStatus();
    }

    private void Drain()
    {
        if (_engine is null) return;
        var batch = new List<LogEvent>();
        while (batch.Count < 20_000 && _engine.Queue.TryDequeue(out var e)) batch.Add(e);
        Add(batch);
    }

    private bool Visible_(LogEvent e) => (_hidden.Count == 0 || !_hidden.Contains(Key(e.Server, e.Source))) && _filter.Match(e);

    private void Add(List<LogEvent> batch)
    {
        if (batch.Count == 0) return;
        _rateCount += batch.Count;
        batch.Sort((a, b) => a.Utc.CompareTo(b.Utc));
        Merge(_all, batch);
        int max = Math.Max(1000, _app.Config.MaxEvents);
        bool trimmed = _all.Count > max;
        if (trimmed) _all.RemoveRange(0, _all.Count - max * 8 / 10);
        if (_pause.Checked) return;
        if (trimmed) { Rebuild(); return; }
        var vis = batch.Where(Visible_).ToList();
        if (vis.Count == 0) return;
        bool appended = Merge(_view, vis);
        RefreshList(!appended);
    }

    /// <summary>Sortiert nach Zeit einfügen: IIS schreibt gepuffert, Quellen kommen also zeitversetzt an.</summary>
    private static bool Merge(List<LogEvent> target, List<LogEvent> batch)
    {
        int i = target.Count;
        while (i > 0 && target[i - 1].Utc > batch[0].Utc) i--;
        if (i == target.Count) { target.AddRange(batch); return true; }
        var tail = target.GetRange(i, target.Count - i);
        target.RemoveRange(i, tail.Count);
        target.AddRange(tail.Concat(batch).OrderBy(e => e.Utc));
        return false;
    }

    private void Rebuild()
    {
        _view = _all.Where(Visible_).ToList();
        RefreshList(true);
        UpdateStatus();
    }

    private void RefreshList(bool reselect)
    {
        _syncing = true;
        try
        {
            if (reselect) _list.SelectedIndices.Clear();
            _list.VirtualListSize = _view.Count;
            if (reselect && _selected is not null && _view.IndexOf(_selected) is >= 0 and var i) _list.SelectedIndices.Add(i);
            if (_scroll.Checked) ToEnd();
            _list.Invalidate();
        }
        finally { _syncing = false; }
    }

    private void ToEnd() { if (_view.Count > 0 && _list.VirtualListSize == _view.Count) _list.EnsureVisible(_view.Count - 1); }

    private static ListViewItem Item(LogEvent e)
    {
        static string Cut(string s) => s.Length > 400 ? s[..400] : s;   // ListView zeigt ohnehin nur ~260 Zeichen
        var it = new ListViewItem([e.Local.ToString("dd.MM. HH:mm:ss.fff"), e.Server, e.Source, e.IpIsProxy ? e.ClientIp + " (Proxy)" : e.ClientIp, e.User, e.Method,
            e.Status > 0 ? e.Status.ToString() : "", e.DurationMs >= 0 ? e.DurationMs.ToString() : "", Cut(e.Target)]);
        it.BackColor = e.Level switch
        {
            Severity.Critical => Color.FromArgb(255, 170, 170),
            Severity.High => Color.FromArgb(255, 214, 214),
            Severity.Medium => Color.FromArgb(255, 235, 205),
            Severity.Low => Color.FromArgb(255, 250, 220),
            _ => SystemColors.Window,
        };
        it.ForeColor = Color.Black;
        return it;
    }

    private void ShowDetail(LogEvent e)
    {
        _selected = e;
        _detail.Rows.Clear();
        void Row(string f, string v) { if (v.Length > 0) _detail.Rows.Add(f, v); }
        Row("Zeit (lokal)", e.Local.ToString("dd.MM.yyyy HH:mm:ss.fff"));
        Row("Server / Quelle", $"{e.Server} / {e.Source}");
        if (e.ClientIp.Length > 0)
            Row("Client-IP", e.ClientIp + (e.IpIsProxy ? "  – nur der Proxy, X-Forwarded-For fehlt im Log" : e.IpVerified ? "" : "  – laut Log, nicht verifiziert"));
        if (e.Schema is { } s)
            for (int i = 0; i < s.Names.Length && i < e.Values.Length; i++) Row(s.Names[i], e.Values[i]);
        Row("Datei", e.File);
        _raw.Text = e.Raw;
    }

    private void AddFilter(Func<LogEvent, string> f)
    {
        if (_selected is null || f(_selected) is not { Length: > 0 } t) return;
        _search.Text = (_search.Text.Trim() + " " + t).Trim();
    }

    private async Task ImportAsync()
    {
        using var d = new OpenFileDialog { Multiselect = true, Filter = "Logdateien (*.log)|*.log|Alle Dateien|*.*", Title = "Exchange-/IIS-Logs öffnen" };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        _import?.Cancel();
        var cts = _import = new CancellationTokenSource();
        var ips = _app.CreateResolver();
        int max = _app.Config.MaxEvents;
        var files = d.FileNames;
        _status.Text = "Lese Dateien …";
        try
        {
            var (evs, skipped) = await Task.Run(() =>
            {
                var q = new Queue<LogEvent>(); long skip = 0;
                foreach (var f in files)
                {
                    var kind = LogFileReader.Detect(f);
                    foreach (var e in LogFileReader.Read(f, new LogParser(kind, "Import", Path.GetFileName(f), false, ips), null, null))
                    {
                        cts.Token.ThrowIfCancellationRequested();
                        q.Enqueue(e);
                        if (q.Count > max) { q.Dequeue(); skip++; }
                    }
                }
                return (q.ToList(), skip);
            }, cts.Token);
            if (IsDisposed) return;
            if (evs.Count == 0) { Ui.Error(this, "Keine lesbaren Logzeilen gefunden. Fehlt die #Fields-Kopfzeile?"); return; }
            Add(evs);
            if (_engine is null) BuildTree(_all.Select(e => (e.Server, e.Source)));
            if (skipped > 0) MessageBox.Show(this, $"Es werden die letzten {max:N0} Einträge angezeigt, {skipped:N0} ältere wurden ausgelassen.\nDas Limit lässt sich unter „Server & Quellen“ erhöhen.", "Import");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); }
        finally { if (!IsDisposed) UpdateStatus(); }
    }

    private void ExportCsv()
    {
        using var d = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = $"exchange-logs_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        try { Export.Csv(d.FileName, _view); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); }
    }

    private void UpdateStatus()
    {
        int err = _engine?.Sources.Count(s => s.Error.Length > 0) ?? 0;
        _status.Text = $"  {_view.Count:N0} von {_all.Count:N0} Einträgen" + (_engine is null ? "  |  gestoppt" : $"  |  {_rate:N1}/s  |  {_engine.Sources.Count} Quellen")
            + (err > 0 ? $"  |  {err} Quellen mit Fehler (rot, Details per Mauszeiger)" : "") + (_pause.Checked ? "  |  PAUSE" : "") + (_filter.Error is { } f ? "  |  " + f : "");
    }
}
