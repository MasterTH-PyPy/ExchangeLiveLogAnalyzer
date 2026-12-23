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
    private readonly CheckBox _attacks = new() { Text = "⚠ Nur Angriffe", Appearance = Appearance.Button, AutoSize = true, MinimumSize = new Size(110, 27), TextAlign = ContentAlignment.MiddleCenter };
    private readonly ComboBox _attackSev = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 100, Margin = new Padding(3, 5, 3, 3) };
    private readonly ComboBox _attackCat = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 150, Margin = new Padding(3, 5, 3, 3) };
    private readonly CheckBox _exclOn = new() { Text = "Ausschlüsse anwenden", AutoSize = true, Margin = new Padding(18, 8, 3, 3) };
    private readonly Button _exclBtn;
    private ExcludeSet _excludes = new([]);
    private long _seenFindings;
    private DateTime _attackRefresh;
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
            Ui.Button("Dateien öffnen…", async (_, _) => await ImportAsync()), Ui.Button("CSV-Export…", (_, _) => ExportCsv()), Ui.Button("Leeren", (_, _) => { _all.Clear(); _all.TrimExcess(); _selected = null; Rebuild(); GC.Collect(); }));
        _attackSev.Items.AddRange(["Alle", "ab Mittel", "ab Hoch", "nur Kritisch"]); _attackSev.SelectedIndex = 0;
        _attackCat.Items.Add("Alle Arten"); _attackCat.Items.AddRange(DetectionEngine.Categories); _attackCat.SelectedIndex = 0;
        _attackSev.SelectedIndexChanged += (_, _) => AttackFilterChanged(_attackSev.SelectedIndex > 0);
        _attackCat.SelectedIndexChanged += (_, _) => AttackFilterChanged(_attackCat.SelectedIndex > 0);
        _attacks.CheckedChanged += (_, _) => { _attacks.BackColor = _attacks.Checked ? Color.FromArgb(255, 214, 214) : SystemColors.Control; Rebuild(); };
        _exclBtn = Ui.Button("Ausschlüsse…", (_, _) => EditExcludes());
        _exclOn.Checked = app.Config.ExcludesActive;
        _exclOn.CheckedChanged += (_, _) => { _app.Config.ExcludesActive = _exclOn.Checked; ApplyExcludes(true); };
        var bar2 = Ui.Bar(_attacks, Ui.Label("Schwere:"), _attackSev, Ui.Label("Art:"), _attackCat, _exclOn, _exclBtn);
        _tip.AutoPopDelay = 30000;
        _tip.SetToolTip(_search, "Begriffe werden UND-verknüpft, mit - davor ausgeschlossen:\n" +
            "ip:203.0.113   ip:10.0.0.0/8   user:mueller   status:5xx   status:>=400   src:smtp   server:exse   url:/ecp   ua:python\n" +
            "\"Text mit Leerzeichen\"   /regulärer.*ausdruck/   beliebige Logspalte, z. B. connector-id:Default");

        foreach (var (t, w) in new[] { ("Zeit", 140), ("Server", 90), ("Quelle", 140), ("IP", 150), ("Benutzer", 150), ("Methode", 80), ("Status", 60), ("ms", 60), ("Größe", 75), ("Angriff", 170), ("Ziel", 700) })
            _list.Columns.Add(t, LogicalToDeviceUnits(w));
        Ui.DoubleBuffer(_list);
        // Beim Verkleinern der Liste fragt Windows noch Zeilen mit altem Index ab, dafür gibt es eine Leerzeile.
        _list.RetrieveVirtualItem += (_, e) => e.Item = e.ItemIndex < _view.Count ? Item(_view[e.ItemIndex]) : new ListViewItem(new string[_list.Columns.Count].Select(_ => "").ToArray());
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
        menu.Items.Add("IP dauerhaft ausschließen", null, (_, _) => AddExclude(ExcludeField.IpSubnetz, e => e.ClientIp));
        menu.Items.Add("Subnetz dauerhaft ausschließen (/24 bzw. /64)", null, (_, _) => AddExclude(ExcludeField.IpSubnetz, e => e.ClientIp.Length == 0 ? "" : e.ClientIp + (e.ClientIp.Contains(':') ? "/64" : "/24")));
        menu.Items.Add("Ziel-URL dauerhaft ausschließen", null, (_, _) => AddExclude(ExcludeField.ZielUrl, e => e.Kind is LogKind.Iis or LogKind.HttpProxy or LogKind.HttpErr ? e.Target.Split('?')[0] + "*" : ""));
        menu.Items.Add("Benutzer dauerhaft ausschließen", null, (_, _) => AddExclude(ExcludeField.Benutzer, e => e.User));
        menu.Items.Add("Quelle dauerhaft ausschließen", null, (_, _) => AddExclude(ExcludeField.Quelle, e => e.Source));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Diese IP ist mein Reverse-Proxy/meine Firewall…", null, (_, _) => { if (_selected is { ClientIp.Length: > 0 } e) Ui.AskProxy(this, _app, e.ClientIp); });
        menu.Items.Add("IP auf Firewall sperren…", null, (_, _) => { if (_selected is { } e) _app.AskBlock(this, e.ClientIp, e.Attack.Length > 0 ? e.Attack : "manuell", e.IpVerified); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Rohzeile kopieren", null, (_, _) => { if (_selected is { Raw.Length: > 0 } e) Clipboard.SetText(e.Raw); });
        menu.Items.Add("IP kopieren", null, (_, _) => { if (_selected is { ClientIp.Length: > 0 } e) Clipboard.SetText(e.ClientIp); });
        _list.ContextMenuStrip = menu;

        _detail.Columns.Add("F", "Feld"); _detail.Columns.Add("V", "Wert");
        _detail.Columns[0].Width = LogicalToDeviceUnits(180); _detail.Columns[1].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        var bottom = new SplitContainer { Dock = DockStyle.Fill };
        bottom.Panel1.Controls.Add(_detail); bottom.Panel2.Controls.Add(_raw); Ui.Split(bottom, 0.6);
        var right = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        right.Panel1.Controls.Add(_list); right.Panel2.Controls.Add(bottom); Ui.Split(right, 0.7);
        var main = new SplitContainer { Dock = DockStyle.Fill };
        main.Panel1.Controls.Add(_tree); main.Panel2.Controls.Add(right); Ui.Split(main, 0.18);
        Controls.Add(main); Controls.Add(bar2); Controls.Add(bar); Controls.Add(_status);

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
        _app.ConfigChanged += OnConfigChanged;
        ApplyExcludes(false);
    }

    private void AttackFilterChanged(bool narrowed) { if (narrowed && !_attacks.Checked) _attacks.Checked = true; else if (_attacks.Checked) Rebuild(); }

    /// <summary>Aus dem Reiter „Angriffe“: alle Zeilen einer IP zeigen.</summary>
    public void ShowIp(string ip) { _attacks.Checked = false; _search.Text = "ip:" + ip; }

    private void ApplyExcludes(bool save)
    {
        _excludes = new ExcludeSet(_app.Config.Excludes);
        _exclBtn.Text = $"Ausschlüsse ({_excludes.Count})…";
        if (save) try { _app.SaveQuiet(); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); }
        Rebuild();
    }

    private void EditExcludes()
    {
        using var d = new ExcludeDialog(_app.Config.Excludes);
        if (d.ShowDialog(this) != DialogResult.OK) return;
        _app.Config.Excludes = d.Result;
        ApplyExcludes(true);
    }

    private void AddExclude(ExcludeField f, Func<LogEvent, string> value)
    {
        if (_selected is null || value(_selected) is not { Length: > 0 } v) return;
        if (_app.Config.Excludes.FirstOrDefault(x => x.Field == f && x.Value.Equals(v, StringComparison.OrdinalIgnoreCase)) is { } old) old.Enabled = true;
        else _app.Config.Excludes = [.. _app.Config.Excludes, new ExcludeRule { Field = f, Value = v, Note = $"aus Live-Log, {DateTime.Now:dd.MM.yyyy}" }];
        if (!_exclOn.Checked) _exclOn.Checked = true; else ApplyExcludes(true);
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
        if (e.RuleError is { } re) Ui.Error(this, re + "\n\nEs gelten die eingebauten Regeln.");
        BuildTree(e.Sources.Select(s => (s.Server, s.Source)));
        _timer.Start();
    }

    private void OnConfigChanged()
    {
        if (_engine is not null)
        {
            if (_engine.Signature == LiveEngine.SignatureOf(_app.Config)) _engine.Refresh(_app); else { Stop(); StartEngine(); }
        }
        var ips = _app.CreateResolver();
        foreach (var e in _all) ips.Reapply(e);
        Rebuild();
        if (_selected is not null) ShowDetail(_selected);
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
        // Schwellwertregeln markieren rückwirkend, die Zeilen müssen dann nachträglich erscheinen.
        if (!_pause.Checked && _app.Findings.Version != _seenFindings && (DateTime.UtcNow - _attackRefresh).TotalSeconds >= 1)
        {
            _seenFindings = _app.Findings.Version; _attackRefresh = DateTime.UtcNow;
            if (_attacks.Checked) Rebuild(); else _list.Invalidate();
        }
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

    private bool Visible_(LogEvent e) => (_hidden.Count == 0 || !_hidden.Contains(Key(e.Server, e.Source))) && AttackMatch(e)
        && !(_exclOn.Checked && _excludes.Hides(e)) && _filter.Match(e);

    private bool AttackMatch(LogEvent e) => !_attacks.Checked || (e.IsAttack
        && e.AttackLevel >= _attackSev.SelectedIndex switch { 1 => Severity.Medium, 2 => Severity.High, 3 => Severity.Critical, _ => Severity.Info }
        && (_attackCat.SelectedIndex <= 0 || e.AttackCategory.Contains((string)_attackCat.SelectedItem!, StringComparison.Ordinal)));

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
        var it = new ListViewItem([e.Local.ToString("dd.MM. HH:mm:ss.fff"), e.Server, e.Source, e.IsProxyCheck ? e.ClientIp + " (Proxy-Check)" : e.IpIsProxy ? e.ClientIp + " (Proxy)" : e.ClientIp, e.User, e.Method,
            e.Status > 0 ? e.Status.ToString() : "", e.DurationMs >= 0 ? e.DurationMs.ToString() : "",
            e.Bytes >= 0 ? TrafficStore.Format(e.Bytes) : "", e.Attack, Cut(e.Target)]);
        if (e.IsAttack)
        {
            it.BackColor = e.AttackLevel switch { Severity.Critical => Color.FromArgb(176, 32, 32), Severity.High => Color.FromArgb(240, 128, 110), Severity.Medium => Color.FromArgb(250, 190, 120), _ => Color.FromArgb(250, 224, 170) };
            it.ForeColor = e.AttackLevel == Severity.Critical ? Color.White : Color.Black;
            return it;
        }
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
            Row("Client-IP", e.ClientIp + (e.IsProxyCheck ? "  – Verfügbarkeitsprüfung des Proxys, kein Client" : e.IpIsProxy ? "  – nur der Proxy, X-Forwarded-For fehlt im Log" : e.IpVerified ? "" : "  – laut Log, nicht verifiziert"));
        if (e.IsAttack) Row("Angriff", $"{Ui.Name(e.AttackLevel)}: {e.Attack}");
        if (e.Bytes >= 0) Row("Größe", $"eingehend {(e.BytesIn < 0 ? "?" : TrafficStore.Format(e.BytesIn))}, ausgehend {(e.BytesOut < 0 ? "?" : TrafficStore.Format(e.BytesOut))}");
        if (e.Schema is { } s)
            {
            var v = e.Values;
            for (int i = 0; i < s.Names.Length && i < v.Length; i++) Row(s.Names[i], v[i]);
        }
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
                var det = _app.CreateDetector(false, out _);
                var pool = new StringPool();
                foreach (var f in files.Order(StringComparer.OrdinalIgnoreCase))
                {
                    var kind = LogFileReader.Detect(f);
                    foreach (var e in LogFileReader.Read(f, new LogParser(kind, "Import", Path.GetFileName(f), false, ips), null, null))
                    {
                        cts.Token.ThrowIfCancellationRequested();
                        det.Process(e); _app.Traffic.Add(e); e.Compact(pool);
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
        // Nur die jüngsten Zeilen ansehen, damit der Hinweis nach der Umstellung wieder verschwindet.
        bool hidden = false;
        for (int i = _all.Count - 1, n = 0; i >= 0 && n < 500; i--) { var e = _all[i]; if (e.Kind != LogKind.Iis) continue; n++; if (e.IpIsProxy && !e.IsProxyCheck) { hidden = true; break; } }
        int err = _engine?.Sources.Count(s => s.Error.Length > 0) ?? 0;
        _status.Text = $"  {_view.Count:N0} von {_all.Count:N0} Einträgen" + (_engine is null ? "  |  gestoppt" : $"  |  {_rate:N1}/s  |  {_engine.Sources.Count} Quellen")
            + (err > 0 ? $"  |  {err} Quellen mit Fehler (rot, Details per Mauszeiger)" : "") + $"  |  {Environment.WorkingSet >> 20:N0} MB RAM" + (hidden ? "  |  Echte Client-IP fehlt: X-Forwarded-For am Proxy und im IIS aktivieren" : "") + (_pause.Checked ? "  |  PAUSE" : "") + (_filter.Error is { } f ? "  |  " + f : "");
    }
}
