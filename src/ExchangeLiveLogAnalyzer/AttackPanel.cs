using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class AttackPanel : UserControl
{
    private readonly AppState _app;
    private readonly DataGridView _g = Ui.Grid(true);
    private readonly TextBox _info = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window };
    private readonly CheckBox _done = new() { Text = "auch erledigte zeigen", AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    private List<Finding> _rows = [];
    private Finding? _sel;
    private long _seen = -1;
    private int _open = -1;
    private bool _busy;
    public event Action<int>? OpenCountChanged;
    public event Action<string>? ShowInLog;

    public AttackPanel(AppState app)
    {
        _app = app;
        var bar = Ui.Bar(Ui.Button("IP sperren…", (_, _) => { if (_sel is { } f && _app.AskBlock(this, f.ClientIp, f.Title, f.IpVerified)) _g.Invalidate(); }),
            Ui.Button("IP in Whitelist…", (_, _) => Whitelist()),
            Ui.Button("Ist mein Proxy…", (_, _) => { if (_sel is { ClientIp.Length: > 0 } f) { Ui.AskProxy(this, _app, f.ClientIp); Reload(); } }), Ui.Button("Im Live-Log zeigen", (_, _) => { if (_sel is { ClientIp.Length: > 0 } f) ShowInLog?.Invoke(f.ClientIp); }),
            Ui.Button("Erledigt", (_, _) => { if (_sel is { } f) { f.Acknowledged = !f.Acknowledged; Reload(); } }), Ui.Button("CSV-Export…", (_, _) => ExportCsv()),
            Ui.Button("Eigene Regeln…", (_, _) => EditRules()), Ui.Button("Liste leeren", (_, _) => { _app.Findings.Clear(); Reload(); }), _done);
        _g.VirtualMode = true;
        foreach (var (h, w) in new[] { ("Schwere", 70), ("Angriff", 210), ("Art", 110), ("IP", 130), ("Benutzer", 150), ("Server", 110), ("Anzahl", 65), ("Zuerst", 120), ("Zuletzt", 120), ("Sperre", 110) })
            _g.Columns[_g.Columns.Add(h, h)].Width = LogicalToDeviceUnits(w);
        _g.Columns[_g.Columns.Add("Detail", "Detail")].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        _g.CellValueNeeded += (_, e) => { if (e.RowIndex < _rows.Count) e.Value = Cell(_rows[e.RowIndex], e.ColumnIndex); };
        _g.CellFormatting += (_, e) =>
        {
            if (e.RowIndex >= _rows.Count || e.ColumnIndex != 0 || e.CellStyle is null) return;
            var s = _rows[e.RowIndex].Severity;
            e.CellStyle.BackColor = s switch { Severity.Critical => Color.FromArgb(176, 32, 32), Severity.High => Color.FromArgb(240, 128, 110), Severity.Medium => Color.FromArgb(250, 190, 120), _ => Color.FromArgb(250, 224, 170) };
            e.CellStyle.ForeColor = s == Severity.Critical ? Color.White : Color.Black;
        };
        _g.SelectionChanged += (_, _) => { if (!_busy && _g.CurrentRow?.Index is { } i && i < _rows.Count) { _sel = _rows[i]; ShowInfo(); } };
        _done.CheckedChanged += (_, _) => Reload();

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        split.Panel1.Controls.Add(_g); split.Panel2.Controls.Add(_info); Ui.Split(split, 0.68);
        Controls.Add(split); Controls.Add(bar);
        _timer.Tick += (_, _) => { if (_app.Findings.Version != _seen) Reload(); };
        _timer.Start();
        Action changed = () => { if (IsHandleCreated && !IsDisposed) BeginInvoke(_g.Invalidate); };
        _app.Blocks.Changed += changed;
        Disposed += (_, _) => { _app.Blocks.Changed -= changed; _timer.Dispose(); };
    }

    private string Cell(Finding f, int c) => c switch
    {
        0 => Ui.Name(f.Severity), 1 => (f.Acknowledged ? "✓ " : "") + f.Title, 2 => f.Category, 3 => f.ClientIp.Length > 0 ? f.ClientIp : f.Category is "Admin-Aktion" ? "" : "unbekannt", 4 => f.User, 5 => f.Server, 6 => f.Count.ToString("N0"),
        7 => f.FirstUtc.ToLocalTime().ToString("dd.MM. HH:mm:ss"), 8 => f.LastUtc.ToLocalTime().ToString("dd.MM. HH:mm:ss"),
        9 => f.ClientIp.Length > 0 && _app.Blocks.IsBlocked(f.ClientIp) ? (_app.Config.Block.DryRun ? "Probelauf" : "gesperrt") : "", _ => f.Detail,
    };

    private void Reload()
    {
        _seen = _app.Findings.Version;
        var all = _app.Findings.Snapshot();
        _rows = [.. all.Where(f => _done.Checked || !f.Acknowledged)];
        _busy = true;
        try
        {
            _g.RowCount = _rows.Count;
            int i = _sel is null ? -1 : _rows.IndexOf(_sel);
            if (i >= 0) _g.CurrentCell = _g.Rows[i].Cells[0]; else if (_rows.Count > 0) { _sel = _rows[0]; _g.CurrentCell = _g.Rows[0].Cells[0]; } else _sel = null;
            _g.Invalidate();
        }
        finally { _busy = false; }
        ShowInfo();
        int open = all.Count(f => !f.Acknowledged && f.Severity >= Severity.Medium);
        if (open != _open) OpenCountChanged?.Invoke(_open = open);
    }

    private void ShowInfo()
    {
        if (_sel is not { } f) { _info.Text = "Noch keine Auffälligkeiten. Geprüft wird beim Live-Mitlesen und beim Öffnen von Logdateien."; return; }
        var t = $"{f.Title} ({Ui.Name(f.Severity)})\r\n{f.Description}\r\n\r\nWas tun: {f.Recommendation}\r\n"
            + (f.ClientIp.Length > 0 && !f.IpVerified ? "Hinweis: IP stammt aus dem Log und ist nicht verifiziert, sie wird deshalb nie automatisch gesperrt.\r\n" : "")
            + $"\r\nLetzte Zeilen:\r\n" + string.Join("\r\n", _app.Findings.SamplesOf(f).AsEnumerable().Reverse().Select(e => $"{e.Local:dd.MM. HH:mm:ss}  {e.Server}  {e.Source}  {(e.Raw.Length > 1000 ? e.Raw[..1000] : e.Raw)}"));
        if (_info.Text != t) _info.Text = t;
    }

    private void Whitelist()
    {
        if (_sel is not { ClientIp.Length: > 0 } f) return;
        if (MessageBox.Show(this, $"{f.ClientIp} in die Whitelist aufnehmen?\n\nDie IP wird dann weder geprüft noch gesperrt. Eine bestehende Sperre wird aufgehoben.", "Whitelist", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        _app.Config.Whitelist = [.. _app.Config.Whitelist, f.ClientIp];
        _app.Blocks.Unblock(f.ClientIp);
        f.Acknowledged = true;
        _app.Save();
        Reload();
    }

    private void EditRules()
    {
        if (!File.Exists(AppState.RulesPath))
            File.WriteAllText(AppState.RulesPath, """
                // Eigene Regeln. Gleiche "id" wie eine eingebaute Regel ersetzt diese, "enabled": false schaltet sie ab.
                // Bedingungen (reguläre Ausdrücke): url, notUrl, userAgent, urlOrAgent, raw, field + fieldRegex; dazu method, externalOnly, anonymousOnly
                // severity/successSeverity: Low, Medium, High, Critical   kinds: Iis, HttpProxy, HttpErr, EcpServer, SmtpReceive, SmtpSend, MessageTracking, EventLog
                // Eingebaute Regeln: src/ExchangeLiveLogAnalyzer.Core/Data/rules.json. Änderungen gelten ab dem nächsten Start des Mitlesens.
                [
                  // { "id": "script-ua", "enabled": false },
                  // { "id": "mein-test", "title": "Eigene Regel", "category": "Exploit", "severity": "High", "kinds": ["Iis"], "url": "^/geheim", "autoBlock": true }
                ]
                """);
        System.Diagnostics.Process.Start("notepad.exe", [AppState.RulesPath]);
    }

    private void ExportCsv()
    {
        using var d = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = $"exchange-angriffe_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        try { Export.Findings(d.FileName, _rows); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); }
    }
}
