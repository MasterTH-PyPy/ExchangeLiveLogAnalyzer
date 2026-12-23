using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class CvePanel : UserControl
{
    private sealed record Row(string Server, ServerAssessment? A, ProbeResult P);

    private readonly AppState _app;
    private CveDatabase _db = CveDatabase.Load(AppState.CvePath);
    private readonly List<Row> _rows = [];
    private readonly DataGridView _servers = Ui.Grid(true), _cves = Ui.Grid(true);
    private readonly CheckBox _fixed = new() { Text = "auch behobene zeigen", AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
    private readonly TextBox _manual = new() { Width = 130, PlaceholderText = "15.2.2956.6", Margin = new Padding(3, 6, 3, 3) };
    private readonly Label _state = new() { AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
    private readonly FlowLayoutPanel _bar;

    public CvePanel(AppState app)
    {
        _app = app;
        _bar = Ui.Bar(Ui.Button("Server prüfen", async (_, _) => await CheckAsync()), Ui.Button("CVE-Daten online aktualisieren", async (_, _) => await UpdateAsync()),
            Ui.Button("CSV-Export…", (_, _) => ExportCsv()),
            Ui.Button("Mitigation-Befehl kopieren", (_, _) => { Clipboard.SetText("Get-ExchangeServer | Format-List Name,MitigationsEnabled,MitigationsApplied,MitigationsBlocked"); _state.Text = "Befehl kopiert, in der Exchange Management Shell ausführen"; }),
            Ui.Label("Build von Hand:"), _manual, Ui.Button("Prüfen", (_, _) => Manual()), _fixed, _state);

        foreach (var (n, h, w) in new[] { ("s", "Server", 120), ("b", "Build", 110), ("o", "Ermittelt über", 150), ("p", "Produkt", 140), ("i", "Update-Stand", 100), ("l", "Neuester Build", 190), ("m", "OWA-Mitigation M2", 130) })
            _servers.Columns[_servers.Columns.Add(n, h)].Width = LogicalToDeviceUnits(w);
        _servers.Columns[_servers.Columns.Add("z", "Ergebnis")].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        foreach (var (n, h, w) in new[] { ("c", "CVE", 130), ("t", "Status", 160), ("v", "CVSS", 55), ("k", "Ausgenutzt (KEV)", 110), ("a", "Art", 230), ("d", "Datum", 85), ("f", "Behoben ab", 240) })
            _cves.Columns[_cves.Columns.Add(n, h)].Width = LogicalToDeviceUnits(w);
        _cves.Columns[_cves.Columns.Add("n", "Hinweis")].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        _servers.SelectionChanged += (_, _) => ShowCves();
        _fixed.CheckedChanged += (_, _) => ShowCves();
        _cves.CellDoubleClick += (_, e) => { if (e.RowIndex >= 0 && _cves.Rows[e.RowIndex].Tag is CveEntry c) Ui.Open(c.Url); };
        _manual.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; Manual(); } };

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        split.Panel1.Controls.Add(_servers); split.Panel2.Controls.Add(_cves); Ui.Split(split, 0.3);
        Controls.Add(split); Controls.Add(_bar);
        ShowState();
    }

    private void ShowState(string extra = "") => _state.Text = $"CVE-Daten: Stand {_db.AsOf}, {_db.Cves.Count} CVEs" + (extra.Length > 0 ? "  |  " + extra : "");

    private async Task CheckAsync()
    {
        var servers = _app.Config.Servers.Where(s => s.Enabled && s.Host.Length > 0).ToList();
        if (servers.Count == 0) { Ui.Error(this, "Keine aktiven Server. Bitte im Reiter „Server & Quellen“ anlegen oder aus dem AD lesen."); return; }
        _bar.Enabled = false; ShowState("prüfe Server …");
        try
        {
            var res = await Task.WhenAll(servers.Select(s => Task.Run(() => BuildProbe.Probe(s))));
            if (IsDisposed) return;
            _rows.Clear();
            for (int i = 0; i < res.Length; i++) _rows.Add(new Row(servers[i].Name.Length > 0 ? servers[i].Name : servers[i].Host, res[i].Build is { } b ? _db.Assess(b) : null, res[i]));
            Fill();
        }
        finally { if (!IsDisposed) { _bar.Enabled = true; ShowState(); } }
    }

    private void Manual()
    {
        if (!CveDatabase.TryParseBuild(_manual.Text, out var v)) { Ui.Error(this, "Bitte im Format 15.2.2956.6 eingeben."); return; }
        _rows.RemoveAll(r => r.Server == "(manuell)");
        _rows.Add(new Row("(manuell)", _db.Assess(v), new ProbeResult(v, "Eingabe", "", "–")));
        Fill();
        _servers.Rows[^1].Selected = true; _servers.CurrentCell = _servers.Rows[^1].Cells[0];
    }

    private void Fill()
    {
        _servers.Rows.Clear();
        foreach (var r in _rows)
        {
            var a = r.A;
            var latest = a?.Latest is { } l ? $"{a.Branch!.Branch}.{l.Rev} ({l.Name})" : "";
            int i = _servers.Rows.Add(r.Server, a?.Build?.ToString() ?? "?", r.P.Origin, a?.Branch?.Product ?? (a is null ? "" : "unbekanntes CU"), a?.Installed?.Name ?? "", latest, r.P.Mitigation,
                a?.Summary ?? "Build nicht ermittelbar: " + r.P.Error);
            var row = _servers.Rows[i];
            row.Tag = r;
            bool open = a is null || a.Branch is null || a.Cves.Any(c => c.State is CveState.Offen or CveState.KeinFix);
            row.DefaultCellStyle.BackColor = a is null ? Color.LightGray : open ? Color.FromArgb(255, 214, 214) : r.P.Mitigation == "Regel gefunden" ? Color.FromArgb(218, 242, 218) : Color.FromArgb(255, 235, 205);
        }
        ShowCves();
    }

    private void ShowCves()
    {
        _cves.Rows.Clear();
        if (_servers.CurrentRow?.Tag is not Row { A: { } a } r) return;
        foreach (var c in a.Cves.Where(c => _fixed.Checked || c.State != CveState.Behoben).OrderBy(c => c.State == CveState.Behoben))
        {
            var (text, col) = c.State switch
            {
                CveState.Behoben => ("behoben", Color.FromArgb(218, 242, 218)),
                CveState.NurMitigation when r.P.Mitigation == "Regel gefunden" => ("Mitigation aktiv", Color.FromArgb(255, 250, 220)),
                CveState.NurMitigation => ("Mitigation " + r.P.Mitigation, Color.FromArgb(255, 214, 214)),
                CveState.KeinFix => ("offen, kein Fix", Color.FromArgb(255, 214, 214)),
                _ => ("offen", Color.FromArgb(255, 214, 214)),
            };
            int i = _cves.Rows.Add(c.Cve.Id, text, c.Cve.Cvss?.ToString("0.0") ?? "", c.Cve.Kev ? "JA" : "", c.Cve.Type, c.Cve.Date.ToString("dd.MM.yyyy"), c.FixHint, c.Cve.Note);
            _cves.Rows[i].Tag = c.Cve;
            _cves.Rows[i].Cells[1].Style.BackColor = col;
            if (c.Cve.Kev && c.State != CveState.Behoben) _cves.Rows[i].Cells[3].Style.BackColor = Color.FromArgb(255, 170, 170);
        }
    }

    private async Task UpdateAsync()
    {
        _bar.Enabled = false;
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("ExchangeLiveLogAnalyzer/0.1");
            // In eine frische Kopie laden, damit ein Abbruch die laufende Anzeige nicht halb verändert.
            var db = CveDatabase.Load(AppState.CvePath);
            var msg = await new CveUpdater(http).UpdateAsync(db, Math.Clamp(_app.Config.CveMonths, 1, 36), DateTime.UtcNow, new Progress<string>(s => { if (!IsDisposed) ShowState(s); }), CancellationToken.None);
            if (IsDisposed) return;
            db.Save(AppState.CvePath);
            _db = db;
            for (int i = 0; i < _rows.Count; i++) if (_rows[i].P.Build is { } b) _rows[i] = _rows[i] with { A = _db.Assess(b) };
            Fill();
            MessageBox.Show(this, msg, "CVE-Aktualisierung", MessageBoxButtons.OK, msg.Contains("Fehler:") ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or HttpRequestException) { Ui.Error(this, ex.Message); }
        finally { if (!IsDisposed) { _bar.Enabled = true; ShowState(); } }
    }

    private void ExportCsv()
    {
        if (_rows.All(r => r.A is null)) { Ui.Error(this, "Bitte zuerst prüfen."); return; }
        using var d = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = $"exchange-cves_{DateTime.Now:yyyyMMdd}.csv" };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        try { Export.Cves(d.FileName, _rows.Where(r => r.A is not null).Select(r => (r.Server, r.A!))); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); }
    }
}
