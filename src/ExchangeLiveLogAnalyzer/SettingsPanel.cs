using System.ComponentModel;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class SettingsPanel : UserControl
{
    private readonly AppState _app;
    private readonly BindingList<ExchangeServer> _servers;
    private readonly BindingList<SourceTemplate> _sources;
    private readonly DataGridView _sg = Ui.Grid(false), _qg = Ui.Grid(false);
    private readonly TextBox _dc = new() { Width = 180, PlaceholderText = "leer = eigene Domäne", Margin = new Padding(3, 6, 3, 3) };
    private readonly TextBox _user = new() { Width = 150, PlaceholderText = "leer = angemeldet", Margin = new Padding(3, 6, 3, 3) };
    private readonly TextBox _pw = new() { Width = 120, UseSystemPasswordChar = true, Margin = new Padding(3, 6, 3, 3) };
    private readonly TextBox _proxies = new() { Width = 300, PlaceholderText = "z. B. 10.0.0.1, 10.0.0.2", Margin = new Padding(3, 6, 3, 3) };
    private readonly TextBox _xff = new() { Width = 130, Margin = new Padding(3, 6, 3, 3) };
    private readonly NumericUpDown _poll = Num(250, 60000, 250), _back = Num(0, 65536, 64), _max = Num(1000, 2000000, 10000), _months = Num(1, 36, 1);

    private static NumericUpDown Num(int min, int max, int step) => new() { Minimum = min, Maximum = max, Increment = step, Width = 85, Margin = new Padding(3, 6, 3, 3) };

    public SettingsPanel(AppState app)
    {
        _app = app;
        var c = app.Config;
        _servers = new BindingList<ExchangeServer>([.. c.Servers]);
        _sources = new BindingList<SourceTemplate>([.. c.Sources]);

        Ui.Col(_sg, nameof(ExchangeServer.Enabled), "Aktiv", 50, check: true);
        Ui.Col(_sg, nameof(ExchangeServer.Name), "Name", 110);
        Ui.Col(_sg, nameof(ExchangeServer.Fqdn), "FQDN oder IP", 200);
        Ui.Col(_sg, nameof(ExchangeServer.InstallPath), "Exchange-Pfad", 260, fill: true);
        Ui.Col(_sg, nameof(ExchangeServer.IisLogPath), "IIS-Logpfad", 190);
        Ui.Col(_sg, nameof(ExchangeServer.Dag), "DAG", 100);
        Ui.Col(_sg, nameof(ExchangeServer.Site), "Standort", 100);
        Ui.Col(_sg, nameof(ExchangeServer.AdVersion), "Version laut AD", 170);
        Ui.Col(_sg, nameof(ExchangeServer.Origin), "Herkunft", 70);
        foreach (var n in (string[])[nameof(ExchangeServer.AdVersion), nameof(ExchangeServer.Origin)]) _sg.Columns[n]!.ReadOnly = true;
        _sg.DataSource = _servers;

        Ui.Col(_qg, nameof(SourceTemplate.Enabled), "Aktiv", 50, check: true);
        Ui.Col(_qg, nameof(SourceTemplate.Name), "Quelle", 210);
        _qg.Columns.Add(new DataGridViewComboBoxColumn { DataPropertyName = nameof(SourceTemplate.Kind), Name = "Kind", HeaderText = "Typ", Width = 130, DataSource = Enum.GetValues<LogKind>(), ValueType = typeof(LogKind) });
        Ui.Col(_qg, nameof(SourceTemplate.Path), "Pfad ({Install}, {IisLogs}, {Server}) bzw. Ereigniskanal", 400, fill: true);
        Ui.Col(_qg, nameof(SourceTemplate.Pattern), "Dateimuster / XPath", 170);
        Ui.Col(_qg, nameof(SourceTemplate.Recursive), "Unterordner", 80, check: true);
        Ui.Col(_qg, nameof(SourceTemplate.Backend), "Backend", 60, check: true);
        _qg.DataSource = _sources;
        // Haken sofort übernehmen, nicht erst beim Verlassen der Zelle.
        foreach (var g in (DataGridView[])[_sg, _qg])
        {
            g.CurrentCellDirtyStateChanged += (_, _) => { if (g.CurrentCell is DataGridViewCheckBoxCell) g.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            g.DataError += (_, e) => e.ThrowException = false;
        }

        _dc.Text = c.AdServer; _user.Text = c.AdUser; _pw.Text = AppState.Unprotect(c.AdPasswordEnc);
        _proxies.Text = string.Join(", ", c.TrustedProxies); _xff.Text = c.ForwardedForField;
        Set(_poll, c.PollMs); Set(_back, c.BackfillKb); Set(_max, c.MaxEvents); Set(_months, c.CveMonths);

        Action reload = () => _proxies.Text = string.Join(", ", _app.Config.TrustedProxies);
        _app.ConfigChanged += reload; Disposed += (_, _) => _app.ConfigChanged -= reload;

        var bar1 = Ui.Bar(Ui.Button("Aus AD auslesen", async (_, _) => await FromAdAsync()), Ui.Label("DC/Domäne:"), _dc, Ui.Label("Benutzer:"), _user, Ui.Label("Kennwort:"), _pw,
            Ui.Button("Server von Hand hinzufügen", (_, _) => { _servers.Add(new ExchangeServer { Name = "Neuer Server" }); Edit(_sg, 1); }),
            Ui.Button("Entfernen", (_, _) => Remove(_sg, _servers)), Ui.Button("Zugriff testen", async (_, _) => await TestAsync()));
        var bar2 = Ui.Bar(Ui.Button("Quelle hinzufügen", (_, _) => { _sources.Add(new SourceTemplate { Id = Guid.NewGuid().ToString("N"), Name = "Eigene Quelle", Kind = LogKind.Other }); Edit(_qg, 1); }),
            Ui.Button("Entfernen", (_, _) => Remove(_qg, _sources)),
            Ui.Label("Reverse-Proxys (IP/CIDR):"), _proxies, Ui.Label("XFF-Feld:"), _xff);
        var bar3 = Ui.Bar(Ui.Label("Abfrage alle (ms):"), _poll, Ui.Label("Beim Start zurücklesen (KB je Datei):"), _back, Ui.Label("Max. Einträge:"), _max, Ui.Label("CVE-Monate online:"), _months,
            Ui.Button("Speichern && anwenden", (_, _) => SaveAll()));

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        split.Panel1.Controls.Add(_sg); split.Panel1.Controls.Add(bar1);
        split.Panel2.Controls.Add(_qg); split.Panel2.Controls.Add(bar2);
        Ui.Split(split, 0.42);
        bar3.Dock = DockStyle.Bottom;
        Controls.Add(split); Controls.Add(bar3);
    }

    private static void Set(NumericUpDown n, int v) => n.Value = Math.Clamp(v, n.Minimum, n.Maximum);

    private static void Edit(DataGridView g, int col)
    {
        g.CurrentCell = g.Rows[^1].Cells[col];
        g.BeginEdit(true);
    }

    private static void Remove<T>(DataGridView g, BindingList<T> list)
    {
        if (g.CurrentRow?.Index is { } i && i < list.Count) { g.CancelEdit(); list.RemoveAt(i); }
    }

    private bool SaveAll()
    {
        _sg.EndEdit(); _qg.EndEdit();
        var proxies = _proxies.Text.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (new IpList(proxies).Invalid is { Count: > 0 } bad) { Ui.Error(this, "Ungültige Proxy-Adresse: " + string.Join(", ", bad)); return false; }
        var c = _app.Config;
        // Listen als Ganzes austauschen: Hintergrundthreads lesen sie gleichzeitig.
        c.Servers = [.. _servers]; c.Sources = [.. _sources];
        c.TrustedProxies = proxies;
        c.ForwardedForField = _xff.Text.Trim();
        c.AdServer = _dc.Text.Trim(); c.AdUser = _user.Text.Trim(); c.AdPasswordEnc = AppState.Protect(_pw.Text);
        c.PollMs = (int)_poll.Value; c.BackfillKb = (int)_back.Value; c.MaxEvents = (int)_max.Value; c.CveMonths = (int)_months.Value;
        try { _app.Save(); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); return false; }
    }

    private async Task FromAdAsync()
    {
        var (dc, u, p) = (_dc.Text.Trim(), _user.Text.Trim(), _pw.Text);
        Enabled = false; UseWaitCursor = true;
        try
        {
            var found = await Task.Run(() => AdDiscovery.Find(dc, u, p));
            if (IsDisposed) return;
            int added = 0;
            foreach (var f in found)
            {
                var old = _servers.FirstOrDefault(s => s.Name.Equals(f.Name, StringComparison.OrdinalIgnoreCase) || (f.Fqdn.Length > 0 && s.Fqdn.Equals(f.Fqdn, StringComparison.OrdinalIgnoreCase)));
                if (old is null) { _servers.Add(f); added++; continue; }
                // Eigene Pfade und den Aktiv-Haken behalten, nur AD-Angaben auffrischen.
                old.AdVersion = f.AdVersion; old.Dag = f.Dag; old.Site = f.Site;
                if (old.Fqdn.Length == 0) old.Fqdn = f.Fqdn;
            }
            _servers.ResetBindings();
            if (SaveAll()) MessageBox.Show(this, $"{found.Count} Exchange-Server gefunden, {added} neu übernommen.", "AD");
        }
        catch (Exception ex) { Ui.Error(this, "AD-Abfrage fehlgeschlagen: " + ex.Message); }
        finally { if (!IsDisposed) { Enabled = true; UseWaitCursor = false; } }
    }

    private async Task TestAsync()
    {
        _sg.EndEdit(); _qg.EndEdit();
        var jobs = (from s in _servers where s.Enabled && s.Host.Length > 0
                    from q in _sources where q.Enabled && q.Kind != LogKind.EventLog
                    select (s, q, Path: AppConfig.Resolve(q.Path, s, AppState.IsLocal(s)))).ToList();
        if (jobs.Count == 0) { Ui.Error(this, "Keine aktiven Server."); return; }
        Enabled = false; UseWaitCursor = true;
        try
        {
            var res = await Task.WhenAll(jobs.Select(j => Task.Run(() =>
            {
                try { return $"OK      {j.s.Name}: {j.q.Name} {(Directory.EnumerateFileSystemEntries(j.Path).Any() ? "" : " (leer)")}"; }
                catch (Exception ex) { return $"FEHLER  {j.s.Name}: {j.q.Name}\r\n        {ex.Message}"; }
            })));
            if (IsDisposed) return;
            using var f = new Form { Text = "Zugriffstest", Size = new Size(900, 500), StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false };
            f.Controls.Add(new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font("Consolas", 9), Text = string.Join("\r\n", res) });
            f.ShowDialog(this);
        }
        finally { if (!IsDisposed) { Enabled = true; UseWaitCursor = false; } }
    }
}
