using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class FirewallPanel : UserControl
{
    private readonly AppState _app;
    private readonly DataGridView _t = Ui.Grid(true), _b = Ui.Grid(true);
    private readonly CheckBox _auto = new() { Text = "Angreifer automatisch sperren", AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
    private readonly CheckBox _dry = new() { Text = "Probelauf (nichts senden)", AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
    private readonly ComboBox _sev = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 95, Margin = new Padding(3, 5, 3, 3) };
    private readonly NumericUpDown _hours = new() { Minimum = 1, Maximum = 8760, Width = 65, Margin = new Padding(3, 6, 3, 3) }, _max = new() { Minimum = 1, Maximum = 1000, Width = 60, Margin = new Padding(3, 6, 3, 3) };
    private readonly TextBox _white = new() { Width = 330, PlaceholderText = "z. B. 198.51.100.0/24, 203.0.113.5", Margin = new Padding(3, 6, 3, 3) };
    private readonly TextBox _ip = new() { Width = 140, PlaceholderText = "IP-Adresse", Margin = new Padding(3, 6, 3, 3) };

    public FirewallPanel(AppState app)
    {
        _app = app;
        _sev.Items.AddRange(["Mittel", "Hoch", "Kritisch"]);
        LoadSettings();
        // Die Whitelist kann auch im Reiter „Angriffe“ wachsen, sie darf hier nicht mit altem Stand überschrieben werden.
        _app.ConfigChanged += LoadSettings;

        foreach (var (h, w) in new[] { ("Aktiv", 50), ("Name", 150), ("Typ", 100), ("Adresse", 230), ("Alias / Gruppe", 150), ("Interface / Zone", 110) }) _t.Columns[_t.Columns.Add(h, h)].Width = LogicalToDeviceUnits(w);
        _t.Columns[_t.Columns.Add("Status", "Status")].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        _t.CellDoubleClick += (_, e) => { if (e.RowIndex >= 0) Edit(Selected); };
        foreach (var (h, w) in new[] { ("IP", 150), ("Grund", 240), ("Art", 90), ("Seit", 125), ("Bis", 125) }) _b.Columns[_b.Columns.Add(h, h)].Width = LogicalToDeviceUnits(w);
        _b.Columns[_b.Columns.Add("Status", "Status je Firewall")].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        var set = Ui.Bar(_auto, _dry, Ui.Label("ab Schwere:"), _sev, Ui.Label("Dauer (h):"), _hours, Ui.Label("Max. je Stunde:"), _max, Ui.Label("Whitelist:"), _white, Ui.Button("Speichern", (_, _) => SaveSettings()));
        var bar1 = Ui.Bar(Ui.Button("Firewall hinzufügen…", (_, _) => Edit(null)), Ui.Button("Bearbeiten…", (_, _) => Edit(Selected)), Ui.Button("Entfernen", (_, _) => Remove()),
            Ui.Button("Verbindung testen", async (_, _) => await RunAsync(false)), Ui.Button("Alias und Regel einrichten…", async (_, _) => await RunAsync(true)));
        var bar2 = Ui.Bar(_ip, Ui.Button("Sperren…", (_, _) => { if (IpUtil.TryNormalize(_ip.Text, out var ip)) { if (_app.AskBlock(this, ip, "manuell", true)) _ip.Clear(); } else Ui.Error(this, "Keine gültige IP-Adresse."); }),
            Ui.Button("Markierte freigeben", (_, _) => { if (_b.CurrentRow?.Tag is string ip) _app.Blocks.Unblock(ip); }), Ui.Button("Jetzt abgleichen", (_, _) => _app.Blocks.SyncNow()));
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        split.Panel1.Controls.Add(_t); split.Panel1.Controls.Add(bar1); split.Panel2.Controls.Add(_b); split.Panel2.Controls.Add(bar2); Ui.Split(split, 0.38);
        Controls.Add(split); Controls.Add(set);

        Action changed = () => { if (IsHandleCreated && !IsDisposed) BeginInvoke(FillBlocks); };
        _app.Blocks.Changed += changed;
        Disposed += (_, _) => { _app.Blocks.Changed -= changed; _app.ConfigChanged -= LoadSettings; };
        // Vor dem ersten Öffnen des Reiters gibt es noch kein Fensterhandle, Änderungen werden hier nachgeholt.
        VisibleChanged += (_, _) => { if (Visible) FillBlocks(); };
        FillTargets(); FillBlocks();
    }

    private FirewallTarget? Selected => _t.CurrentRow?.Tag as FirewallTarget;

    private void LoadSettings()
    {
        var b = _app.Config.Block;
        _auto.Checked = b.AutoBlock; _dry.Checked = b.DryRun; _sev.SelectedIndex = Math.Clamp((int)b.MinSeverity - 2, 0, 2);
        _hours.Value = Math.Clamp(b.DurationHours, 1, 8760); _max.Value = Math.Clamp(b.MaxAutoPerHour, 1, 1000);
        _white.Text = string.Join(", ", _app.Config.Whitelist);
    }

    private void SaveSettings()
    {
        var w = _white.Text.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (new IpList(w).Invalid is { Count: > 0 } bad) { Ui.Error(this, "Ungültig in der Whitelist: " + string.Join(", ", bad)); return; }
        var b = _app.Config.Block;
        if (_auto.Checked && !_dry.Checked && (!b.AutoBlock || b.DryRun))
        {
            if (!_app.Config.Firewalls.Any(f => f.Enabled)) { Ui.Error(this, "Keine aktive Firewall eingerichtet."); return; }
            if (MessageBox.Show(this, "Ab jetzt werden erkannte Angreifer-IPs ohne Rückfrage auf den Firewalls gesperrt.\n\nEmpfehlung: vorher eigene feste IPs (Außenstellen, VPN, Dienstleister) in die Whitelist eintragen und den Probelauf beobachten.\n\nScharf schalten?",
                "Automatische Sperre", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        }
        b.AutoBlock = _auto.Checked; b.DryRun = _dry.Checked; b.MinSeverity = (Severity)(_sev.SelectedIndex + 2); b.DurationHours = (int)_hours.Value; b.MaxAutoPerHour = (int)_max.Value;
        _app.Config.Whitelist = w;
        try { _app.Save(); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Ui.Error(this, ex.Message); }
        _app.Blocks.SyncNow();
    }

    private void FillTargets()
    {
        _t.Rows.Clear();
        foreach (var f in _app.Config.Firewalls) _t.Rows[_t.Rows.Add(f.Enabled ? "ja" : "nein", f.Name, f.Type.ToString(), f.Url, f.Alias, f.Interface, "")].Tag = f;
    }

    private void FillBlocks()
    {
        var sel = _b.CurrentRow?.Tag as string;
        _b.Rows.Clear();
        foreach (var e in _app.Blocks.Snapshot())
        {
            var st = e.DryRun ? "Probelauf, nicht gesendet" : e.Targets.Count == 0 ? "wartet auf Abgleich" : string.Join("   ", e.Targets.Select(t => $"{t.Key}: {t.Value}"));
            int i = _b.Rows.Add(e.Ip, e.Reason, e.Auto ? "automatisch" : "manuell", e.FromUtc.ToLocalTime().ToString("dd.MM.yy HH:mm"), e.UntilUtc?.ToLocalTime().ToString("dd.MM.yy HH:mm") ?? "unbegrenzt", (e.Removing ? "wird freigegeben   " : "") + st);
            _b.Rows[i].Tag = e.Ip;
            if (!e.DryRun) _b.Rows[i].Cells[5].Style.BackColor = e.Targets.Count == 0 ? SystemColors.Window : e.Targets.Values.All(v => v == "ok") ? Color.FromArgb(218, 242, 218) : Color.FromArgb(255, 214, 214);
            if (e.Ip == sel) _b.CurrentCell = _b.Rows[i].Cells[0];
        }
    }

    private void Edit(FirewallTarget? f)
    {
        using var d = new FirewallDialog(f, _app.Config.Firewalls.Where(x => x != f).Select(x => x.Name));
        if (d.ShowDialog(this) != DialogResult.OK) return;
        _app.Config.Firewalls = f is null ? [.. _app.Config.Firewalls, d.Result] : [.. _app.Config.Firewalls.Select(x => x == f ? d.Result : x)];
        _app.Save(); FillTargets();     // Die Firewall-IP gilt ab jetzt auch als Proxy
    }

    private void Remove()
    {
        if (Selected is not { } f || MessageBox.Show(this, $"„{f.Name}“ aus dem Tool entfernen?\n\nAlias, Regel und bereits gesetzte Sperren bleiben auf der Firewall bestehen.", "Entfernen", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        _app.Config.Firewalls = [.. _app.Config.Firewalls.Where(x => x != f)];
        _app.SaveQuiet(); FillTargets();
    }

    private async Task RunAsync(bool setup)
    {
        if (Selected is not { } f || _t.CurrentRow is not { } row) { Ui.Error(this, "Bitte zuerst eine Firewall hinzufügen und auswählen."); return; }
        if (setup && MessageBox.Show(this, $"Auf „{f.Name}“ werden angelegt, falls noch nicht vorhanden:\n\n• {(f.Type == FirewallType.SophosXG ? "IP-Hostgruppe" : "Alias")} „{f.Alias}“\n• Block-Regel auf „{f.Interface}“ für alle Quellen aus dieser Liste\n\nDie Regel wird sofort aktiv, die Liste ist zunächst leer. Fortfahren?",
            "Einrichten", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        void Show(string s, Color c) { if (!IsDisposed && row.DataGridView is not null) { row.Cells[6].Value = s; row.Cells[6].Style.BackColor = c; } }
        Show("…", SystemColors.Window);
        for (int attempt = 0; attempt < 2; attempt++)
            try
            {
                using var fw = Firewalls.Create(f, AppState.Unprotect(f.SecretEnc));
                Show(setup ? await fw.SetupAsync(CancellationToken.None) : await fw.TestAsync(CancellationToken.None), Color.FromArgb(218, 242, 218));
                if (setup) _app.Blocks.SyncNow();
                return;
            }
            catch (CertificateException ex) when (attempt == 0)
            {
                var hex = string.Join(":", ex.Sha256.Chunk(2).Select(c => new string(c)));
                if (MessageBox.Show(this, $"Das Zertifikat der Firewall ist nicht öffentlich vertrauenswürdig.\n\n{ex.Subject}\nSHA-256:\n{hex}\n\n{(f.CertSha256.Length > 0 ? "ACHTUNG: Es weicht vom bisher hinterlegten Zertifikat ab!\n\n" : "")}Bitte mit dem Zertifikat auf der Firewall vergleichen. Diesem Zertifikat künftig vertrauen?",
                    "Zertifikat prüfen", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) { Show(ex.Message, Color.FromArgb(255, 214, 214)); return; }
                f.CertSha256 = ex.Sha256; _app.SaveQuiet();
            }
            catch (Exception ex) { Show(ex.Message, Color.FromArgb(255, 214, 214)); return; }
    }
}

internal sealed class FirewallDialog : Form
{
    private readonly FirewallTarget? _old;
    private readonly string[] _names;
    private readonly CheckBox _on = new() { Text = "Aktiv", AutoSize = true, Checked = true };
    private readonly ComboBox _type = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly TextBox _name = T(), _url = T(), _user = T(), _secret = T(), _alias = T(), _if = T();
    private readonly Label _lu = L(), _ls = L(), _li = L(), _hint = new() { AutoSize = true, MaximumSize = new Size(520, 0), Margin = new Padding(3, 8, 3, 8) };
    public FirewallTarget Result { get; private set; } = new();

    private static TextBox T() => new() { Dock = DockStyle.Fill };
    private static Label L(string t = "") => new() { Text = t, AutoSize = true, Anchor = AnchorStyles.Left };

    public FirewallDialog(FirewallTarget? f, IEnumerable<string> usedNames)
    {
        _old = f; _names = [.. usedNames];
        Text = f is null ? "Firewall hinzufügen" : "Firewall bearbeiten"; FormBorderStyle = FormBorderStyle.FixedDialog; StartPosition = FormStartPosition.CenterParent; MaximizeBox = MinimizeBox = ShowInTaskbar = false;
        ClientSize = new Size(560, 430);
        _type.Items.AddRange(["OPNsense", "pfSense", "Sophos XG / XGS"]);
        _secret.UseSystemPasswordChar = true;
        var g = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(10) };
        g.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150)); g.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        int r = 0;
        void Row(Label l, Control c) { g.RowStyles.Add(new RowStyle(SizeType.AutoSize)); g.Controls.Add(l, 0, r); g.Controls.Add(c, 1, r++); }
        Row(L("Typ:"), _type); Row(L("Name:"), _name); Row(L("Adresse:"), _url); Row(_lu, _user); Row(_ls, _secret); Row(L("Alias / Gruppe:"), _alias); Row(_li, _if); Row(L(), _on);
        g.RowStyles.Add(new RowStyle(SizeType.AutoSize)); g.Controls.Add(_hint, 0, r); g.SetColumnSpan(_hint, 2);
        var ok = Ui.Button("OK", (_, _) => Accept());
        var cancel = new Button { Text = "Abbrechen", AutoSize = true, DialogResult = DialogResult.Cancel, Padding = new Padding(6, 2, 6, 2) };
        var bar = Ui.Bar(cancel, ok); bar.Dock = DockStyle.Bottom; bar.FlowDirection = FlowDirection.RightToLeft;
        Controls.Add(g); Controls.Add(bar); AcceptButton = ok; CancelButton = cancel;

        var s = f ?? new FirewallTarget();
        _name.Text = s.Name; _url.Text = s.Url; _user.Text = s.User; _alias.Text = s.Alias; _if.Text = s.Interface; _on.Checked = s.Enabled;
        if (s.SecretEnc.Length > 0) _secret.PlaceholderText = "unverändert";
        _type.SelectedIndexChanged += (_, _) => TypeChanged();
        _type.SelectedIndex = (int)s.Type;
    }

    private void TypeChanged()
    {
        var t = (FirewallType)_type.SelectedIndex;
        (_lu.Text, _ls.Text, _li.Text, _url.PlaceholderText, _hint.Text) = t switch
        {
            FirewallType.OPNsense => ("API-Key:", "API-Secret:", "Interface:", "https://10.0.0.1", "System → Zugang → Benutzer: eigenen API-Benutzer mit Schlüssel anlegen, Rechte „Firewall: Alias“ und „Firewall: Automatisierung/Regeln“.\nCluster: beide Knoten einzeln mit ihrer eigenen Adresse eintragen, nicht die virtuelle IP."),
            FirewallType.PfSense => ("(nicht nötig)", "API-Key:", "Interface:", "https://10.0.0.1", "Benötigt das Paket pfSense-pkg-RESTAPI (v2.1 oder neuer) von pfrest.org. API-Key unter System → REST API → Keys."),
            _ => ("Benutzer:", "Kennwort:", "Zone:", "https://10.0.0.1:4444", "API unter „Backup & Firmware → API“ aktivieren und die IP dieses Rechners dort erlauben. Eigenen Administrator verwenden. Zurzeit nur IPv4."),
        };
        _user.Enabled = t != FirewallType.PfSense;
    }

    private void Accept()
    {
        var t = new FirewallTarget
        {
            Enabled = _on.Checked, Type = (FirewallType)_type.SelectedIndex, Name = _name.Text.Trim(), Url = _url.Text.Trim(), User = _user.Text.Trim(), Alias = _alias.Text.Trim(), Interface = _if.Text.Trim(),
            SecretEnc = _secret.Text.Length > 0 ? AppState.Protect(_secret.Text) : _old?.SecretEnc ?? "",
            CertSha256 = _old is not null && _old.Url == _url.Text.Trim() ? _old.CertSha256 : "",
        };
        if (t.Name.Length == 0 || _names.Contains(t.Name)) { Ui.Error(this, "Bitte einen eindeutigen Namen angeben."); return; }
        if (t.Interface.Length == 0) { Ui.Error(this, "Interface bzw. Zone fehlt."); return; }
        try { using var _ = Firewalls.Create(t, AppState.Unprotect(t.SecretEnc)); }
        catch (FirewallException ex) { Ui.Error(this, ex.Message); return; }
        Result = t; DialogResult = DialogResult.OK;
    }
}
