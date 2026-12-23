namespace ExchangeLiveLogAnalyzer;

internal sealed class MainForm : Form
{
    private readonly AppState _app = new();

    public MainForm()
    {
        SuspendLayout();
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = $"Exchange Live Log Analyzer {Application.ProductVersion.Split('+')[0]}";
        using (var s = typeof(MainForm).Assembly.GetManifestResourceStream("app.ico")) if (s is not null) Icon = new Icon(s);
        ClientSize = new Size(1400, 850);
        MinimumSize = new Size(900, 550);
        StartPosition = FormStartPosition.CenterScreen;

        var tabs = new TabControl { Dock = DockStyle.Fill };
        void Tab(string t, Control c) { var p = new TabPage(t) { UseVisualStyleBackColor = false, BackColor = SystemColors.Control }; c.Dock = DockStyle.Fill; p.Controls.Add(c); tabs.TabPages.Add(p); }
        var live = new LivePanel(_app);
        var attacks = new AttackPanel(_app);
        Tab("Live-Logs", live);
        Tab("Angriffe", attacks);
        Tab("Firewall", new FirewallPanel(_app));
        Tab("Traffic", new TrafficPanel(_app));
        Tab("CVE-Check", new CvePanel(_app));
        Tab("Server && Quellen", new SettingsPanel(_app));
        Controls.Add(tabs);
        ResumeLayout();
        attacks.OpenCountChanged += n => tabs.TabPages[1].Text = n > 0 ? $"Angriffe ({n})" : "Angriffe";
        attacks.ShowInLog += ip => { live.ShowIp(ip); tabs.SelectedIndex = 0; };

        FormClosed += (_, _) => _app.Blocks.Dispose();
        Shown += (_, _) =>
        {
            if (_app.LoadError is { } e) Ui.Error(this, "Konfiguration nicht lesbar, es gelten Standardwerte. Kopie: config.json.defekt\n\n" + e);
            if (_app.Config.Servers.Count == 0) tabs.SelectedIndex = tabs.TabCount - 1;
        };
    }
}
