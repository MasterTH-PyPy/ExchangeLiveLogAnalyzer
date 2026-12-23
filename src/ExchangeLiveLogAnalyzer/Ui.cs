using System.Diagnostics;
using System.Reflection;

namespace ExchangeLiveLogAnalyzer;

internal static class Ui
{
    public static Button Button(string text, EventHandler click)
    {
        var b = new Button { Text = text, AutoSize = true, Padding = new Padding(6, 2, 6, 2), Margin = new Padding(3) };
        b.Click += click;
        return b;
    }

    public static string Name(Core.Severity s) => s switch { Core.Severity.Critical => "Kritisch", Core.Severity.High => "Hoch", Core.Severity.Medium => "Mittel", Core.Severity.Low => "Niedrig", _ => "Info" };

    public static Label Label(string text) => new() { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(6, 8, 0, 3) };

    public static FlowLayoutPanel Bar(params Control[] c)
    {
        var p = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(3) };
        foreach (var x in c)
        {
            // Ohne Top/Bottom-Anker zentriert das FlowLayoutPanel vertikal in der Zeile, unabhängig von Schrift und Skalierung.
            x.Anchor = AnchorStyles.Left;
            x.Margin = new Padding(x.Margin.Left, 3, x.Margin.Right, 3);
        }
        p.Controls.AddRange(c);
        return p;
    }

    public static DataGridView Grid(bool readOnly)
    {
        var g = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = readOnly, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
            AutoGenerateColumns = false, BackgroundColor = SystemColors.Window, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize, AllowUserToResizeRows = false, MultiSelect = false,
        };
        DoubleBuffer(g);
        return g;
    }

    public static void Col(DataGridView g, string prop, string head, int width, bool fill = false, bool check = false)
    {
        DataGridViewColumn c = check ? new DataGridViewCheckBoxColumn() : new DataGridViewTextBoxColumn();
        c.DataPropertyName = c.Name = prop; c.HeaderText = head; c.Width = g.LogicalToDeviceUnits(width);
        if (fill) { c.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill; c.MinimumWidth = g.LogicalToDeviceUnits(width); }
        g.Columns.Add(c);
    }

    public static void DoubleBuffer(Control c) =>
        typeof(Control).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(c, true);

    public static void AskProxy(IWin32Window o, AppState app, string ip)
    {
        if (MessageBox.Show(o, $"{ip} als eigenen Reverse-Proxy bzw. eigene Firewall eintragen?\n\nFunde zu dieser IP werden verworfen, sie gilt nie mehr als Angreifer. Steht X-Forwarded-For im IIS-Log, zeigt das Tool ab dann die echte IP dahinter.\n\nNur eigene Geräte eintragen: Deren X-Forwarded-For wird vertraut.",
            "Reverse-Proxy", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) == DialogResult.OK) app.AddProxy(ip);
    }

    public static void Open(string url) => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    public static void Error(IWin32Window o, string t) => MessageBox.Show(o, t, "Fehler", MessageBoxButtons.OK, MessageBoxIcon.Warning);

    /// <summary>Hält den Trenner im gewünschten Verhältnis, bis der Benutzer ihn selbst verschiebt.</summary>
    public static void Split(SplitContainer s, double part)
    {
        bool moved = false;
        s.FixedPanel = FixedPanel.None;
        s.SplitterMoving += (_, _) => moved = true;
        s.SizeChanged += (_, _) =>
        {
            int full = s.Orientation == Orientation.Horizontal ? s.Height : s.Width;
            if (!moved && full >= 200) s.SplitterDistance = (int)(full * part);
        };
    }
}
