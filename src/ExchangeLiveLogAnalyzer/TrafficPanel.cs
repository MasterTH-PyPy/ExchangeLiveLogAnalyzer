using System.Drawing.Drawing2D;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class TrafficPanel : UserControl
{
    private readonly AppState _app;
    private readonly ComboBox _kind = C(190), _range = C(130), _server = C(150);
    private readonly CheckBox _excl = new() { Text = "IP-Ausschlüsse anwenden", Checked = true, AutoSize = true, Margin = new Padding(12, 8, 3, 3) };
    private readonly TrafficChart _chart = new() { Dock = DockStyle.Fill };
    private readonly DataGridView _ips = Ui.Grid(true), _srv = Ui.Grid(true);
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 3000 };
    private bool _kindChosen;
    private static readonly int[] Minutes = [30, 120, 360, 1440];

    private static ComboBox C(int w) => new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = w, Margin = new Padding(3, 5, 3, 3) };

    public TrafficPanel(AppState app)
    {
        _app = app;
        _kind.Items.AddRange(["HTTP (HttpProxy-Log)", "HTTP (IIS-Log)", "Mail (Message Tracking)"]); _kind.SelectedIndex = 0;
        _range.Items.AddRange(["30 Minuten", "2 Stunden", "6 Stunden", "24 Stunden"]); _range.SelectedIndex = 1;
        _server.Items.Add("Alle Server"); _server.SelectedIndex = 0;
        _kind.SelectionChangeCommitted += (_, _) => { _kindChosen = true; Reload(); };
        _range.SelectedIndexChanged += (_, _) => Reload(); _server.SelectionChangeCommitted += (_, _) => Reload(); _excl.CheckedChanged += (_, _) => Reload();
        foreach (var (g, n) in new[] { (_ips, "IP"), (_srv, "Server") })
        {
            g.Columns[g.Columns.Add("n", n)].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            foreach (var h in (string[])["Eingehend", "Ausgehend", "Anfragen"]) { var c = g.Columns[g.Columns.Add(h, h)]; c.Width = LogicalToDeviceUnits(100); c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight; }
        }
        var tables = new SplitContainer { Dock = DockStyle.Fill }; tables.Panel1.Controls.Add(_ips); tables.Panel2.Controls.Add(_srv); Ui.Split(tables, 0.6);
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal }; split.Panel1.Controls.Add(_chart); split.Panel2.Controls.Add(tables); Ui.Split(split, 0.62);
        Controls.Add(split); Controls.Add(Ui.Bar(Ui.Label("Quelle:"), _kind, Ui.Label("Zeitraum:"), _range, Ui.Label("Server:"), _server, _excl));
        _timer.Tick += (_, _) => { if (Visible) Reload(); };
        VisibleChanged += (_, _) => { if (Visible) Reload(); };
        _timer.Start();
        Disposed += (_, _) => _timer.Dispose();
    }

    private void Reload()
    {
        // Solange nichts gewählt wurde, die erste Quelle mit Daten nehmen (IIS protokolliert Größen nicht von Haus aus).
        if (!_kindChosen && _app.Traffic.Available() is { Count: > 0 } av && !av.Contains((TrafficKind)_kind.SelectedIndex)) _kind.SelectedIndex = (int)av[0];
        foreach (var s in _app.Traffic.Servers()) if (!_server.Items.Contains(s)) _server.Items.Add(s);
        var ex = _excl.Checked && _app.Config.ExcludesActive ? new ExcludeSet(_app.Config.Excludes) : null;
        var r = _app.Traffic.Query((TrafficKind)_kind.SelectedIndex, Minutes[_range.SelectedIndex], _server.SelectedIndex > 0 ? (string)_server.SelectedItem! : null, ex is null ? null : ex.HidesIp);
        _chart.Mail = _kind.SelectedIndex == (int)TrafficKind.Mail;
        _chart.Data = r;
        Fill(_ips, r.TopIps); Fill(_srv, r.TopServers);
    }

    private static void Fill(DataGridView g, List<TrafficTop> l)
    {
        int first = g.FirstDisplayedScrollingRowIndex;
        g.Rows.Clear();
        foreach (var t in l) g.Rows.Add(t.Name, TrafficStore.Format(t.In), TrafficStore.Format(t.Out), t.Count.ToString("N0"));
        if (first > 0 && first < g.Rows.Count) g.FirstDisplayedScrollingRowIndex = first;
    }
}

/// <summary>Liniengraph mit zwei Reihen auf einer gemeinsamen Achse, Fadenkreuz und Werten unter dem Mauszeiger.</summary>
internal sealed class TrafficChart : Control
{
    private static readonly Color InColor = Color.FromArgb(0x25, 0x7d, 0xe0), OutColor = Color.FromArgb(0xf4, 0x72, 0x30), Ink = Color.FromArgb(0x33, 0x33, 0x33), Muted = Color.FromArgb(0x70, 0x70, 0x70), GridC = Color.FromArgb(0xe6, 0xe6, 0xe6);
    private TrafficResult? _d;
    private int _mouse = -1;

    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public bool Mail { get; set; }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public TrafficResult? Data { get => _d; set { _d = value; Invalidate(); } }

    public TrafficChart() { DoubleBuffered = true; ResizeRedraw = true; BackColor = Color.White; }
    protected override void OnMouseMove(MouseEventArgs e) { base.OnMouseMove(e); _mouse = e.X; Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _mouse = -1; Invalidate(); }

    /// <summary>Runde Achsenteilung in 1/2/5-Schritten der passenden 1024er-Einheit.</summary>
    private static double Step(double max)
    {
        double unit = 1;
        while (max / unit >= 1024) unit *= 1024;
        double raw = max / unit / 4, p = Math.Pow(10, Math.Floor(Math.Log10(Math.Max(raw, 1e-9))));
        return (raw / p) switch { <= 1 => 1, <= 2 => 2, <= 5 => 5, _ => 10 } * p * unit;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        int U(int v) => LogicalToDeviceUnits(v);
        using var ink = new SolidBrush(Ink); using var muted = new SolidBrush(Muted); using var grid = new Pen(GridC);
        using var bold = new Font(Font, FontStyle.Bold);
        if (_d is null || _d.Points.Count == 0 || _d.Points.All(p => p.In + p.Out == 0))
        {
            using var c = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString("Keine Größenangaben für diese Quelle und diesen Zeitraum.\n\nHttpProxy- und Message-Tracking-Logs enthalten Größen von Haus aus.\nFür IIS im IIS-Manager unter „Protokollierung → Felder auswählen“ die Felder\n„Gesendete Bytes (sc-bytes)“ und „Empfangene Bytes (cs-bytes)“ aktivieren.", Font, muted, ClientRectangle, c);
            return;
        }
        var pts = _d.Points;
        var area = new Rectangle(U(80), U(48), Math.Max(10, Width - U(100)), Math.Max(10, Height - U(82)));
        double step = Step(Math.Max(1, pts.Max(p => Math.Max(p.In, p.Out)))), top = Math.Max(step, Math.Ceiling(pts.Max(p => Math.Max(p.In, p.Out)) / step) * step);
        float X(int i) => area.Left + (pts.Count < 2 ? 0 : (float)i / (pts.Count - 1) * area.Width);
        float Y(double v) => area.Bottom - (float)(v / top * area.Height);

        string bucket = _d.Bucket.TotalMinutes <= 1 ? "je Minute" : $"je {_d.Bucket.TotalMinutes:0} Minuten";
        g.DrawString($"{(Mail ? "Mail-Verkehr" : "HTTP-Verkehr")} {bucket}", bold, ink, area.Left - U(4), U(6));
        // Legende mit Summen, Text immer in Textfarbe.
        float lx = area.Left;
        foreach (var (n, col, sum) in new[] { ("Eingehend", InColor, pts.Sum(p => (double)p.In)), ("Ausgehend", OutColor, pts.Sum(p => (double)p.Out)) })
        {
            using var b = new SolidBrush(col);
            g.FillRectangle(b, lx, U(32), U(14), U(3));
            var t = $"{n}, Summe {TrafficStore.Format(sum)}";
            g.DrawString(t, Font, ink, lx + U(18), U(25));
            lx += U(18) + g.MeasureString(t, Font).Width + U(18);
        }
        using var right = new StringFormat { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center };
        using var center = new StringFormat { Alignment = StringAlignment.Center };
        for (double v = 0; v <= top + step / 2; v += step) { g.DrawLine(grid, area.Left, Y(v), area.Right, Y(v)); g.DrawString(TrafficStore.Format(v), Font, muted, area.Left - U(6), Y(v), right); }
        int labels = Math.Clamp(area.Width / U(90), 2, 10);
        for (int k = 0; k <= labels; k++) { int i = (int)Math.Round((pts.Count - 1) * (double)k / labels); g.DrawString(pts[i].Utc.ToLocalTime().ToString("HH:mm"), Font, muted, X(i), area.Bottom + U(6), center); }

        foreach (var (sel, col) in new (Func<TrafficPoint, long>, Color)[] { (p => p.Out, OutColor), (p => p.In, InColor) })
        {
            var line = pts.Select((p, i) => new PointF(X(i), Y(sel(p)))).ToArray();
            if (line.Length < 2) continue;
            using var fill = new SolidBrush(Color.FromArgb(26, col)); using var pen = new Pen(col, U(2)) { LineJoin = LineJoin.Round };
            g.FillPolygon(fill, [.. line, new PointF(line[^1].X, area.Bottom), new PointF(line[0].X, area.Bottom)]);
            g.DrawLines(pen, line);
        }

        if (_mouse < area.Left || _mouse > area.Right) return;
        int h = (int)Math.Round((_mouse - area.Left) / (double)area.Width * (pts.Count - 1));
        var q = pts[h];
        using var cross = new Pen(Muted);
        g.DrawLine(cross, X(h), area.Top, X(h), area.Bottom);
        foreach (var (v, col) in new[] { (q.In, InColor), (q.Out, OutColor) }) { using var b = new SolidBrush(col); g.FillEllipse(Brushes.White, X(h) - U(6), Y(v) - U(6), U(12), U(12)); g.FillEllipse(b, X(h) - U(4), Y(v) - U(4), U(8), U(8)); }
        var tip = $"{q.Utc.ToLocalTime():dd.MM. HH:mm}\nEingehend  {TrafficStore.Format(q.In)}\nAusgehend  {TrafficStore.Format(q.Out)}\n{q.Count:N0} {(Mail ? "Vorgänge" : "Anfragen")}";
        var sz = g.MeasureString(tip, Font);
        var box = new RectangleF(X(h) + U(12), area.Top + U(6), sz.Width + U(12), sz.Height + U(10));
        if (box.Right > area.Right) box.X = X(h) - U(12) - box.Width;
        g.FillRectangle(Brushes.White, box); g.DrawRectangle(cross, box.X, box.Y, box.Width, box.Height);
        g.DrawString(tip, Font, ink, box.X + U(6), box.Y + U(5));
    }
}
