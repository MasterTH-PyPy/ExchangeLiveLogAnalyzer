using System.ComponentModel;
using ExchangeLiveLogAnalyzer.Core;

namespace ExchangeLiveLogAnalyzer;

internal sealed class ExcludeDialog : Form
{
    private readonly BindingList<ExcludeRule> _list;
    private readonly DataGridView _g = Ui.Grid(false);
    public List<ExcludeRule> Result => [.. _list];

    public ExcludeDialog(IEnumerable<ExcludeRule> rules)
    {
        // Auf Kopien arbeiten, damit „Abbrechen“ wirklich nichts ändert.
        _list = new([.. rules.Select(r => new ExcludeRule { Enabled = r.Enabled, Field = r.Field, Value = r.Value, Note = r.Note })]);
        Text = "Ausschlüsse der Live-Ansicht"; ClientSize = new Size(820, 420); StartPosition = FormStartPosition.CenterParent; ShowInTaskbar = false; MinimizeBox = false;

        Ui.Col(_g, nameof(ExcludeRule.Enabled), "Aktiv", 50, check: true);
        _g.Columns.Add(new DataGridViewComboBoxColumn
        {
            DataPropertyName = nameof(ExcludeRule.Field), Name = "Field", HeaderText = "Feld", Width = 140, ValueMember = "Key", DisplayMember = "Value", ValueType = typeof(ExcludeField),
            DataSource = new[]
            {
                KeyValuePair.Create(ExcludeField.IpSubnetz, "IP / Subnetz"), KeyValuePair.Create(ExcludeField.ZielUrl, "Ziel-URL"), KeyValuePair.Create(ExcludeField.Benutzer, "Benutzer"),
                KeyValuePair.Create(ExcludeField.Quelle, "Quelle (Logtyp)"), KeyValuePair.Create(ExcludeField.Server, "Server"), KeyValuePair.Create(ExcludeField.UserAgent, "User-Agent"), KeyValuePair.Create(ExcludeField.Text, "Beliebiger Text"),
            },
        });
        Ui.Col(_g, nameof(ExcludeRule.Value), "Wert", 300, fill: true);
        Ui.Col(_g, nameof(ExcludeRule.Note), "Notiz", 200);
        _g.DataSource = _list;
        _g.DataError += (_, e) => e.ThrowException = false;

        var ok = Ui.Button("OK", (_, _) => Accept());
        var cancel = new Button { Text = "Abbrechen", AutoSize = true, DialogResult = DialogResult.Cancel, Padding = new Padding(6, 2, 6, 2) };
        var top = Ui.Bar(Ui.Button("Hinzufügen", (_, _) => Add("", "")), Ui.Button("Private Netze hinzufügen", (_, _) => Add("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, ::1, fc00::/7, fe80::/10", "interne Adressen")),
            Ui.Button("Entfernen", (_, _) => { if (_g.CurrentRow?.Index is { } i && i < _list.Count) { _g.CancelEdit(); _list.RemoveAt(i); } }));
        var hint = new Label { Dock = DockStyle.Bottom, AutoSize = false, Height = 44, Padding = new Padding(6), Text = "Mehrere IPs/Subnetze mit Komma trennen. Bei Text genügt ein Teil, * ist Platzhalter (z. B. /mapi/*).\nAusschlüsse wirken nur auf die Anzeige, die Angriffserkennung prüft weiterhin alles." };
        var bottom = Ui.Bar(cancel, ok); bottom.Dock = DockStyle.Bottom; bottom.FlowDirection = FlowDirection.RightToLeft;
        Controls.Add(_g); Controls.Add(top); Controls.Add(hint); Controls.Add(bottom);
        CancelButton = cancel;
    }

    private void Add(string value, string note)
    {
        _list.Add(new ExcludeRule { Value = value, Note = note });
        _g.CurrentCell = _g.Rows[^1].Cells[2];
        if (value.Length == 0) _g.BeginEdit(true);
    }

    private void Accept()
    {
        _g.EndEdit();
        for (int i = 0; i < _list.Count; i++)
            if (_list[i].Check() is { } err) { Ui.Error(this, $"Zeile {i + 1}: {err}"); _g.CurrentCell = _g.Rows[i].Cells[2]; return; }
        DialogResult = DialogResult.OK;
    }
}
