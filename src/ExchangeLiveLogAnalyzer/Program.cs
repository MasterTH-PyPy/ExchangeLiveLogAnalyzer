namespace ExchangeLiveLogAnalyzer;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) =>
        {
            try { File.AppendAllText(Path.Combine(AppState.Folder, "error.log"), $"{DateTime.Now:s} {e.Exception}\r\n\r\n"); } catch (IOException) { }
            MessageBox.Show(e.Exception.ToString(), "Unerwarteter Fehler", MessageBoxButtons.OK, MessageBoxIcon.Error);
        };
        Application.Run(new MainForm());
    }
}
