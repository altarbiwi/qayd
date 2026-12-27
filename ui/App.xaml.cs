using System.Windows;

namespace QaydUI;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        bool overlay = false;
        string reason = "محتوى محظور";
        string detail = "";
        string quote = "";

        for (int i = 0; i < e.Args.Length; i++)
        {
            if (e.Args[i] == "--overlay") overlay = true;
            else if (e.Args[i] == "--reason" && i + 1 < e.Args.Length) reason = e.Args[++i];
            else if (e.Args[i] == "--detail" && i + 1 < e.Args.Length) detail = e.Args[++i];
            else if (e.Args[i] == "--quote" && i + 1 < e.Args.Length) quote = e.Args[++i];
        }

        if (overlay)
        {
            var win = new OverlayWindow(reason, detail, quote);
            win.Show();
        }
        else
        {
            var main = new MainWindow();
            main.Show();
        }
    }
}
