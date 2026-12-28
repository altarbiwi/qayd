using System.IO;
using System.IO.Compression;
using System.Windows;

namespace QaydUI;

public partial class App : Application
{
    private static bool ExtractZipSafe(string zipPath, string destDir)
    {
        try
        {
            string fullDest = Path.GetFullPath(destDir);
            if (!fullDest.EndsWith(Path.DirectorySeparatorChar))
                fullDest += Path.DirectorySeparatorChar;
            Directory.CreateDirectory(fullDest);

            using var archive = ZipFile.OpenRead(zipPath);
            foreach (var entry in archive.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name)) continue;
                string targetPath = Path.GetFullPath(Path.Combine(fullDest, entry.FullName));
                // Reject any zip-slip traversal outside destDir
                if (!targetPath.StartsWith(fullDest, StringComparison.OrdinalIgnoreCase))
                    return false;
                Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
                entry.ExtractToFile(targetPath, overwrite: true);
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        // Headless verified zip extraction mode invoked by QaydService during signed auto-update
        if (e.Args.Length >= 3 && e.Args[0] == "--extract-zip")
        {
            bool ok = ExtractZipSafe(e.Args[1], e.Args[2]);
            Shutdown(ok ? 0 : 1);
            return;
        }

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
