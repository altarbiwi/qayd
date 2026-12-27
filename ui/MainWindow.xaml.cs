using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;
using QaydUI.Services;

namespace QaydUI;

public partial class MainWindow : Window
{
    private readonly PipeClient _pipe = new();
    private bool _webReady;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
    private const int DWMWA_SYSTEMBACKDROP_TYPE = 38;
    private const int DWMWCP_ROUND = 2;
    private const int DWMSBT_TRANSIENTWINDOW = 3; // Acrylic backdrop (Win11)
    private const int WM_NCLBUTTONDOWN = 0xA1;
    private const int HT_CAPTION = 0x2;

    public MainWindow()
    {
        InitializeComponent();
        SourceInitialized += OnSourceInitialized;
        Loaded += OnLoaded;
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        int dark = 1;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
        int corner = DWMWCP_ROUND;
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref corner, sizeof(int));
        int backdrop = DWMSBT_TRANSIENTWINDOW;
        DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, ref backdrop, sizeof(int));
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            string userDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Qayd", "WebView2Cache");
            Directory.CreateDirectory(userDataDir);

            var env = await CoreWebView2Environment.CreateAsync(null, userDataDir);
            await WebView.EnsureCoreWebView2Async(env);

            var core = WebView.CoreWebView2;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;

            string wwwroot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
            if (!Directory.Exists(wwwroot))
            {
                wwwroot = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot");
            }

            core.SetVirtualHostNameToFolderMapping(
                "qayd.local",
                wwwroot,
                CoreWebView2HostResourceAccessKind.Allow);

            core.WebMessageReceived += OnWebMessageReceived;
            _webReady = true;
            core.Navigate("https://qayd.local/index.html");
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "تعذر تشغيل واجهة WebView2. تأكد من توفر Microsoft Edge WebView2 Runtime.\n\n" + ex.Message,
                "قَيد",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void PostReply(string? reqId, object payload)
    {
        if (!_webReady || string.IsNullOrEmpty(reqId)) return;
        string json = JsonSerializer.Serialize(new { reqId, payload });
        Dispatcher.Invoke(() => WebView.CoreWebView2.PostWebMessageAsJson(json));
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            string action = root.TryGetProperty("action", out var a) ? (a.GetString() ?? "") : "";
            string? reqId = root.TryGetProperty("reqId", out var r) ? r.GetString() : null;

            switch (action)
            {
                case "window_drag":
                    Dispatcher.Invoke(() =>
                    {
                        var hwnd = new WindowInteropHelper(this).Handle;
                        ReleaseCapture();
                        SendMessage(hwnd, WM_NCLBUTTONDOWN, HT_CAPTION, 0);
                    });
                    return;

                case "window_minimize":
                    Dispatcher.Invoke(() => WindowState = WindowState.Minimized);
                    return;

                case "window_maximize":
                    Dispatcher.Invoke(() => WindowState =
                        WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized);
                    return;

                case "window_close":
                    Dispatcher.Invoke(Close);
                    return;

                case "copy_text":
                {
                    string text = root.TryGetProperty("text", out var t) ? (t.GetString() ?? "") : "";
                    Dispatcher.Invoke(() => Clipboard.SetText(text));
                    PostReply(reqId, new { ok = true });
                    return;
                }

                case "open_chrome_extensions":
                {
                    string extPath = @"C:\Program Files\Qayd\extension";
                    if (!Directory.Exists(extPath))
                    {
                        extPath = Path.Combine(AppContext.BaseDirectory, "extension");
                    }
                    Dispatcher.Invoke(() => Clipboard.SetText(extPath));

                    string[] chromeCandidates =
                    [
                        @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                        @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
                    ];
                    string? chrome = chromeCandidates.FirstOrDefault(File.Exists);
                    if (chrome is not null)
                    {
                        Process.Start(new ProcessStartInfo(chrome, "chrome://extensions") { UseShellExecute = true });
                    }
                    else
                    {
                        Process.Start(new ProcessStartInfo("msedge.exe", "edge://extensions") { UseShellExecute = true });
                    }
                    PostReply(reqId, new { ok = true, extPath });
                    return;
                }

                case "open_external":
                {
                    string url = root.TryGetProperty("url", out var u) ? (u.GetString() ?? "") : "";
                    if (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    {
                        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                    }
                    PostReply(reqId, new { ok = true });
                    return;
                }

                case "save_partner_guide":
                {
                    string content = root.TryGetProperty("content", out var c) ? (c.GetString() ?? "") : "";
                    string fileName = root.TryGetProperty("fileName", out var f) ? (f.GetString() ?? "qayd-partner-card.txt") : "qayd-partner-card.txt";
                    string? savedPath = null;
                    Dispatcher.Invoke(() =>
                    {
                        var dlg = new SaveFileDialog
                        {
                            Title = "حفظ بطاقة شريك الأمان",
                            FileName = fileName,
                            Filter = "Text/HTML Files|*.html;*.txt|All Files|*.*"
                        };
                        if (dlg.ShowDialog(this) == true)
                        {
                            File.WriteAllText(dlg.FileName, content);
                            savedPath = dlg.FileName;
                        }
                    });
                    PostReply(reqId, new { ok = savedPath is not null, path = savedPath });
                    return;
                }

                case "list_installed_apps":
                {
                    var apps = await Task.Run(ScanInstalledApps);
                    PostReply(reqId, new { ok = true, apps });
                    return;
                }

                case "pipe":
                {
                    if (!root.TryGetProperty("data", out var dataEl))
                    {
                        PostReply(reqId, new { ok = false, error = "Missing data payload" });
                        return;
                    }
                    try
                    {
                        var rawPayload = JsonSerializer.Deserialize<object>(dataEl.GetRawText())!;
                        using var respDoc = await _pipe.SendCommandAsync(rawPayload);
                        var parsed = JsonSerializer.Deserialize<JsonElement>(respDoc.RootElement.GetRawText());
                        PostReply(reqId, parsed);
                    }
                    catch (Exception ex)
                    {
                        PostReply(reqId, new { ok = false, offline = true, error = ex.Message });
                    }
                    return;
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine(ex.Message);
        }
    }

    private sealed record InstalledAppEntry(string name, string exe, string path);

    private static bool IsIgnoredExe(string exeLower)
    {
        string[] skip = ["unins", "setup", "install", "update", "crash", "helper", "redist", "vc_", "uninstall", "dxweb", "elevate"];
        return skip.Any(s => exeLower.Contains(s, StringComparison.OrdinalIgnoreCase));
    }

    private static List<InstalledAppEntry> ScanInstalledApps()
    {
        var map = new Dictionary<string, InstalledAppEntry>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? friendlyName, string? exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath)) return;
            exePath = exePath.Trim().Trim('"');
            int comma = exePath.IndexOf(',');
            if (comma > 0) exePath = exePath[..comma].Trim().Trim('"');
            if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;

            string exe = Path.GetFileName(exePath);
            string exeLower = exe.ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(exe) || IsIgnoredExe(exeLower)) return;

            string name = string.IsNullOrWhiteSpace(friendlyName)
                ? Path.GetFileNameWithoutExtension(exe)
                : friendlyName.Trim();

            if (!map.ContainsKey(exeLower) || map[exeLower].name.Equals(Path.GetFileNameWithoutExtension(exe), StringComparison.OrdinalIgnoreCase))
            {
                map[exeLower] = new InstalledAppEntry(name, exe, exePath);
            }
        }

        // 1. Scan Start Menu shortcuts (best friendly names -> exact exe!)
        string[] menuDirs =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
            Environment.GetFolderPath(Environment.SpecialFolder.Programs)
        ];
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                dynamic shell = Activator.CreateInstance(shellType)!;
                foreach (string dir in menuDirs)
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (string lnk in Directory.EnumerateFiles(dir, "*.lnk", SearchOption.AllDirectories))
                    {
                        try
                        {
                            dynamic sc = shell.CreateShortcut(lnk);
                            string target = (string?)sc.TargetPath ?? "";
                            TryAdd(Path.GetFileNameWithoutExtension(lnk), target);
                        }
                        catch { }
                    }
                }
            }
        }
        catch { }

        // 2. Scan Uninstall Registry Hives
        (RegistryKey root, string sub)[] hives =
        [
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser,  @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        ];
        foreach (var (root, sub) in hives)
        {
            try
            {
                using var baseKey = root.OpenSubKey(sub);
                if (baseKey is null) continue;
                foreach (string name in baseKey.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = baseKey.OpenSubKey(name);
                        if (appKey is null) continue;
                        string? disp = appKey.GetValue("DisplayName") as string;
                        string? icon = appKey.GetValue("DisplayIcon") as string;
                        if (!string.IsNullOrWhiteSpace(disp) && !string.IsNullOrWhiteSpace(icon))
                        {
                            TryAdd(disp, icon);
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 3. Scan currently running processes (catches portable/Store apps!)
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                string? path = proc.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(path) &&
                    !path.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase))
                {
                    TryAdd(proc.ProcessName, path);
                }
            }
            catch { }
        }

        return map.Values
            .OrderBy(a => a.name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }
}
