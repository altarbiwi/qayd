using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using Microsoft.Win32;

namespace QaydSetup;

public partial class MainWindow : Window
{
    private readonly bool _isUninstall;
    private bool _finished;
    private const string InstallDir = @"C:\Program Files\Qayd";
    private const string DataDir = @"C:\ProgramData\Qayd";
    private const string FlagPath = @"C:\ProgramData\Qayd\uninstall_authorized.flag";
    private const string ArpKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Qayd";

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public MainWindow(bool isUninstall)
    {
        _isUninstall = isUninstall;
        InitializeComponent();
        SourceInitialized += (_, _) =>
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            int corner = 2; // DWMWCP_ROUND
            DwmSetWindowAttribute(hwnd, 33, ref corner, sizeof(int));
        };

        if (_isUninstall)
        {
            TitleText.Text = "إزالة قَيد — Qayd";
            SubtitleText.Text = "تتطلب الإزالة موافقة شريك الأمان أولاً";
            PrimaryBtn.Content = "بدء الإزالة";
            InfoPanel.Visibility = Visibility.Collapsed;
            ProgressPanel.Visibility = Visibility.Visible;
            StepText.Text = File.Exists(FlagPath)
                ? "تم التحقق من موافقة شريك الأمان — جاهز للإزالة."
                : "الإزالة مقفلة بحماية شريك الأمان.";
            LogText.Text = File.Exists(FlagPath)
                ? "اضغط «بدء الإزالة» لحذف جميع ملفات وخدمات قَيد بشكل نظيف."
                : "افتح برنامج قَيد ← تبويب «شريك الأمان» ← «طلب إزالة البرنامج» وأدخل رمز الموافقة أولاً.";
            PrimaryBtn.IsEnabled = File.Exists(FlagPath);
        }
        else if (TryQueryInstalledVersion(out string installedVer))
        {
            TitleText.Text = "تحديث قَيد — Qayd";
            SubtitleText.Text = $"النسخة المثبّتة حالياً: v{installedVer}";
            PrimaryBtn.Content = "تشغيل التحديث الموقّع الآن";
            InfoPanel.Visibility = Visibility.Collapsed;
            ProgressPanel.Visibility = Visibility.Visible;
            StepText.Text = "برنامج قَيد مثبّت بالفعل على جهازك!";
            LogText.Text = "اضغط «تشغيل التحديث الموقّع الآن» لجلب أحدث نسخة موقّعة رقمياً من GitHub وتحديث البرنامج مباشرة مع بقاء جميع إعداداتك وشريك الأمان كما هي — بدون أي حذف.";
            _isUpgradeMode = true;
        }
    }

    private readonly bool _isUpgradeMode;

    private static bool TryQueryInstalledVersion(out string version)
    {
        version = "";
        try
        {
            if (!File.Exists(Path.Combine(InstallDir, "QaydService.exe"))) return false;
            using var client = new NamedPipeClientStream(".", "QaydCore", PipeDirection.InOut, PipeOptions.None);
            client.Connect(600);
            byte[] req = Encoding.UTF8.GetBytes("{\"cmd\":\"GET_STATUS\"}\n");
            client.Write(req, 0, req.Length);
            client.Flush();
            using var sr = new StreamReader(client, Encoding.UTF8);
            string? line = sr.ReadLine();
            if (string.IsNullOrWhiteSpace(line)) return false;
            using var doc = JsonDocument.Parse(line);
            if (doc.RootElement.TryGetProperty("ok", out var okEl) && okEl.GetBoolean())
            {
                version = doc.RootElement.TryGetProperty("appVersion", out var vEl) ? (vEl.GetString() ?? "2.0.0") : "2.0.0";
                return true;
            }
        }
        catch { }
        return false;
    }

    private static JsonDocument? SendPipe(string jsonLine, int timeoutMs = 15000)
    {
        using var client = new NamedPipeClientStream(".", "QaydCore", PipeDirection.InOut, PipeOptions.None);
        client.Connect(timeoutMs);
        byte[] req = Encoding.UTF8.GetBytes(jsonLine + "\n");
        client.Write(req, 0, req.Length);
        client.Flush();
        using var sr = new StreamReader(client, Encoding.UTF8);
        string? line = sr.ReadLine();
        return string.IsNullOrWhiteSpace(line) ? null : JsonDocument.Parse(line);
    }

    private void RunSignedUpgradeViaPipe()
    {
        SetProgress(10, "جاري فحص التحديث الموقّع على GitHub...", "يتم التحقق من التوقيع الرقمي ECDSA P-256");
        using var chk = SendPipe("{\"cmd\":\"CHECK_UPDATE\"}", 25000);
        if (chk is null || !chk.RootElement.TryGetProperty("update", out var up))
            throw new InvalidOperationException("هذه النسخة المثبّتة قديمة ولا تدعم المحدّث الموقّع بعد — اطلب الإزالة مرة واحدة من شريك الأمان ثم شغّل Qayd-Setup.exe.");

        bool avail = up.TryGetProperty("updateAvailable", out var av) && av.GetBoolean();
        string errMsg = up.TryGetProperty("error", out var er) ? (er.GetString() ?? "") : "";
        if (!avail)
        {
            if (!string.IsNullOrWhiteSpace(errMsg)) throw new InvalidOperationException(errMsg);
            SetProgress(100, "أنت تستخدم أحدث إصدار من قَيد بالفعل ✓", "لا يلزم إجراء أي تحديث حالياً.");
            return;
        }

        string nextVer = up.TryGetProperty("latestVersion", out var lv) ? (lv.GetString() ?? "") : "";
        SetProgress(20, $"جاري تنزيل وتثبيت قَيد v{nextVer}...", "لن تتأثر أي إعدادات أو كلمات محظورة أو شريك الأمان.");
        using var inst = SendPipe("{\"cmd\":\"INSTALL_UPDATE\"}", 10000);
        if (inst is null || !(inst.RootElement.TryGetProperty("ok", out var okEl) && okEl.GetBoolean()))
            throw new InvalidOperationException("تعذّر بدء التحديث.");

        for (int i = 0; i < 120; i++)
        {
            Thread.Sleep(1000);
            try
            {
                using var st = SendPipe("{\"cmd\":\"GET_UPDATE_STATUS\"}", 4000);
                if (st is null || !st.RootElement.TryGetProperty("update", out var u)) continue;
                int pct = u.TryGetProperty("progressPct", out var pc) ? pc.GetInt32() : 30;
                string stage = u.TryGetProperty("stage", out var sg) ? (sg.GetString() ?? "") : "";
                string err = u.TryGetProperty("error", out var er2) ? (er2.GetString() ?? "") : "";
                if (stage == "error") throw new InvalidOperationException(err);
                string stageAr = stage switch
                {
                    "downloading" => "جاري تنزيل حزمة التحديث...",
                    "verifying" => "جاري التحقق من التوقيع الرقمي وسلامة الملف...",
                    "extracting" => "جاري فك الحزمة بأمان...",
                    "swapping" => "جاري استبدال ملفات البرنامج...",
                    "restarting" => $"تم التحديث إلى v{nextVer} بنجاح — جاري إعادة تشغيل الخدمة!",
                    _ => "جاري التحديث..."
                };
                SetProgress(Math.Max(20, pct), stageAr);
                if (stage == "restarting")
                {
                    Thread.Sleep(1800);
                    return;
                }
            }
            catch (IOException)
            {
                // Pipe drops briefly while QaydService restarts into the new version!
                SetProgress(100, $"تم التحديث إلى v{nextVer} بنجاح ✓", "أُعيد تشغيل الحماية تلقائياً بالنسخة الجديدة.");
                return;
            }
        }
    }

    private void DragBar_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed) DragMove();
    }

    private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();

    private void SetProgress(int pct, string step, string detail = "")
    {
        Dispatcher.Invoke(() =>
        {
            Bar.Value = pct;
            StepText.Text = step;
            if (!string.IsNullOrEmpty(detail)) LogText.Text = detail;
        });
    }

    private async void PrimaryBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_finished)
        {
            if (!_isUninstall) LaunchAppAndChrome();
            Close();
            return;
        }

        PrimaryBtn.IsEnabled = false;
        InfoPanel.Visibility = Visibility.Collapsed;
        ProgressPanel.Visibility = Visibility.Visible;

        try
        {
            if (_isUninstall)
            {
                await Task.Run(RunUninstall);
                SetProgress(100, "تمت إزالة قَيد بنجاح ✓", "حُذفت جميع الخدمات والملفات والإعدادات بشكل نظيف.");
                PrimaryBtn.Content = "إغلاق";
            }
            else if (_isUpgradeMode)
            {
                await Task.Run(RunSignedUpgradeViaPipe);
                PrimaryBtn.Content = "فتح قَيد";
            }
            else
            {
                await Task.Run(RunInstall);
                SetProgress(100, "تم تثبيت قَيد وتفعيل الحماية بنجاح! ✓",
                    "اضغط «فتح قَيد وربط إضافة كروم» لبدء الاستخدام فوراً. تم نسخ مسار الإضافة تلقائياً للحافظة.");
                PrimaryBtn.Content = "فتح قَيد وربط إضافة كروم";
            }
            _finished = true;
            PrimaryBtn.IsEnabled = true;
        }
        catch (UnauthorizedAccessException)
        {
            SetProgress(0, "قَيد مثبّت ويعمل حالياً بحماية شريك الأمان",
                "ملفات البرنامج مقفلة لمنع التلاعب أو الحذف الاندفاعي.\nلتحديث البرنامج إلى النسخة الجديدة:\n1. افتح قَيد ← تبويب «شريك الأمان» ← «طلب إزالة البرنامج».\n2. بعد موافقة الشريك، شغّل الإزالة ثم افتح Qayd-Setup.exe من جديد.");
            PrimaryBtn.Content = "إغلاق";
            _finished = true;
            PrimaryBtn.IsEnabled = true;
        }
        catch (IOException ioEx) when (ioEx.Message.Contains("being used by another process", StringComparison.OrdinalIgnoreCase))
        {
            SetProgress(0, "تعذّر تحديث الملفات لأن قَيد يعمل حالياً",
                "أغلق نافذة قَيد، وإذا كانت الخدمة محمية بشريك الأمان، اطلب الإزالة أولاً من تبويب «شريك الأمان» ثم أعد تشغيل Qayd-Setup.exe.");
            PrimaryBtn.Content = "إغلاق";
            _finished = true;
            PrimaryBtn.IsEnabled = true;
        }
        catch (Exception ex)
        {
            SetProgress(0, "تعذّر إكمال العملية", ex.Message);
            PrimaryBtn.Content = "إغلاق";
            _finished = true;
            PrimaryBtn.IsEnabled = true;
        }
    }

    private static void RunCmd(string file, string args)
    {
        var psi = new ProcessStartInfo(file, args)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var p = Process.Start(psi);
        p?.WaitForExit(15000);
    }

    private void RunInstall()
    {
        SetProgress(10, "جاري تجهيز المجلدات...", InstallDir);
        if (File.Exists(FlagPath)) File.Delete(FlagPath);
        Directory.CreateDirectory(InstallDir);
        Directory.CreateDirectory(DataDir);

        SetProgress(30, "جاري فك واستخراج ملفات قَيد...", "نسخ المحرك والواجهة وإضافة المتصفح...");
        using Stream? resStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("QaydPayload.zip")
            ?? throw new InvalidOperationException("لم يتم العثور على حزمة الملفات المدمجة (QaydPayload.zip).");

        using (var archive = new ZipArchive(resStream, ZipArchiveMode.Read))
        {
            foreach (var entry in archive.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name)) continue;
                string destPath = Path.Combine(InstallDir, entry.FullName);
                Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);
                entry.ExtractToFile(destPath, overwrite: true);
            }
        }

        // Keep a copy of setup exe for Add/Remove Programs uninstaller
        string selfExe = Environment.ProcessPath ?? "";
        if (File.Exists(selfExe) && !selfExe.StartsWith(InstallDir, StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(selfExe, Path.Combine(InstallDir, "Qayd-Setup.exe"), overwrite: true);
        }

        SetProgress(55, "جاري تسجيل خدمات الحماية (SYSTEM)...", "QaydService & QaydGuard + SafeBoot");
        foreach (var (svcName, exeName, display) in new[]
        {
            ("QaydService", "QaydService.exe", "Qayd Core Protection Service"),
            ("QaydGuard",   "QaydGuard.exe",   "Qayd Watchdog Guard Service")
        })
        {
            string bin = Path.Combine(InstallDir, exeName);
            RunCmd("sc.exe", $"create {svcName} binPath= \"\\\"{bin}\\\"\" start= auto DisplayName= \"{display}\"");
            RunCmd("sc.exe", $"config {svcName} binPath= \"\\\"{bin}\\\"\" start= auto");
            RunCmd("sc.exe", $"failure {svcName} reset= 86400 actions= restart/0/restart/0/restart/0");
            RunCmd("sc.exe", $"failureflag {svcName} 1");

            foreach (string mode in new[] { "Minimal", "Network" })
            {
                using var k = Registry.LocalMachine.CreateSubKey($@"SYSTEM\CurrentControlSet\Control\SafeBoot\{mode}\{svcName}");
                k?.SetValue("", "Service");
            }
        }

        SetProgress(72, "جاري ضبط جدار الحماية للفلتر المحلي...", "UDP 53 (127.0.0.1)");
        RunCmd("netsh.exe", "advfirewall firewall delete rule name=\"Qayd DNS\"");
        RunCmd("netsh.exe", "advfirewall firewall add rule name=\"Qayd DNS\" dir=in action=allow protocol=UDP localport=53 localip=127.0.0.1");

        SetProgress(84, "جاري إنشاء الاختصارات وتسجيل البرنامج...", "سطح المكتب وقائمة ابدأ ولوحة التحكم");
        CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "قَيد.lnk"),
                       Path.Combine(InstallDir, "QaydUI.exe"), InstallDir);
        CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "قَيد.lnk"),
                       Path.Combine(InstallDir, "QaydUI.exe"), InstallDir);

        using (var arp = Registry.LocalMachine.CreateSubKey(ArpKey))
        {
            arp?.SetValue("DisplayName", "قَيد — Qayd");
            arp?.SetValue("DisplayVersion", "2.7.0");
            arp?.SetValue("Publisher", "Qayd Open Source");
            arp?.SetValue("InstallLocation", InstallDir);
            arp?.SetValue("DisplayIcon", Path.Combine(InstallDir, "QaydUI.exe"));
            arp?.SetValue("UninstallString", $"\"{Path.Combine(InstallDir, "Qayd-Setup.exe")}\" --uninstall");
            arp?.SetValue("NoModify", 1, RegistryValueKind.DWord);
            arp?.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }

        SetProgress(88, "جاري التحقق من مكوّن WebView2...", "مطلوب لعرض الواجهة الزجاجية");
        EnsureWebView2Installed();

        SetProgress(94, "جاري تشغيل خدمات الحماية...", "QaydService & QaydGuard");
        StartServiceSafe("QaydService");
        StartServiceSafe("QaydGuard");
    }

    private static bool IsWebView2Available()
    {
        const string guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
        string[] paths =
        [
            $@"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}",
            $@"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"
        ];
        foreach (string p in paths)
        {
            using var hk = Registry.LocalMachine.OpenSubKey(p);
            if (!string.IsNullOrWhiteSpace(hk?.GetValue("pv") as string)) return true;
            using var hu = Registry.CurrentUser.OpenSubKey(p);
            if (!string.IsNullOrWhiteSpace(hu?.GetValue("pv") as string)) return true;
        }
        return false;
    }

    private void EnsureWebView2Installed()
    {
        if (IsWebView2Available()) return;
        SetProgress(90, "جاري تثبيت مكوّن WebView2 الرسمي من مايكروسوفت...", "يحدث مرة واحدة على أجهزة ويندوز 10 القديمة");
        string tmpExe = Path.Combine(Path.GetTempPath(), "MicrosoftEdgeWebView2Setup.exe");
        try
        {
            using var client = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            byte[] data = client.GetByteArrayAsync("https://go.microsoft.com/fwlink/p/?LinkId=2124703").GetAwaiter().GetResult();
            File.WriteAllBytes(tmpExe, data);
            RunCmd(tmpExe, "/silent /install");
        }
        catch
        {
            // Non-fatal: continue install; user can install WebView2 manually if offline
        }
        finally
        {
            try { if (File.Exists(tmpExe)) File.Delete(tmpExe); } catch { }
        }
    }

    private void RunUninstall()
    {
        if (!File.Exists(FlagPath))
            throw new InvalidOperationException("الإزالة مقفلة بحماية شريك الأمان.");

        SetProgress(20, "جاري إيقاف الخدمات...", "QaydGuard & QaydService");
        RunCmd("sc.exe", "stop QaydGuard");
        RunCmd("sc.exe", "stop QaydService");
        Thread.Sleep(1800);

        foreach (string name in new[] { "QaydAgent", "QaydUI", "QaydGuard", "QaydService" })
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                try { p.Kill(); } catch { }
            }
        }

        SetProgress(45, "جاري إزالة الخدمات ومفاتيح SafeBoot...");
        RunCmd("sc.exe", "delete QaydGuard");
        RunCmd("sc.exe", "delete QaydService");
        foreach (string mode in new[] { "Minimal", "Network" })
        {
            Registry.LocalMachine.DeleteSubKeyTree($@"SYSTEM\CurrentControlSet\Control\SafeBoot\{mode}\QaydService", false);
            Registry.LocalMachine.DeleteSubKeyTree($@"SYSTEM\CurrentControlSet\Control\SafeBoot\{mode}\QaydGuard", false);
        }

        SetProgress(65, "جاري استعادة سياسات المتصفح...");
        foreach (string reg in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge" })
        {
            using var k = Registry.LocalMachine.OpenSubKey(reg, true);
            if (k is not null)
            {
                foreach (string val in new[] { "DnsOverHttpsMode", "BuiltInDnsClientEnabled", "BrowserGuestModeEnabled", "BrowserAddPersonEnabled", "ForceGoogleSafeSearch", "ForceYouTubeRestrict", "IncognitoModeAvailability", "InPrivateModeAvailability" })
                    k.DeleteValue(val, false);
                k.DeleteSubKeyTree("URLBlocklist", false);
                k.DeleteSubKeyTree("ExtensionInstallForcelist", false);
            }
        }

        SetProgress(85, "جاري تنظيف الاختصارات وسجل البرامج...");
        try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "قَيد.lnk")); } catch { }
        try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "قَيد.lnk")); } catch { }
        Registry.LocalMachine.DeleteSubKeyTree(ArpKey, false);
        try { if (Directory.Exists(DataDir)) Directory.Delete(DataDir, true); } catch { }
        try { if (Directory.Exists(InstallDir)) Directory.Delete(InstallDir, true); } catch { }
    }

    private static void StartServiceSafe(string name)
    {
        RunCmd("sc.exe", $"start {name}");
    }

    private static void CreateShortcut(string lnkPath, string target, string workDir)
    {
        var type = Type.GetTypeFromProgID("WScript.Shell");
        if (type is null) return;
        dynamic shell = Activator.CreateInstance(type)!;
        dynamic sc = shell.CreateShortcut(lnkPath);
        sc.TargetPath = target;
        sc.WorkingDirectory = workDir;
        sc.Description = "قَيد — Qayd";
        sc.IconLocation = target + ",0";
        sc.Save();
    }

    private static void LaunchAppAndChrome()
    {
        string extDir = Path.Combine(InstallDir, "extension");
        try { Clipboard.SetText(extDir); } catch { }

        string? chrome = new[]
        {
            @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
        }.FirstOrDefault(File.Exists);

        if (chrome is not null)
        {
            Process.Start(new ProcessStartInfo(chrome, "chrome://extensions") { UseShellExecute = true });
        }

        string uiExe = Path.Combine(InstallDir, "QaydUI.exe");
        if (File.Exists(uiExe))
        {
            Process.Start(new ProcessStartInfo(uiExe) { UseShellExecute = true, WorkingDirectory = InstallDir });
        }
    }
}
