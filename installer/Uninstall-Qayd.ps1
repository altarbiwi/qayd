#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$installDir = "C:\Program Files\Qayd"
$dataDir = "C:\ProgramData\Qayd"
$flagPath = Join-Path $dataDir "uninstall_authorized.flag"

if (-not (Test-Path $flagPath)) {
    Write-Host "❌ Uninstall is LOCKED by Qayd Accountability Protection." -ForegroundColor Red
    Write-Host "Open QaydUI -> تبويب شريك المساءلة -> طلب إلغاء التثبيت -> أدخل رمز الموافقة واضغط 'تنفيذ تحضير إلغاء التثبيت' أولاً." -ForegroundColor Yellow
    exit 1
}

Write-Host "Authorized uninstall detected. Stopping services..."
sc.exe stop QaydGuard | Out-Null
sc.exe stop QaydService | Out-Null
Start-Sleep -Seconds 2

Get-Process -Name "QaydAgent","QaydUI","QaydGuard","QaydService" -ErrorAction SilentlyContinue | Stop-Process -Force

sc.exe delete QaydGuard | Out-Null
sc.exe delete QaydService | Out-Null

foreach ($mode in @("Minimal", "Network")) {
    Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode\QaydService" -Force -ErrorAction SilentlyContinue
    Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode\QaydGuard" -Force -ErrorAction SilentlyContinue
}

# Remove browser policies added by Qayd
foreach ($reg in @(
    "HKLM:\SOFTWARE\Policies\Google\Chrome",
    "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
)) {
    if (Test-Path $reg) {
        Remove-ItemProperty -Path $reg -Name "DnsOverHttpsMode","BuiltInDnsClientEnabled","BrowserGuestModeEnabled","BrowserAddPersonEnabled","ForceGoogleSafeSearch","ForceYouTubeRestrict","IncognitoModeAvailability","InPrivateModeAvailability" -ErrorAction SilentlyContinue
        Remove-Item -Path (Join-Path $reg "URLBlocklist") -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path (Join-Path $reg "ExtensionInstallForcelist") -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Remove-Item -Recurse -Force $installDir -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $dataDir -ErrorAction SilentlyContinue

$desktop = [Environment]::GetFolderPath("Desktop")
Remove-Item -Force (Join-Path $desktop "قَيد - Qayd.lnk") -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $desktop "قَيد - Qayd.lnk") -ErrorAction SilentlyContinue

Write-Host "✅ Qayd (قَيد) has been completely uninstalled."
