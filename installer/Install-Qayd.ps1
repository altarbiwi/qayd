#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$srcDir = $PSScriptRoot
$distDir = if (Test-Path (Join-Path $srcDir "QaydService.exe")) { $srcDir } else { Join-Path (Split-Path $srcDir -Parent) "dist" }

if (-not (Test-Path (Join-Path $distDir "QaydService.exe"))) {
    throw "Build artifacts not found. Run build.ps1 first."
}

$installDir = "C:\Program Files\Qayd"
$dataDir = "C:\ProgramData\Qayd"
$uninstallFlag = Join-Path $dataDir "uninstall_authorized.flag"

if (Test-Path $uninstallFlag) {
    Remove-Item -Force $uninstallFlag
}

New-Item -ItemType Directory -Force -Path $installDir | Out-Null
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

Write-Host "Copying Qayd binaries to $installDir..."
Copy-Item -Force -Recurse (Join-Path $distDir "*") $installDir

$svcExe = Join-Path $installDir "QaydService.exe"
$guardExe = Join-Path $installDir "QaydGuard.exe"

foreach ($pair in @(
    @{ Name = "QaydService"; Bin = $svcExe; Display = "Qayd Core Protection Service" },
    @{ Name = "QaydGuard";   Bin = $guardExe; Display = "Qayd Watchdog Guard Service" }
)) {
    $existing = Get-Service -Name $pair.Name -ErrorAction SilentlyContinue
    if (-not $existing) {
        sc.exe create $pair.Name binPath= "`"$($pair.Bin)`"" start= auto DisplayName= "`"$($pair.Display)`"" | Out-Null
    } else {
        sc.exe config $pair.Name binPath= "`"$($pair.Bin)`"" start= auto | Out-Null
    }
    sc.exe failure $pair.Name reset= 86400 actions= restart/0/restart/0/restart/0 | Out-Null
    sc.exe failureflag $pair.Name 1 | Out-Null
}

# Register SafeBoot continuity so services remain active even in Windows Safe Mode
foreach ($mode in @("Minimal", "Network")) {
    foreach ($svc in @("QaydService", "QaydGuard")) {
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode\$svc"
        New-Item -Path $regPath -Force | Out-Null
        Set-ItemProperty -Path $regPath -Name "(Default)" -Value "Service"
    }
}

# Allow local rules API loopback & DNS proxy through Windows Firewall
netsh advfirewall firewall delete rule name="Qayd DNS" | Out-Null
netsh advfirewall firewall add rule name="Qayd DNS" dir=in action=allow protocol=UDP localport=53 localip=127.0.0.1 | Out-Null

# Start both services (Services themselves will lock Service DACLs & NTFS ACLs)
Start-Service -Name "QaydService"
Start-Service -Name "QaydGuard"

# Create Desktop shortcut for Dashboard UI
$shell = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath("Desktop")
$lnk = $shell.CreateShortcut((Join-Path $desktop "قَيد - Qayd.lnk"))
$lnk.TargetPath = Join-Path $installDir "QaydUI.exe"
$lnk.WorkingDirectory = $installDir
$lnk.Save()

# Copy extension path to clipboard & open Chrome extensions page if not yet locked
$extDir = Join-Path $installDir "extension"
Set-Clipboard -Value $extDir

$chromeExe = "C:\Program Files\Google\Chrome\Application\chrome.exe"
if (-not (Test-Path $chromeExe)) {
    $chromeExe = "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
}
if (Test-Path $chromeExe) {
    Start-Process $chromeExe "chrome://extensions"
}

Start-Process (Join-Path $installDir "QaydUI.exe")

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Qayd Installed & Active (SYSTEM + Dual Watchdog)!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "1. Extension folder copied to clipboard: $extDir"
Write-Host "   In Chrome (chrome://extensions): enable Developer Mode -> Load unpacked -> Ctrl+V."
Write-Host "2. In QaydUI (opened on screen):"
Write-Host "   - Configure Accountability Partner Email & test SMTP."
Write-Host "   - Enable 'Lock chrome://extensions & Heartbeat' + 'Disable Incognito' -> Save."

