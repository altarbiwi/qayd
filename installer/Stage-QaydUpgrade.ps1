#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$distDir = $PSScriptRoot
if (-not (Test-Path (Join-Path $distDir "QaydService.exe"))) {
    $distDir = Join-Path (Split-Path $distDir -Parent) "dist"
}

$src = Join-Path $distDir "QaydService.exe"
$staged = Join-Path $distDir "QaydService.staged.exe"
$dst = "C:\Program Files\Qayd\QaydService.exe"

if (-not (Test-Path $src)) { throw "Missing source binary: $src" }

Copy-Item -Force $src $staged

# Grant SYSTEM full control and Users RX on staged file so ACLs stay proper after move
icacls $staged /grant "*S-1-5-18:(F)" /grant "*S-1-5-32-544:(RX)" /grant "*S-1-5-32-545:(RX)" | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class DelayedReplace {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, int dwFlags);
}
"@

# MOVEFILE_REPLACE_EXISTING (0x1) | MOVEFILE_DELAY_UNTIL_REBOOT (0x4)
$ok = [DelayedReplace]::MoveFileExW($staged, $dst, 0x5)
if (-not $ok) {
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    throw "MoveFileExW failed with Win32 error $err"
}

Write-Host ""
Write-Host "SUCCESS! The fixed Qayd service is scheduled to replace the old binary on next reboot." -ForegroundColor Green
Write-Host "Just do a normal Windows Restart now (NO Troubleshoot / NO Safe Mode / NO Command Prompt needed!)." -ForegroundColor Cyan
Write-Host ""
Write-Host "After restart:" -ForegroundColor White
Write-Host "  1. Open Qayd from your Desktop shortcut."
Write-Host "  2. Click 'Send test email' (Gmail TLS is now fixed!)."
Write-Host "  3. Optionally run Update-Qayd.bat to refresh the remaining files."
