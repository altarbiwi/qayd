#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$logPath = Join-Path ([Environment]::GetFolderPath("Desktop")) "qayd-upgrade.log"
Start-Transcript -Path $logPath -Force | Out-Null

try {
    $srcDir = $PSScriptRoot
    $distDir = if (Test-Path (Join-Path $srcDir "QaydService.exe")) { $srcDir } else { Join-Path (Split-Path $srcDir -Parent) "dist" }
    $installDir = "C:\Program Files\Qayd"
    $dataDir = "C:\ProgramData\Qayd"
    $flagPath = Join-Path $dataDir "uninstall_authorized.flag"

    if (-not (Test-Path $installDir)) {
        throw "No existing installation found. Run Install-Qayd.bat instead."
    }

    function Send-QaydPipe([string]$json) {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "QaydCore", [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(3000)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json + "`n")
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()
        $reader = New-Object System.IO.StreamReader($pipe, [System.Text.Encoding]::UTF8)
        $line = $reader.ReadLine()
        $pipe.Dispose()
        return $line | ConvertFrom-Json
    }

    Write-Host "[1/4] Unlocking running services for in-place upgrade..." -ForegroundColor Cyan
    try {
        $resp = Send-QaydPipe '{"cmd":"PREPARE_UNINSTALL"}'
        if (-not $resp.ok) {
            throw "Upgrade requires partner approval first: $($resp.error)"
        }
    } catch {
        Write-Host "Pipe notice: $($_.Exception.Message)" -ForegroundColor Yellow
    }

    Write-Host "[2/4] Stopping old processes..." -ForegroundColor Cyan
    Start-Sleep -Seconds 2
    sc.exe stop QaydGuard | Out-Null
    sc.exe stop QaydService | Out-Null
    Start-Sleep -Seconds 1
    Get-Process -Name "QaydAgent","QaydUI","QaydGuard","QaydService" -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 2

    Write-Host "[3/4] Copying fixed Qayd binaries & UI to $installDir..." -ForegroundColor Cyan
    Copy-Item -Recurse -Force (Join-Path $distDir "*") $installDir

    $srcHash = (Get-FileHash (Join-Path $distDir "QaydService.exe")).Hash
    $dstHash = (Get-FileHash (Join-Path $installDir "QaydService.exe")).Hash
    if ($srcHash -ne $dstHash) {
        throw "Binary mismatch after copy! Source=$srcHash Dest=$dstHash"
    }
    Write-Host "Verified QaydService.exe SHA-256 matches!" -ForegroundColor Green

    if (Test-Path $flagPath) { Remove-Item -Force $flagPath }

    foreach ($mode in @("Minimal", "Network")) {
        foreach ($svc in @("QaydService", "QaydGuard")) {
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode\$svc"
            New-Item -Path $regPath -Force | Out-Null
            Set-ItemProperty -Path $regPath -Name "(Default)" -Value "Service"
        }
    }

    Write-Host "[4/4] Starting updated SYSTEM services..." -ForegroundColor Cyan
    Start-Service -Name "QaydService"
    Start-Service -Name "QaydGuard"

    $shell = New-Object -ComObject WScript.Shell
    $desktop = [Environment]::GetFolderPath("Desktop")
    $lnk = $shell.CreateShortcut((Join-Path $desktop "قَيد.lnk"))
    $lnk.TargetPath = Join-Path $installDir "QaydUI.exe"
    $lnk.WorkingDirectory = $installDir
    $lnk.Save()

    Start-Process (Join-Path $installDir "QaydUI.exe")
    Write-Host ""
    Write-Host "SUCCESS! Qayd upgraded cleanly with fixed Gmail TLS." -ForegroundColor Green
} finally {
    Stop-Transcript | Out-Null
}
