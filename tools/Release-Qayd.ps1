# Builds, packages, and cryptographically signs a Qayd release ready for GitHub Releases.
# Compatible with Windows PowerShell 5.1 & PowerShell 7+.
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\Release-Qayd.ps1 -Version "2.1.0" -Notes "تحديثات وتحسينات جديدة"
param(
    [Parameter(Mandatory=$true)][string]$Version,
    [string]$Notes = "تحديثات وتحسينات عامة لبرنامج قَيد.",
    [string]$NotesFile = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$privPath = Join-Path $root "secrets\qayd_update_private.key"
if (-not (Test-Path $privPath)) {
    throw "Missing signing private key: $privPath. Run tools\Generate-SigningKey.ps1 first."
}

$cleanVer = $Version.TrimStart('v', 'V')
if (-not [string]::IsNullOrWhiteSpace($NotesFile) -and (Test-Path $NotesFile)) {
    $Notes = [System.IO.File]::ReadAllText($NotesFile, [System.Text.Encoding]::UTF8)
}

if (-not $SkipBuild) {
    Write-Host "[1/4] Running full build.ps1..."
    & (Join-Path $root "build.ps1")
}

$releaseDir = Join-Path $root "dist\release"
New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null

$payloadZipSrc = Join-Path $root "build\qayd_payload.zip"
$setupSrc = Join-Path $root "Qayd-Setup.exe"
if (-not (Test-Path $payloadZipSrc)) { throw "Missing $payloadZipSrc" }
if (-not (Test-Path $setupSrc)) { throw "Missing $setupSrc" }

Write-Host "[2/4] Preparing release artifacts in $releaseDir..."
$updateZipDst = Join-Path $releaseDir "Qayd-Update.zip"
$setupDst = Join-Path $releaseDir "Qayd-Setup.exe"
Copy-Item -Force $payloadZipSrc $updateZipDst
Copy-Item -Force $setupSrc $setupDst

$zipBytes = [System.IO.File]::ReadAllBytes($updateZipDst)
$sha = [System.Security.Cryptography.SHA256]::Create()
$hashBytes = $sha.ComputeHash($zipBytes)
$sha.Dispose()
$hashHex = ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()

Write-Host "[3/4] Writing & signing qayd-manifest.json (ECDSA P-256 IEEE P1363)..."
$manifestObj = [ordered]@{
    version = $cleanVer
    zipName = "Qayd-Update.zip"
    zipSize = [int64]$zipBytes.Length
    zipSha256 = $hashHex
    notes = $Notes
}
$manifestJson = ($manifestObj | ConvertTo-Json -Depth 4)
$manifestPath = Join-Path $releaseDir "qayd-manifest.json"
$manifestBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($manifestJson)
[System.IO.File]::WriteAllBytes($manifestPath, $manifestBytes)

$privBlob = [Convert]::FromBase64String((Get-Content -Raw $privPath).Trim())
$cngKey = [System.Security.Cryptography.CngKey]::Import($privBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
$ecdsa = New-Object System.Security.Cryptography.ECDsaCng($cngKey)
$ecdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
# ECDsaCng.SignData outputs raw IEEE P1363 (64-byte r || s) matching Windows BCryptVerifySignature!
$sigBytes = $ecdsa.SignData($manifestBytes)
$ecdsa.Dispose()
$cngKey.Dispose()

if ($sigBytes.Length -ne 64) {
    throw "Unexpected ECDSA signature length: $($sigBytes.Length)"
}

$sigB64 = [Convert]::ToBase64String($sigBytes)
$sigPath = Join-Path $releaseDir "qayd-manifest.sig"
[System.IO.File]::WriteAllText($sigPath, $sigB64, [System.Text.Encoding]::ASCII)

Write-Host "[4/4] Release v$cleanVer signed successfully!"
Write-Host "Upload ALL 4 files below to GitHub Release tag v${cleanVer}:"
Write-Host "  1. $setupDst"
Write-Host "  2. $updateZipDst"
Write-Host "  3. $manifestPath"
Write-Host "  4. $sigPath"
