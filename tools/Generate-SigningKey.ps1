# Generates an ECDSA P-256 signing keypair for Qayd signed auto-updates (Windows PowerShell 5.1 compatible).
# - Private key stays strictly local in secrets/qayd_update_private.key (gitignored!).
# - Public key X||Y (64 raw bytes, big-endian) is written into native/common/update_pubkey.hpp.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$secretsDir = Join-Path $root "secrets"
$privPath = Join-Path $secretsDir "qayd_update_private.key"
$pubHeader = Join-Path $root "native\common\update_pubkey.hpp"

New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null

if (Test-Path $privPath) {
    Write-Host "Private key already exists at $privPath — reusing it (delete manually only to rotate keys)."
    $privBlob = [Convert]::FromBase64String((Get-Content -Raw $privPath).Trim())
    $cngKey = [System.Security.Cryptography.CngKey]::Import($privBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
} else {
    $creation = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $creation.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $cngKey = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $null, $creation)
    $privBlob = $cngKey.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
    [System.IO.File]::WriteAllText($privPath, [Convert]::ToBase64String($privBlob), [System.Text.Encoding]::ASCII)
    Write-Host "Generated NEW ECDSA P-256 private key at $privPath (NEVER commit or share this file!)."
}

$pubBlob = $cngKey.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
# BCRYPT_ECCKEY_BLOB layout: 4-byte magic + 4-byte cbKey (32) + 32-byte X + 32-byte Y = 72 bytes
if ($pubBlob.Length -ne 72) {
    throw "Unexpected ECC public blob length: $($pubBlob.Length)"
}

$rawPub = New-Object byte[] 64
[Array]::Copy($pubBlob, 8, $rawPub, 0, 64)

$bytesLines = for ($i = 0; $i -lt 64; $i += 8) {
    "    " + (($rawPub[$i..($i+7)] | ForEach-Object { "0x{0:X2}" -f $_ }) -join ", ") + ","
}
$pubHexBlock = ($bytesLines -join "`r`n").TrimEnd(',')

$header = @"
#pragma once

#include <array>
#include <cstdint>

namespace qayd::updater {

// Embedded ECDSA P-256 public key (raw 64-byte X || Y, big-endian).
// Only releases signed by the matching private key are accepted by QaydService.
inline constexpr std::array<uint8_t, 64> kUpdatePublicKeyXY = {
$pubHexBlock
};

} // namespace qayd::updater
"@

[System.IO.File]::WriteAllText($pubHeader, $header, (New-Object System.Text.UTF8Encoding($false)))
$cngKey.Dispose()
Write-Host "Wrote public key header to $pubHeader"
