<#
.SYNOPSIS
    Add random development secrets for the ADIS database and read API to the project's .env file.

.DESCRIPTION
    Only variables that are missing are added; existing values are never changed. The values are
    random (32 bytes, URL-safe base64) and are not printed. .env is excluded from source control
    (.gitignore). Use real secret management for anything beyond a local development computer.
#>
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$envFile = Join-Path $projectRoot '.env'
$names = @(
    'ADIS_DB_SUPERUSER_PASSWORD', 'ADIS_DB_MIGRATOR_PASSWORD', 'ADIS_DB_INGEST_PASSWORD',
    'ADIS_DB_READONLY_PASSWORD', 'ADIS_API_READ_KEY', 'ADIS_API_AUTH_READ_KEY'
)
$existing = @{}
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*([A-Z0-9_]+)\s*=') { $existing[$Matches[1]] = $true }
    }
}
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$added = @()
foreach ($name in $names) {
    if ($existing.ContainsKey($name)) { continue }
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $value = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    Add-Content -Path $envFile -Value "$name=$value" -Encoding Ascii
    $added += $name
}
if ($added) { Write-Host "Added to .env: $($added -join ', ')" } else { Write-Host '.env already has all ADIS secrets; nothing changed.' }
