<#
.SYNOPSIS
    Download GoFlow2 (NetFlow v5/v9, IPFIX and sFlow decoder) for the ADIS flow collector.

.DESCRIPTION
    Downloads the official Windows build of GoFlow2 from the project's GitHub releases
    (https://github.com/netsampler/goflow2, BSD-3-Clause), checks it against the SHA-256 digest
    pinned below and stores it in <project>\.adis\goflow2. Nothing is installed or registered
    and no firewall rule is created: the ADIS flow collector (adis-flow-collector) starts this
    executable itself, listening only on the addresses in config\flow_collector.toml.

    To use another version, pass -Version and the SHA-256 digest that GitHub publishes for that
    release asset (-Sha256).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\goflow2\windows\goflow2-setup.ps1
#>
param(
    [string]$Version = '2.2.7',
    # SHA-256 of goflow2-2.2.7-windows-amd64.exe as published by GitHub for the release asset.
    [string]$Sha256 = '900d2bf50571b13921a0e2383406644c8c84fdc24ab24b5fcd743132e750a60e'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$home_ = Join-Path $projectRoot '.adis\goflow2'
$name = "goflow2-$Version-windows-amd64.exe"
$target = Join-Path $home_ $name

New-Item -ItemType Directory -Force -Path $home_ | Out-Null
if (Test-Path $target) {
    $actual = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -eq $Sha256.ToLowerInvariant()) {
        Write-Host "GoFlow2 $Version is already present and verified: $target"
        return
    }
    Remove-Item $target -Force
}

$url = "https://github.com/netsampler/goflow2/releases/download/v$Version/$name"
$partial = "$target.download"
Write-Host "Downloading $url ..."
Invoke-WebRequest -Uri $url -OutFile $partial -UseBasicParsing
$actual = (Get-FileHash -Path $partial -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $Sha256.ToLowerInvariant()) {
    Remove-Item $partial -Force
    throw "SHA-256 mismatch for $name (got $actual): the download was rejected and deleted."
}
Move-Item $partial $target
Write-Host "SHA-256 verified. GoFlow2 $Version is in $target"
