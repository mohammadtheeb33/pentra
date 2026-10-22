<#
.SYNOPSIS
    Local PostgreSQL 18 for ADIS development, run natively on Windows (no Docker/WSL).

.DESCRIPTION
    setup    Download the official PostgreSQL Windows binaries (EnterpriseDB zip) once over HTTPS,
             check the pinned SHA-256, unpack into <project>\.adis\postgres.
    init     Create the data directory (UTF-8, UTC, scram-sha-256, 127.0.0.1 only) and the
             adis_db database with the roles adis_migrator, adis_ingest and adis_readonly.
             Never touches an existing data directory.
    start    Start the server in the background on 127.0.0.1 (port 5432 by default).
    stop     Stop the server (data is kept).
    status   Show whether the server is running.

    Passwords come from environment variables, or from the project's .env file (not tracked):
    ADIS_DB_SUPERUSER_PASSWORD, ADIS_DB_MIGRATOR_PASSWORD, ADIS_DB_INGEST_PASSWORD,
    ADIS_DB_READONLY_PASSWORD. deploy\postgres\new-dev-secrets.ps1 can generate them.
    The Docker setup in deploy\postgres\compose.yaml is the alternative once WSL 2 works.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 setup
    powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 init
    powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 start
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('setup', 'init', 'start', 'stop', 'status')]
    [string]$Action,
    [string]$Version = '18.6-5',
    # EnterpriseDB publishes neither a checksum nor signed executables for this zip. This is the
    # SHA-256 of the copy first downloaded over HTTPS on 2026-10-10 (384,620,317 bytes); any other
    # download is refused. Pass -Sha256 for another version.
    [string]$Sha256 = 'E2246BA91D22345BC3D017586C09EDE52D9DF180B1EEB480F050445F1CAD84E2',
    [int]$Port = 5432
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$pgHome = Join-Path $projectRoot '.adis\postgres'
$dist = Join-Path $pgHome 'pgsql'
$bin = Join-Path $dist 'bin'
$dataDir = Join-Path $pgHome 'data'
$logDir = Join-Path $pgHome 'logs'
$logFile = Join-Path $logDir 'postgresql.log'
$rolesSql = Join-Path $projectRoot 'deploy\postgres\sql\roles.sql'
$required = @('postgres.exe', 'pg_ctl.exe', 'initdb.exe', 'psql.exe', 'pg_dump.exe', 'pg_restore.exe', 'pg_isready.exe')

function Read-DotEnv {
    $values = @{}
    $path = Join-Path $projectRoot '.env'
    if (Test-Path $path) {
        foreach ($line in Get-Content $path) {
            if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$') { $values[$Matches[1]] = $Matches[2].Trim('"') }
        }
    }
    return $values
}

function Get-Secret([string]$Name) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (-not $value) { $value = (Read-DotEnv)[$Name] }
    if (-not $value) { throw "$Name is not set. Set it in .env (see .env.example) or run deploy\postgres\new-dev-secrets.ps1" }
    return $value
}

function Test-Ready {
    & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $Port -q
    return $LASTEXITCODE -eq 0
}

switch ($Action) {
    'setup' {
        New-Item -ItemType Directory -Force -Path $pgHome | Out-Null
        if (Test-Path (Join-Path $bin 'postgres.exe')) { Write-Host "PostgreSQL is already unpacked in $dist"; return }
        $name = "postgresql-$Version-windows-x64-binaries.zip"
        $url = "https://get.enterprisedb.com/postgresql/$name"
        $archive = Join-Path $pgHome $name
        if (-not (Test-Path $archive)) {
            Write-Host "Downloading $url ..."
            & curl.exe -L --fail --silent --show-error -o $archive $url
            if ($LASTEXITCODE -ne 0) { throw "Download failed (curl exit $LASTEXITCODE)." }
        }
        $actual = (Get-FileHash -Path $archive -Algorithm SHA256).Hash
        if ($actual -ne $Sha256.ToUpperInvariant()) {
            Remove-Item $archive -Force
            throw "SHA-256 mismatch for $name (got $actual): the download was rejected and deleted."
        }
        tar -xf $archive -C $pgHome
        if ($LASTEXITCODE -ne 0) { throw "Unpacking $name failed." }
        foreach ($exe in $required) {
            if (-not (Test-Path (Join-Path $bin $exe))) { throw "$exe is missing from $name." }
        }
        Remove-Item $archive -Force
        Write-Host "PostgreSQL $Version unpacked in $dist (SHA-256 verified against the pinned value)."
    }
    'init' {
        if (-not (Test-Path (Join-Path $bin 'initdb.exe'))) { throw "Run 'postgres-native.ps1 setup' first." }
        if (Test-Path (Join-Path $dataDir 'PG_VERSION')) {
            Write-Host "A data directory already exists in $dataDir; it is left unchanged."
        } else {
            New-Item -ItemType Directory -Force -Path $logDir | Out-Null
            $pwFile = Join-Path $pgHome ("pw-" + [guid]::NewGuid().ToString('N') + '.tmp')
            try {
                [IO.File]::WriteAllText($pwFile, (Get-Secret 'ADIS_DB_SUPERUSER_PASSWORD'))
                & (Join-Path $bin 'initdb.exe') -D $dataDir -U postgres "--pwfile=$pwFile" -E UTF8 `
                    --locale-provider=builtin --builtin-locale=C.UTF-8 `
                    --auth-host=scram-sha-256 --auth-local=scram-sha-256
                if ($LASTEXITCODE -ne 0) { throw "initdb failed." }
            } finally { Remove-Item $pwFile -Force -ErrorAction SilentlyContinue }
            Add-Content -Path (Join-Path $dataDir 'postgresql.conf') -Encoding Ascii -Value @(
                '', '# ADIS development settings', "listen_addresses = '127.0.0.1'", "port = $Port",
                "timezone = 'UTC'", "log_timezone = 'UTC'", "password_encryption = 'scram-sha-256'",
                'max_connections = 60', "shared_buffers = '256MB'", 'log_connections = on',
                "log_min_duration_statement = '2s'", 'log_line_prefix = ''%m [%p] %q%u@%d ''')
            @(
                '# ADIS: this computer only, password (scram-sha-256) required.',
                'host    all    all    127.0.0.1/32    scram-sha-256',
                'host    all    all    ::1/128         scram-sha-256'
            ) | Set-Content -Path (Join-Path $dataDir 'pg_hba.conf') -Encoding Ascii
            Write-Host "Data directory created in $dataDir."
        }
        $wasRunning = Test-Ready
        if (-not $wasRunning) { & $PSCommandPath start -Port $Port }
        $env:PGPASSWORD = Get-Secret 'ADIS_DB_SUPERUSER_PASSWORD'
        $env:ADIS_DB_MIGRATOR_PASSWORD = Get-Secret 'ADIS_DB_MIGRATOR_PASSWORD'
        $env:ADIS_DB_INGEST_PASSWORD = Get-Secret 'ADIS_DB_INGEST_PASSWORD'
        $env:ADIS_DB_READONLY_PASSWORD = Get-Secret 'ADIS_DB_READONLY_PASSWORD'
        try {
            & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $Port -U postgres -d postgres -q -X -f $rolesSql
            if ($LASTEXITCODE -ne 0) { throw "Creating the ADIS roles failed." }
        } finally {
            Remove-Item Env:PGPASSWORD, Env:ADIS_DB_MIGRATOR_PASSWORD, Env:ADIS_DB_INGEST_PASSWORD, Env:ADIS_DB_READONLY_PASSWORD -ErrorAction SilentlyContinue
        }
        if (-not $wasRunning) { & $PSCommandPath stop -Port $Port }
        Write-Host "Database adis_db and roles adis_migrator, adis_ingest, adis_readonly are ready. Next: adis-db upgrade"
    }
    'start' {
        if (-not (Test-Path (Join-Path $dataDir 'PG_VERSION'))) { throw "Run 'postgres-native.ps1 init' first." }
        if (Test-Ready) { Write-Host "PostgreSQL is already running on 127.0.0.1:$Port."; return }
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
        $commandLine = "`"$(Join-Path $bin 'pg_ctl.exe')`" start -D `"$dataDir`" -l `"$logFile`" -s"
        # Created through WMI so the server runs detached, without inheriting this console.
        $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = $commandLine; CurrentDirectory = $pgHome
        }
        if ($created.ReturnValue -ne 0) { throw "Starting pg_ctl failed (code $($created.ReturnValue))." }
        $deadline = (Get-Date).AddSeconds(60)
        while (-not (Test-Ready)) {
            if ((Get-Date) -gt $deadline) { throw "PostgreSQL did not accept connections within 60 s; see $logFile" }
            Start-Sleep -Milliseconds 500
        }
        Write-Host "PostgreSQL is running on 127.0.0.1:$Port (data: $dataDir, log: $logFile)."
    }
    'stop' {
        if (-not (Test-Ready)) { Write-Host 'PostgreSQL is not running.'; return }
        & (Join-Path $bin 'pg_ctl.exe') stop -D $dataDir -m fast -s
        Write-Host 'PostgreSQL stopped. Data is kept.'
    }
    'status' {
        if (Test-Path (Join-Path $bin 'pg_isready.exe')) {
            if (Test-Ready) { Write-Host "PostgreSQL is running on 127.0.0.1:$Port." } else { Write-Host 'PostgreSQL is not running.' }
        } else { Write-Host 'PostgreSQL is not set up (run setup).' }
    }
}
