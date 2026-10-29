# Runs the isolated ADIS dashboard demo until this terminal is stopped.
# -Database test (default): the disposable adis_test PostgreSQL container.
# -Database configured: the database in .env, where the running pipeline writes, read
#  through the same loopback account (dry-run, lab mode off).
# -Role viewer (default) | analyst | admin: the role the local account is mapped to. Only
#  admin may connect networks, train, activate models and control services.
# -ControlWorker: also run the control worker (python -m apps.control_worker), which
#  executes the console's control jobs on this host. Training and registry jobs run in the
#  fusion image against the database in .env, like the pipeline itself.
param(
    [ValidateSet('test', 'configured')][string]$Database = 'test',
    [ValidateSet('viewer', 'analyst', 'admin')][string]$Role = 'viewer',
    [switch]$ControlWorker
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$demoRoot = Join-Path $projectRoot '.verification\demo'
$authPath = Join-Path $demoRoot 'auth.json'
$pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
$nextPath = Join-Path $projectRoot 'frontend\node_modules\next\dist\bin\next'
$nodePath = (Get-Command node.exe -ErrorAction Stop).Source

if (-not (Test-Path -LiteralPath $authPath)) { throw 'Run python scripts/setup_local_demo.py first.' }
if (-not (Test-Path -LiteralPath $pythonPath)) { throw 'Install the Python workspace in .venv first.' }
if (-not (Test-Path -LiteralPath $nextPath)) { throw 'Run npm ci in frontend first.' }
foreach ($port in 54321, 8001, 3000) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "Port $port is already in use. Stop the current demo before starting another."
    }
}

$account = Get-Content -LiteralPath $authPath -Raw | ConvertFrom-Json
if ($Database -eq 'test') {
    $passwordLine = Get-Content -LiteralPath (Join-Path $projectRoot '.env') |
        Where-Object { $_ -match '^TEST_POSTGRES_PASSWORD=' } | Select-Object -First 1
    if (-not $passwordLine) { throw 'TEST_POSTGRES_PASSWORD is missing from .env.' }
    $dbPassword = [System.Uri]::EscapeDataString(
        $passwordLine.Substring('TEST_POSTGRES_PASSWORD='.Length)
    )
    $env:APP_ENV = 'test'
} else {
    # The demo Auth fixture runs only in development or test.
    $env:APP_ENV = 'development'
}
$env:ADIS_DEMO_AUTH_CONFIG = $authPath
$auth = Start-Process -FilePath $pythonPath -ArgumentList '-m', 'apps.demo_auth' `
    -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $demoRoot 'auth.log') `
    -RedirectStandardError (Join-Path $demoRoot 'auth.err.log')

try {
    if ($Database -eq 'test') {
        $env:SUPABASE_DB_URL = "postgresql+asyncpg://adis_test:$dbPassword@127.0.0.1:55432/adis_test"
        $env:DB_SSL_MODE = 'disable'
    }
    $env:JWT_ISSUER = 'http://127.0.0.1:54321/auth/v1'
    $env:JWT_AUDIENCE = 'authenticated'
    $env:RESPONSE_OPERATORS = ConvertTo-Json -InputObject @{ $account.subject = $Role } -Compress
    $env:DRY_RUN = 'true'
    $env:RESPONSE_LAB_MODE = 'false'
    $env:RESPONSE_ENABLED_ACTIONS = 'monitor,alert'
    $env:RESPONSE_AUTOMATIC_ACTIONS = 'monitor,alert'
    $api = Start-Process -FilePath $pythonPath -ArgumentList '-m', 'apps.operator_api' `
        -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $demoRoot 'api.log') `
        -RedirectStandardError (Join-Path $demoRoot 'api.err.log')

    $worker = $null
    if ($ControlWorker) {
        $worker = Start-Process -FilePath $pythonPath -ArgumentList '-m', 'apps.control_worker' `
            -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $demoRoot 'worker.log') `
            -RedirectStandardError (Join-Path $demoRoot 'worker.err.log')
    }

    $frontendRoot = Join-Path $projectRoot 'frontend'
    $web = Start-Process -FilePath $nodePath `
        -ArgumentList $nextPath, 'dev', '--hostname', '127.0.0.1' `
        -WorkingDirectory $frontendRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $demoRoot 'web.log') `
        -RedirectStandardError (Join-Path $demoRoot 'web.err.log')

    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if ($auth.HasExited -or $api.HasExited -or $web.HasExited) {
            throw 'A demo process exited. Check .verification/demo/*.err.log.'
        }
        try {
            $authReady = (Invoke-WebRequest 'http://127.0.0.1:54321/health' -UseBasicParsing).StatusCode -eq 200
            $webReady = (Invoke-WebRequest 'http://127.0.0.1:3000/login' -UseBasicParsing).StatusCode -eq 200
            $apiReady = [bool](Get-NetTCPConnection -LocalPort 8001 -State Listen -ErrorAction SilentlyContinue)
            if ($authReady -and $webReady -and $apiReady) { break }
        } catch {
            # Services are still starting.
        }
        Start-Sleep -Seconds 1
    }
    if (-not ($authReady -and $webReady -and $apiReady)) { throw 'The local demo did not become ready.' }
    Write-Host 'ADIS local demo is running at http://127.0.0.1:3000/'
    Write-Host "Credentials: $(Join-Path $demoRoot 'credentials.txt') (role: $Role)"
    if ($worker) { Write-Host 'Control worker running (log: .verification/demo/worker.log).' }
    Write-Host 'Keep this terminal open. Press Ctrl+C to stop the demo.'
    while (-not ($auth.HasExited -or $api.HasExited -or $web.HasExited -or ($worker -and $worker.HasExited))) {
        Start-Sleep -Seconds 2
    }
    throw 'A demo process exited. Check .verification/demo/*.err.log.'
} finally {
    foreach ($process in @($web, $api, $auth, $worker)) {
        if ($process -and -not $process.HasExited) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
