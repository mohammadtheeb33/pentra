param([int]$Port = 3035)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $projectRoot '.tools/omm/node_modules/oh-my-mermaid/dist/cli.js'
Push-Location -LiteralPath $projectRoot
try {
    if (Test-Path -LiteralPath $cli) {
        & node $cli view --port $Port
    } else {
        & npm exec --yes --package=oh-my-mermaid@0.2.0 -- omm view --port $Port
    }
    if ($LASTEXITCODE -ne 0) { throw "Architecture viewer exited with code $LASTEXITCODE" }
} finally {
    Pop-Location
}
