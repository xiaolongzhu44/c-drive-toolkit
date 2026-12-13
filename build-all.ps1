$ErrorActionPreference = "Stop"

Write-Host "Building c-drive-cleaner..."
& powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "c-drive-cleaner\build.ps1")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Building c-drive-migrator..."
& powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "c-drive-migrator\build.ps1")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "All tools built successfully."
