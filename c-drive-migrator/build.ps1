$ErrorActionPreference = "Stop"

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "csc.exe not found at $csc"
}

$outExe = Join-Path $PSScriptRoot "c-drive-migrator.exe"
$srcFile = Join-Path $PSScriptRoot "Program.cs"

& $csc /nologo /optimize+ /platform:anycpu /target:exe /out:$outExe $srcFile
if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

Write-Host "Built standalone executable: $outExe"
