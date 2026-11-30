# The Windows installer moved to installers\windows\install.ps1 (3.5.0).
# This stub keeps old commands working: inside a checkout it runs the new
# one, alone (downloaded by its old URL) it prints the new command.
$ErrorActionPreference = 'Stop'
$new = Join-Path $PSScriptRoot 'installers\windows\install.ps1'
if (Test-Path -LiteralPath $new) {
    & $new @args
    exit $LASTEXITCODE
}
Write-Host 'Yükleyici taşındı: installers\windows\install.ps1' -ForegroundColor Yellow
Write-Host '  iwr https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/windows/install.ps1 -OutFile install.ps1'
Write-Host '  powershell -ExecutionPolicy Bypass -File install.ps1'
exit 1
