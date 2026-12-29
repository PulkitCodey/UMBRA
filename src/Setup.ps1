#Requires -RunAsAdministrator
param([switch]$Quiet)
# One pass: Python, ledger, logging, Sysmon
$ErrorActionPreference = 'Stop'
function Step($name, $script) {
    Write-Host "`n== $name ==" -ForegroundColor Cyan
    powershell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\$script"
    if ($LASTEXITCODE) { Write-Warning "$name did not finish (exit $LASTEXITCODE)"; $script:failed += $name }
}
$failed = @()
try {
    if (-not (Test-Path "$env:ProgramFiles\Python3*\python.exe")) {
        Write-Host 'Installing Python for all users...'
        winget install --id Python.Python.3.13 -e --scope machine --silent --accept-package-agreements --accept-source-agreements
        if (-not (Test-Path "$env:ProgramFiles\Python3*\python.exe")) { throw 'Python is missing. Install it "for all users" from python.org, then run setup again.' }
    }
    Step 'Ledger and scheduled tasks' 'Install.ps1'
    if ($failed) { throw 'The main install failed. See the messages above.' }
    Step 'Full logging' 'Enable-FullLogging.ps1'
    Step 'Sysmon (needs internet)' 'Install-Sysmon.ps1'
    if ($failed) { Write-Warning "UMBRA is installed, but check: $($failed -join ', ')" }
    else { Write-Host "`nUMBRA is ready. Use the desktop icon." -ForegroundColor Green }
    $code = 0
} catch { Write-Host $_ -ForegroundColor Red; $code = 1 }
if (-not $Quiet) { Read-Host "`nPress Enter to close" }
exit $code
