#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root = 'C:\ChangeLedger'
$py = (Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" | Sort-Object { [int]($_.Directory.Name -replace '^Python(\d+).*','$1') } | Select-Object -Last 1).FullName
# SYSTEM runs this interpreter, so it must not be user-writable
if ($py -notlike "$env:ProgramFiles\*") { throw "Install Python 'for all users' (under Program Files). Found: $py" }

# Stop before changing anything if a config file is not valid JSON
foreach ($c in "$PSScriptRoot\config.json", "$root\config.json") {
  if (Test-Path $c) { try { Get-Content $c -Raw | ConvertFrom-Json | Out-Null } catch { throw "Invalid JSON in $c" } }
}
function Check($step) { if ($LASTEXITCODE) { throw "$step failed (exit $LASTEXITCODE)" } }
New-Item -ItemType Directory -Force $root | Out-Null
# users can write in inbox: remove it first so the recursive icacls cannot follow a planted junction
if (Test-Path "$root\inbox") { cmd /c rmdir /s /q "$root\inbox" }
icacls $root /setowner '*S-1-5-32-544' /T /Q | Out-Null
Check 'Setting the folder owner'
icacls $root /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /Q | Out-Null
Check 'Locking down folder permissions'
if (Get-ChildItem $root) { icacls "$root\*" /reset /T /Q | Out-Null }
New-Item -ItemType Directory -Force "$root\app" | Out-Null
Copy-Item "$PSScriptRoot\*.py", "$PSScriptRoot\*.ps1" "$root\app" -Force
Set-Content "$root\app\python.txt" $py
if (-not (Test-Path "$root\config.json")) { Copy-Item "$PSScriptRoot\config.json" $root }
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
foreach ($l in 'Microsoft-Windows-PrintService/Operational') { wevtutil sl $l /e:true 2>$null }

# App sampling must run in your own session (SYSTEM cannot see the desktop), so it gets a narrow write area
New-Item -ItemType Directory -Force "$root\inbox" | Out-Null
icacls "$root\inbox" /grant '*S-1-5-32-545:(OI)(CI)M' /Q | Out-Null
Check 'Opening the inbox'
Set-Content "$root\inbox\.keep" 'keeps the folder non-empty'
icacls "$root\inbox\.keep" /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' /Q | Out-Null
icacls "$root\app\Track-AppUsage.ps1" /grant '*S-1-5-32-545:RX' /Q | Out-Null
Check 'Allowing the sampler to run'

foreach ($d in 'baseline','boot') {
  if ($d -eq 'boot' -or -not (Test-Path "$root\$d\meta.json")) { & "$root\app\Snapshot.ps1" -Out "$root\$d" }
}
if (-not (Test-Path "$root\baseline\software.csv")) { Copy-Item "$root\boot\software.csv" "$root\baseline" }
$every = { param($m) New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $m) }
$jobs = @{ collect = (& $every 5); drift = (& $every 60); app = (& $every 1); boot = (New-ScheduledTaskTrigger -AtStartup) }
foreach ($j in $jobs.Keys) {
  $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $root\app\Run.ps1 -Mode $j"
  $s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
  $who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  if ($j -eq 'app') {
    $who = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
    $a = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File $root\app\Track-AppUsage.ps1"
  }
  Register-ScheduledTask "ChangeLedger-$j" -Action $a -Trigger $jobs[$j] -Settings $s -Principal $who -Force | Out-Null
}
Write-Host "Installed. View (elevated): python $root\app\viewer.py"
