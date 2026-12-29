param([ValidateSet('collect','drift','boot','app')][string]$Mode = 'collect')
if ($Mode -eq 'app') { & "$PSScriptRoot\Track-AppUsage.ps1"; exit }
$root = 'C:\ChangeLedger'
$py = (Get-Content "$root\app\python.txt").Trim()
# Appends to run-<Mode>.log, keeping one older copy once it passes 1 MB
$log = "$root\run-$Mode.log"
if ((Test-Path $log) -and (Get-Item $log).Length -gt 1MB) { Move-Item $log "$log.old" -Force }
function Log($text) { Add-Content $log "$([DateTime]::UtcNow.ToString('s'))Z $text" -Encoding UTF8 }
Log "start $Mode"
try {
  if ($Mode -eq 'boot')  { & "$root\app\Snapshot.ps1" -Out "$root\boot" }
  if ($Mode -eq 'drift') { & "$root\app\Snapshot.ps1" -Out "$root\current" }
} catch { Log "snapshot failed: $_"; exit 3 }
$extra = if ($Mode -eq 'drift') { '--drift' }
& $py -I -c "import sys; sys.path.insert(0, r'$root\app'); sys.argv+=sys.argv[1:]; import collector; sys.exit(collector.main())" $extra 2>&1 | Out-File $log -Append -Encoding utf8
$code = $LASTEXITCODE
Log "exit $code (0 ok, 1 channel failed, 2 skipped: already running)"
exit $code
