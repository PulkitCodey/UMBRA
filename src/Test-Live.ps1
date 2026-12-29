#Requires -RunAsAdministrator
# Creates a harmless demand-start service (never started), collects twice, expects exactly one 7045 row.
$name = "CLTest$(Get-Random)"
sc.exe create $name binPath= C:\Windows\System32\cmd.exe start= demand | Out-Null
try {
  Start-Sleep 3
  foreach ($i in 1,2) {
    & C:\ChangeLedger\app\Run.ps1 -Mode collect
    if ($LASTEXITCODE) { Write-Warning "collector exit code $LASTEXITCODE" }
  }
  $n = python -c "import sqlite3;print(sqlite3.connect(r'C:\ChangeLedger\changes.db').execute('select count(*) from events where event_id=7045 and summary like ?',('%$name%',)).fetchone()[0])"
  $chain = python -c "import sys;sys.path.insert(0,r'C:\ChangeLedger\app');import ledger;print(len(ledger.verify(ledger.connect())))"
  if ($n -eq '1' -and $chain -eq '0') { 'PASS' } else { $failed = $true; "FAIL: $n rows for the test service, $chain chain problems" }
} finally { sc.exe delete $name | Out-Null }
if ($failed) { exit 1 }
