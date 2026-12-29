# Starts the viewer elevated (if needed), then opens it in your normal browser
param([switch]$Server)
if ($Server) {
    $py = (Get-Content 'C:\ChangeLedger\app\python.txt').Trim()
    & $py 'C:\ChangeLedger\app\viewer.py'
    exit
}
function Listening { try { (New-Object Net.Sockets.TcpClient('127.0.0.1', 8765)).Close(); $true } catch { $false } }
if (-not (Listening)) {
    Start-Process powershell -Verb RunAs -WindowStyle Minimized -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Server"
    foreach ($i in 1..40) { if (Listening) { break }; Start-Sleep -Milliseconds 500 }
}
Start-Process 'http://127.0.0.1:8765'
