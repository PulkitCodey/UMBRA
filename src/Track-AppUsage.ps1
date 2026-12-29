# Samples the foreground window once (process name + title, never window contents) and appends a CSV row.
# Scheduled to run once a minute; low-resolution app-usage, not a keylogger.
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class CLWin {
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
}
"@ -ErrorAction SilentlyContinue
$h = [CLWin]::GetForegroundWindow()
if ($h -eq [IntPtr]::Zero) { exit }
$sb = New-Object System.Text.StringBuilder 512
[CLWin]::GetWindowText($h, $sb, 512) | Out-Null
[uint32]$procId = 0
[CLWin]::GetWindowThreadProcessId($h, [ref]$procId) | Out-Null
$proc = (Get-Process -Id $procId -ErrorAction SilentlyContinue).ProcessName
if (-not $proc) { exit }
$title = ($sb.ToString() -replace '[,\r\n]', ' ').Trim()
$csv = 'C:\ChangeLedger\inbox\appusage.csv'
if ((Test-Path $csv) -and (Get-Item $csv).Length -gt 5MB) { Move-Item $csv "$csv.old" -Force }
"$([DateTime]::UtcNow.ToString('s')),$proc,$title" | Add-Content -Encoding utf8 $csv
