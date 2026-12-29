param([string]$Out = 'C:\ChangeLedger\baseline')
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
function Save($data, $name) { $data | Export-Csv "$Out\$name" -NoTypeInformation -Encoding UTF8 }

Save (Get-CimInstance Win32_Service | Where-Object Name -notmatch '_[0-9a-f]{4,8}$' | ForEach-Object {
  $exe = if ($_.PathName -match '^\s*"([^"]+)"') { $matches[1] } elseif ($_.PathName -match '^(.+?\.exe)') { $matches[1] }
  if ($exe) { $exe = [Environment]::ExpandEnvironmentVariables($exe) -replace '^\\SystemRoot\\', "$env:SystemRoot\" }
  $sig = if ($exe -and (Test-Path -LiteralPath $exe)) { $s = Get-AuthenticodeSignature -LiteralPath $exe; "$($s.Status) $($s.SignerCertificate.Subject)" }
  [pscustomobject]@{Key=$_.Name; StartType=$_.StartMode; Path=$_.PathName; Account=$_.StartName; Signature=$sig}
}) 'services.csv'

Save (Get-ScheduledTask | ForEach-Object {
  [pscustomobject]@{Key="$($_.TaskPath)$($_.TaskName)"; Enabled=($_.State -ne 'Disabled'); User=$_.Principal.UserId; RunLevel=$_.Principal.RunLevel
    Actions=(($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments) $($_.ClassId)".Trim() }) -join ' | ')}
}) 'tasks.csv'

Save (Get-CimInstance Win32_StartupCommand | ForEach-Object {
  [pscustomobject]@{Key="$($_.Location)|$($_.User)|$($_.Name)"; Command=$_.Command}
}) 'startup.csv'

$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName | ForEach-Object {
  [pscustomobject]@{Key="$($_.DisplayName) [$($_.PSChildName)]"; Version=$_.DisplayVersion; Publisher=$_.Publisher} })
$apps += @(Get-AppxPackage -AllUsers | ForEach-Object { [pscustomobject]@{Key="$($_.Name) [Store]"; Version=$_.Version; Publisher=$_.Publisher} })
Save ($apps | Sort-Object Key -Unique) 'software.csv'

$watch = @("$env:windir\System32\drivers\etc\hosts", "$env:ProgramData\ssh\*", "C:\Users\*\.ssh\*",
  "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*",
  "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*",
  "C:\Users\*\Documents\*PowerShell\*profile.ps1")
Save ($watch | ForEach-Object { Get-ChildItem $_ -File -Force -ErrorAction SilentlyContinue } | ForEach-Object {
  [pscustomobject]@{Key=$_.FullName; SHA256=(Get-FileHash -LiteralPath $_.FullName -ErrorAction SilentlyContinue).Hash; Size=$_.Length}
}) 'files.csv'

$polText = (auditpol /get /category:* /r) -join "`n"
Save (@([pscustomobject]@{Key="Local audit policy"; SHA256=(Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($polText)))).Hash})) 'policy.csv'
Set-Content "$Out\policy.txt" $polText -Encoding UTF8

$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('s')
@{boot=$boot; taken=(Get-Date).ToUniversalTime().ToString('s')} | ConvertTo-Json | Set-Content "$Out\meta.json" -Encoding ASCII
