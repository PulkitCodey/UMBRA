#Requires -RunAsAdministrator
# Downloads Microsoft Sysmon, checks Microsoft's signature, then installs or reconfigures it
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$dir = 'C:\ChangeLedger\sysmon'
New-Item -ItemType Directory -Force $dir | Out-Null
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile "$dir\Sysmon.zip" -UseBasicParsing
Expand-Archive "$dir\Sysmon.zip" $dir -Force
$exe = "$dir\Sysmon64.exe"
$sig = Get-AuthenticodeSignature $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Signature check failed' }
# Sysmon may already be here as "Sysmon64" or "Sysmon" (including the built-in Windows feature)
$found = Get-CimInstance Win32_Service | Where-Object PathName -match 'Sysmon(64a?)?\.exe' | Select-Object -First 1
if ($found) {
    $null = $found.PathName -match '^"?(.+?\.exe)'
    & $matches[1] -c "$PSScriptRoot\sysmon.xml"
}
elseif (Get-Service SysmonDrv -ErrorAction SilentlyContinue) {
    throw "A leftover Sysmon driver is blocking the install. Run `"$exe -u force`", restart the PC, then run setup again."
}
else { & $exe -accepteula -i "$PSScriptRoot\sysmon.xml" }
if ($LASTEXITCODE) { throw "Sysmon failed (exit $LASTEXITCODE)" }
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:209715200
