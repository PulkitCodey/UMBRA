# Sign (SHA-256 + RFC 3161) and verify. Needs $env:UMBRA_THUMBPRINT.
param([Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Files)
$ErrorActionPreference = 'Stop'
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\signtool.exe" |
    Sort-Object FullName | Select-Object -Last 1
& $signtool sign /sha1 $env:UMBRA_THUMBPRINT /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $Files
if ($LASTEXITCODE) { throw 'Signing failed' }
& $signtool verify /pa /tw $Files
if ($LASTEXITCODE) { throw 'Verification failed' }
