# Source -> dist\release. Signs when $env:UMBRA_THUMBPRINT is set.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$version = (Get-Content "$root\VERSION").Trim()
$dist = "$root\dist"; $app = "$dist\app"; $out = "$dist\release"
Remove-Item $dist -Recurse -Force -ErrorAction SilentlyContinue
New-Item $app, $out -ItemType Directory | Out-Null
Copy-Item "$root\src\*.py", "$root\src\*.ps1", "$root\config\*" $app
Set-Content "$app\version.txt" $version
Set-Content "$app\publisher.txt" "$env:UMBRA_THUMBPRINT"
$sign = [bool]$env:UMBRA_THUMBPRINT
if ($sign) { & "$PSScriptRoot\sign.ps1" (Get-ChildItem "$app\*.ps1").FullName }
New-FileCatalog -Path $app -CatalogFilePath "$dist\umbra.cat" -CatalogVersion 2.0 | Out-Null
if ($sign) { & "$PSScriptRoot\sign.ps1" "$dist\umbra.cat" }
$files = Get-ChildItem $app | ForEach-Object { @{ name = $_.Name; sha256 = (Get-FileHash $_.FullName).Hash } }
@{ version = $version; files = $files } | ConvertTo-Json -Depth 3 | Set-Content "$out\manifest.json"
$flags = @("/DVERSION=$version", "/DSTAGE=$dist", "/DOUT=$out\UMBRA-Setup-$version.exe")
if ($sign) { $flags += '/DSIGN' }
& "${env:ProgramFiles(x86)}\NSIS\makensis.exe" $flags "$root\installer\umbra.nsi"
if ($LASTEXITCODE) { throw 'makensis failed' }
Copy-Item "$app\*", "$dist\umbra.cat" $out
Get-ChildItem $out -File | ForEach-Object { "$((Get-FileHash $_.FullName).Hash.ToLower())  $($_.Name)" } |
    Set-Content "$out\SHA256SUMS.txt"
