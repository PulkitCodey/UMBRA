#Requires -RunAsAdministrator
# Download only changed files; install only if the signed catalog matches.
param([Parameter(Mandatory)][string]$Repo)     # owner/name
$ErrorActionPreference = 'Stop'
$base = "https://github.com/$Repo/releases/latest/download"
$install = "$env:ProgramFiles\UMBRA"; $stage = "$install\staging"
$pinned = (Get-Content "$install\app\publisher.txt").Trim()
if (-not $pinned) { throw 'This is an unsigned build, so updates are disabled.' }
$manifest = Invoke-RestMethod "$base/manifest.json"
$current = [version](Get-Content "$install\app\version.txt")
if ([version]$manifest.version -le $current) { return "Up to date ($current)" }
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item $stage -ItemType Directory | Out-Null
Invoke-WebRequest "$base/umbra.cat" -OutFile "$install\umbra.new.cat" -UseBasicParsing
foreach ($file in $manifest.files) {
    if ($file.name -ne (Split-Path $file.name -Leaf)) { throw 'Unsafe file name in manifest' }
    $old = "$install\app\$($file.name)"
    if ((Test-Path $old) -and (Get-FileHash $old).Hash -eq $file.sha256) { Copy-Item $old $stage }
    else { Invoke-WebRequest "$base/$($file.name)" -OutFile "$stage\$($file.name)" -UseBasicParsing }
}
$signature = Get-AuthenticodeSignature "$install\umbra.new.cat"
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $pinned) { throw 'Untrusted catalog' }
if ((Test-FileCatalog $stage -CatalogFilePath "$install\umbra.new.cat") -ne 'Valid') { throw 'Files do not match the catalog' }
if ([version](Get-Content "$stage\version.txt") -le $current) { throw 'Refusing a downgrade' }
Remove-Item "$install\app" -Recurse -Force
Rename-Item $stage app
Move-Item "$install\umbra.new.cat" "$install\umbra.cat" -Force
& powershell -NoProfile -ExecutionPolicy Bypass -File "$install\app\Setup.ps1" -Quiet
