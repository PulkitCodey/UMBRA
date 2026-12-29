# Releases and updates
**Publish:** raise `VERSION`, commit, push the tag `vX.Y.Z`.

**Update a PC** (admin PowerShell): `& "$env:ProgramFiles\UMBRA\app\Update.ps1" -Repo owner/name`

- Each release has the app files, `manifest.json`, the signed `umbra.cat`, the installer and `SHA256SUMS.txt`.
- Only files whose hash changed are downloaded.
- Trust comes from the signed catalog and the pinned certificate, not the manifest. Downgrades are refused.
- `C:\ChangeLedger\config.json`, logs and account are never replaced. `sysmon.xml` is reapplied by setup.
- Certificate renewal changes the thumbprint: ship that release as a full installer.
- Recovery: if an update is interrupted, run the latest installer.

**Silent use:** `UMBRA-Setup-x.y.z.exe /AllUsers /S` · `Uninstall.exe /AllUsers /S` (logs are kept).
`/CurrentUser` adds shortcuts only and needs the machine install, because logging requires administrator rights.

**Signing:** repository secrets `WINDOWS_PFX_BASE64` and `WINDOWS_PFX_PASSWORD`. Many public certificates now keep keys in hardware or a cloud service; then replace the import step and `sign.ps1` with that provider's signer.
