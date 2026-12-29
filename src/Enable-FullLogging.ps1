#Requires -RunAsAdministrator
# Process starts with command lines, plus the content of every PowerShell script block
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
wevtutil sl Security /ms:209715200
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:104857600
# Lock/unlock, plug-and-play (USB) and file-change auditing
foreach ($g in '0CCE921C','0CCE921D','0CCE9248') { auditpol /set /subcategory:"{$g-69AE-11D9-BED3-505054503030}" /success:enable }
# Record writes, deletes and permission changes (not reads) in each user's main folders
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions','ContainerInherit,ObjectInherit','None','Success')
foreach ($dir in Get-Item C:\Users\*\Desktop, C:\Users\*\Documents, C:\Users\*\Downloads -ErrorAction SilentlyContinue) {
  try { $acl = Get-Acl $dir.FullName -Audit; $acl.AddAuditRule($rule); Set-Acl $dir.FullName $acl; "Auditing $($dir.FullName)" }
  catch { Write-Warning "$($dir.FullName): $($_.Exception.Message)" }
}
