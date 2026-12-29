; makensis /DVERSION=x.y.z /DSTAGE=<dir> /DOUT=<exe> [/DSIGN] umbra.nsi
Unicode true
SetDateSave off
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\UMBRA"
!define PS "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
!define MULTIUSER_EXECUTIONLEVEL Highest
!define MULTIUSER_MUI
!define MULTIUSER_INSTALLMODE_COMMANDLINE            ; /AllUsers or /CurrentUser
!define MULTIUSER_INSTALLMODE_INSTDIR "UMBRA"
!define MULTIUSER_USE_PROGRAMFILES64
!include MultiUser.nsh
!include MUI2.nsh

Name "UMBRA"
OutFile "${OUT}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "UMBRA"
VIAddVersionKey CompanyName "UMBRA"
VIAddVersionKey FileDescription "UMBRA Setup"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey LegalCopyright "UMBRA"

; signing hooks: NSIS passes the finished file as %1
!ifdef SIGN
  !uninstfinalize 'pwsh -NoProfile -File "${__FILEDIR__}\..\scripts\sign.ps1" "%1"' = 0
  !finalize 'pwsh -NoProfile -File "${__FILEDIR__}\..\scripts\sign.ps1" "%1"' = 0
!endif

!define MUI_ICON "umbra.ico"
!define MUI_UNICON "umbra.ico"
!insertmacro MULTIUSER_PAGE_INSTALLMODE
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetRegView 64
  !insertmacro MULTIUSER_INIT
FunctionEnd
Function un.onInit
  SetRegView 64
  !insertmacro MULTIUSER_UNINIT
FunctionEnd

Function Fail
  SetErrorLevel 2
  Abort "Setup did not finish."
FunctionEnd

Section
  ${If} $MultiUser.InstallMode == "AllUsers"
    StrCpy $INSTDIR "$PROGRAMFILES64\UMBRA"          ; fixed: it must be admin-only
    SetOutPath "$INSTDIR\app"
    File "${STAGE}\app\*.*"
    SetOutPath "$INSTDIR"
    File "${STAGE}\umbra.cat"
    File "umbra.ico"
    StrCpy $2 ""
    IfSilent 0 +2
      StrCpy $2 "-Quiet"
    ExecWait '"${PS}" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\app\Setup.ps1" $2' $0
    StrCmp $0 0 +2
      Call Fail
  ${Else}
    ; per user = shortcuts only; the privileged launcher stays in Program Files
    IfFileExists "$PROGRAMFILES64\UMBRA\app\Open-Umbra.ps1" +2
      Call Fail
    SetOutPath "$INSTDIR"
    File "umbra.ico"
  ${EndIf}
  StrCpy $1 '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PROGRAMFILES64\UMBRA\app\Open-Umbra.ps1"'
  CreateShortcut "$DESKTOP\UMBRA.lnk" "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" "$1" "$INSTDIR\umbra.ico"
  CreateShortcut "$SMPROGRAMS\UMBRA.lnk" "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" "$1" "$INSTDIR\umbra.ico"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr SHCTX "${KEY}" "DisplayName" "UMBRA"
  WriteRegStr SHCTX "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr SHCTX "${KEY}" "DisplayIcon" "$INSTDIR\umbra.ico"
  WriteRegStr SHCTX "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe" /$MultiUser.InstallMode'
  WriteRegStr SHCTX "${KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /$MultiUser.InstallMode /S'
SectionEnd

Section Uninstall
  ${If} $MultiUser.InstallMode == "AllUsers"
    ExecWait `"${PS}" -NoProfile -Command "Unregister-ScheduledTask ChangeLedger-* -Confirm:$$false"`
    MessageBox MB_YESNO|MB_DEFBUTTON2 "Also delete logs and account in C:\ChangeLedger?" /SD IDNO IDNO +2
      RMDir /r "C:\ChangeLedger"
    RMDir /r "$INSTDIR\app"
    RMDir /r "$INSTDIR\staging"
    Delete "$INSTDIR\umbra.cat"
  ${EndIf}
  Delete "$DESKTOP\UMBRA.lnk"
  Delete "$SMPROGRAMS\UMBRA.lnk"
  Delete "$INSTDIR\umbra.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey SHCTX "${KEY}"
SectionEnd
