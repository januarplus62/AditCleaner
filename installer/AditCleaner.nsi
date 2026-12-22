; Adit Cleaner — NSIS 3 installer script
; Build (Windows or Linux):  makensis -DVERSION=0.5.0 -DPUBLISH=..\publish installer/AditCleaner.nsi
; Input : publish\ (output of: dotnet publish src\AditCleaner.App -c Release -r win-x64 -o publish)
; Output: dist\AditCleanerSetup.exe
; Silent install: AditCleanerSetup.exe /S     Silent uninstall: "%ProgramFiles%\Adit Cleaner\Uninstall.exe" /S

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.6.0"
!endif
!ifndef PUBLISH
  !define PUBLISH "..\publish"
!endif
!ifndef OUTDIR
  !define OUTDIR "..\dist"
!endif

!define APPNAME   "Adit Cleaner"
!define APPEXE    "AditCleaner.exe"
!define PUBLISHER "Adit Cleaner"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\AditCleaner"
!define TASKS     "QuickScan FullScan SecurityAudit JunkScan Updates NetworkWatch SystemChanges HardwareHealth RealtimeMonitor"

Name "${APPNAME} ${VERSION}"
OutFile "${OUTDIR}\AditCleanerSetup.exe"
InstallDir "$PROGRAMFILES64\Adit Cleaner"
InstallDirRegKey HKLM "${UNINSTKEY}" "InstallLocation"
RequestExecutionLevel admin
BrandingText "${APPNAME} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APPNAME}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${APPNAME} Setup"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "LegalCopyright" "${PUBLISHER}"

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"

!define MUI_ICON "..\src\AditCleaner.App\Assets\AditCleaner.ico"
!define MUI_UNICON "..\src\AditCleaner.App\Assets\AditCleaner.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APPEXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Jalankan Adit Cleaner"
!define MUI_FINISHPAGE_RUN_FUNCTION RunAsUser

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_COMPONENTS
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "Indonesian"
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Adit Cleaner membutuhkan Windows 64-bit."
    Abort
  ${EndIf}
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Adit Cleaner membutuhkan Windows 10 versi 2004 atau Windows 11."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

; Start the app without administrator rights (the installer itself runs elevated).
Function RunAsUser
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\${APPEXE}"'
FunctionEnd

!macro StopRunning
  ; Close the app and the background monitor so their files can be replaced or removed.
  DetailPrint "Menutup Adit Cleaner yang sedang berjalan…"
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM ${APPEXE}'
  Pop $0
  Sleep 800
!macroend

Section "Adit Cleaner (wajib)" SecMain
  SectionIn RO
  !insertmacro StopRunning
  SetOutPath "$INSTDIR"
  File "${PUBLISH}\${APPEXE}"
  File "${PUBLISH}\questpdf_fonts_lato.br"
  File /oname=README.md "..\README.md"
  SetOutPath "$INSTDIR\rules"
  File "${PUBLISH}\rules\signatures.json"
  SetOutPath "$INSTDIR\rules\yara"
  File "${PUBLISH}\rules\yara\*.yar"
  SetOutPath "$INSTDIR\docs"
  File "..\docs\*.md"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu (all users)
  SetShellVarContext all
  CreateDirectory "$SMPROGRAMS\${APPNAME}"
  CreateShortcut "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk" "$INSTDIR\${APPEXE}" "" "$INSTDIR\${APPEXE}" 0
  CreateShortcut "$SMPROGRAMS\${APPNAME}\Uninstall ${APPNAME}.lnk" "$INSTDIR\Uninstall.exe"

  ; Apps & features entry
  WriteRegStr   HKLM "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr   HKLM "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr   HKLM "${UNINSTKEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr   HKLM "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\${APPEXE}"
  WriteRegStr   HKLM "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr   HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr   HKLM "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "EstimatedSize" 95000
SectionEnd

Section "Shortcut di Desktop" SecDesktop
  SetShellVarContext all
  CreateShortcut "$DESKTOP\${APPNAME}.lnk" "$INSTDIR\${APPEXE}" "" "$INSTDIR\${APPEXE}" 0
SectionEnd

LangString DESC_Main ${LANG_INDONESIAN} "Program Adit Cleaner, aturan deteksi bawaan (signature & YARA) dan dokumentasi."
LangString DESC_Desktop ${LANG_INDONESIAN} "Membuat shortcut Adit Cleaner di Desktop."
LangString DESC_Main ${LANG_ENGLISH} "Adit Cleaner program, built-in detection rules and documentation."
LangString DESC_Desktop ${LANG_ENGLISH} "Create a desktop shortcut."
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} $(DESC_Main)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_Desktop)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ------------------------------------------------------------------ uninstall

Section "un.Adit Cleaner (wajib)" UnSecMain
  SectionIn RO
  !insertmacro StopRunning
  Delete "$INSTDIR\${APPEXE}"
  Delete "$INSTDIR\questpdf_fonts_lato.br"
  Delete "$INSTDIR\README.md"
  RMDir /r "$INSTDIR\rules"
  RMDir /r "$INSTDIR\docs"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  SetShellVarContext all
  Delete "$DESKTOP\${APPNAME}.lnk"
  RMDir /r "$SMPROGRAMS\${APPNAME}"
  DeleteRegKey HKLM "${UNINSTKEY}"
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\AditCleaner.SecuritySuite"
SectionEnd

Section "un.Hapus jadwal & perlindungan real-time (Task Scheduler)" UnSecTasks
  ; Only Adit Cleaner's own tasks in the \AditCleaner folder are removed.
  DetailPrint "Menghapus task Adit Cleaner dari Task Scheduler…"
  StrCpy $1 "${TASKS} "
  loop:
    StrCmp $1 "" done
    StrCpy $2 0
    find:
      StrCpy $3 $1 1 $2
      StrCmp $3 " " found
      IntOp $2 $2 + 1
      Goto find
    found:
      StrCpy $4 $1 $2
      IntOp $2 $2 + 1
      StrCpy $1 $1 "" $2
      nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN "\AditCleaner\$4" /F'
      Pop $0
      Goto loop
  done:
SectionEnd

Section /o "un.Hapus juga data saya (database, laporan, log, KARANTINA)" UnSecData
  MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "Data Adit Cleaner di akun ini akan dihapus permanen, termasuk file yang sedang dikarantina (tidak bisa dipulihkan lagi).$\n$\nLanjutkan?" IDYES +2
  Goto skip
  SetShellVarContext current
  RMDir /r "$LOCALAPPDATA\AditCleaner"
  skip:
SectionEnd

LangString DESC_UnMain ${LANG_INDONESIAN} "Menghapus program, shortcut dan entri Apps & features."
LangString DESC_UnTasks ${LANG_INDONESIAN} "Menghapus jadwal scan/audit dan task perlindungan real-time milik Adit Cleaner."
LangString DESC_UnData ${LANG_INDONESIAN} "Menghapus %LOCALAPPDATA%\AditCleaner untuk akun ini. File karantina ikut terhapus permanen."
LangString DESC_UnMain ${LANG_ENGLISH} "Remove program files, shortcuts and the Apps & features entry."
LangString DESC_UnTasks ${LANG_ENGLISH} "Remove Adit Cleaner's scheduled tasks and the real-time monitor task."
LangString DESC_UnData ${LANG_ENGLISH} "Delete %LOCALAPPDATA%\AditCleaner for this account, including quarantined files."
!insertmacro MUI_UNFUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${UnSecMain} $(DESC_UnMain)
  !insertmacro MUI_DESCRIPTION_TEXT ${UnSecTasks} $(DESC_UnTasks)
  !insertmacro MUI_DESCRIPTION_TEXT ${UnSecData} $(DESC_UnData)
!insertmacro MUI_UNFUNCTION_DESCRIPTION_END
