Unicode true
RequestExecutionLevel user
ManifestDPIAware true
CRCCheck force
AllowSkipFiles off
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "x64.nsh"

!define APP "$INSTDIR\app"
!define EXE "${APP}\clash-club.exe"
!define UI_EXE "${APP}\clash-club-ui.exe"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\org.mihomo-party.clash-club.native"

Name "${PRODUCT}"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\${PRODUCT}"
VIProductVersion "${VERSION}.${BUILD}"
VIAddVersionKey "ProductName" "${PRODUCT}"
VIAddVersionKey "FileDescription" "${PRODUCT} Setup"
VIAddVersionKey "FileVersion" "${VERSION}.${BUILD}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Clash Party contributors"

!define MUI_ICON "${SOURCE}\icon.ico"
!define MUI_UNICON "${SOURCE}\icon.ico"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "${EXE}"
!define MUI_FINISHPAGE_RUN_NOTCHECKED
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

LangString CloseApp ${LANG_SIMPCHINESE} "请先从托盘退出 ${PRODUCT}，再重试。"
LangString CloseApp ${LANG_ENGLISH} "Exit ${PRODUCT} from the system tray and try again."
LangString Portable ${LANG_SIMPCHINESE} "安装目录中已有便携版数据。请先备份并移走便携版。"
LangString Portable ${LANG_ENGLISH} "Back up and move the portable copy out of this folder before installing."

!macro CheckClosed path
  ${If} ${FileExists} "${path}"
    ClearErrors
    FileOpen $0 "${path}" a
    ${If} ${Errors}
      MessageBox MB_ICONSTOP|MB_OK "$(CloseApp)" /SD IDOK
      SetErrorLevel 2
      Abort
    ${EndIf}
    FileClose $0
  ${EndIf}
!macroend

!macro CheckApp
  !insertmacro CheckClosed "${EXE}"
  !insertmacro CheckClosed "${UI_EXE}"
  !insertmacro CheckClosed "${APP}\resources\sidecar\concord.exe"
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "${PRODUCT} requires 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

Section "Install"
  SetRegView 64
  ${If} ${FileExists} "${APP}\PORTABLE"
  ${OrIf} ${FileExists} "${APP}\data-native\*.*"
    MessageBox MB_ICONSTOP|MB_OK "$(Portable)" /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  !insertmacro CheckApp
  ; The app updater replaces this child directory. Keep the uninstaller outside it.
  SetOutPath "${APP}"
  File /r "${SOURCE}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\${PRODUCT}.lnk" "${EXE}" "" "${APP}\icon.ico"
  CreateShortcut "$DESKTOP\${PRODUCT}.lnk" "${EXE}" "" "${APP}\icon.ico"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION} Build ${BUILD}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "${APP}\icon.ico"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64
  !insertmacro CheckApp
  Delete "$SMPROGRAMS\${PRODUCT}.lnk"
  Delete "$DESKTOP\${PRODUCT}.lnk"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "org.clash.club"
  ${If} $0 == '"${EXE}"'
  ${OrIf} $0 == '"${EXE}" --launch-at-login'
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "org.clash.club"
  ${EndIf}
  ; Only remove shipped files. Keep profiles, portable data and user-added files.
  Delete "${EXE}"
  Delete "${UI_EXE}"
  Delete "${APP}\icon.ico"
  Delete "${APP}\resources\LICENSE"
  Delete "${APP}\resources\service-icons-LICENSE.md"
  Delete "${APP}\resources\sidecar\concord.exe"
  Delete "${APP}\resources\sidecar\concord_tsnet.dll"
  Delete "${APP}\resources\sidecar\LICENSE"
  Delete "${APP}\resources\sidecar\THIRD_PARTY_NOTICES.md"
  Delete "${APP}\resources\files\country.mmdb"
  Delete "${APP}\resources\files\geoip.metadb"
  Delete "${APP}\resources\files\geosite.dat"
  Delete "${APP}\resources\files\geoip.dat"
  Delete "${APP}\resources\files\ASN.mmdb"
  Delete "${APP}\resources\files\Model.bin"
  RMDir "${APP}\resources\files"
  RMDir "${APP}\resources\sidecar"
  RMDir "${APP}\resources"
  RMDir "${APP}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
