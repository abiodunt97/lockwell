# Lockwell's own steps in the Windows installer.
#
# The Tauri NSIS bundler includes this file (bundle.windows.nsis.installerHooks) through the
# hooks.nsh that scripts/build-installer.ps1 writes. That file defines 2 values first:
#
#   LOCKWELL_WINFSP_MSI      the full path of the WinFsp installer the setup program carries
#   LOCKWELL_WINFSP_VERSION  its version, for the question the setup program asks
#
# What this file adds to Tauri's installer:
#
# - Before installing: the install folder must be in Program Files, where only administrators
#   can write. Anywhere else (a folder on D:\, for example) another account could usually
#   replace Lockwell's programs, which see every password. Its path must also use only ASCII
#   characters, because java.exe reads its paths in the ANSI code page
#   (packaging/windows/README.md).
# - Before installing and before uninstalling: Lockwell mustn't run from the install folder.
#   Its controller (lockwell.exe) and the Java worker it starts serve the unlocked items, and
#   replacing or deleting them would cut off files that are open. The user can let the setup
#   program lock every item and stop Lockwell, or stop there.
# - Before uninstalling: says once that locked items stay locked and what opens them.
# - After installing: WinFsp, when it's missing and the user says yes. ADR-008: a driver is
#   never installed without asking. Then Lockwell's File Explorer entries, for the user who is
#   signed in. The setup program runs as administrator and Lockwell refuses that, so it starts
#   "lockwell-desktop.exe register-shell" as that user.
# - After uninstalling: those entries go again, for the user who uninstalls, but only when
#   they open this copy of Lockwell.

# The installer and uninstaller share the app's silver ground and dark ink.
# Tauri includes this file before Modern UI declares the wizard pages.
!define MUI_BGCOLOR "EBF0F5"
!define MUI_TEXTCOLOR "0B1621"
# Above the install folder. The Install button is off for any other folder (.onVerifyInstDir).
!define MUI_DIRECTORYPAGE_TEXT_TOP "Lockwell goes in Program Files, where only administrators can change its programs. To choose another folder in Program Files, click Browse."

!include LogicLib.nsh
!include Win\RestartManager.nsh

!define /ifndef ERROR_MORE_DATA 234
!define /ifndef SHCNE_ASSOCCHANGED 0x08000000
# Where register-shell writes, below HKCU. Tests point it at a throwaway key.
!define /ifndef LOCKWELL_CLASSES "Software\Classes"
# How long Lockwell gets to lock every item and stop, and how often it's asked meanwhile. It
# refuses while a lock, restore or password change is still being undone.
!define /ifndef LOCKWELL_STOP_WAIT_SECS 30
!define /ifndef LOCKWELL_STOP_AGAIN_SECS 10

# $R9 = 1 when Lockwell's controller or its Java runtime runs from $INSTDIR, else 0. The
# Restart Manager finds every process that runs those files, another user's included.
# Changes $0 to $3 and $R8.
!macro LOCKWELL_CHECK_RUNNING
  StrCpy $R9 0
  !insertmacro RestartManager_StartSession $R8
  ${If} $R8 != ""
    !insertmacro RestartManager_RegisterFile $R8 "$INSTDIR\lockwell.exe"
    ${If} $0 = 0
      !insertmacro RestartManager_RegisterFile $R8 "$INSTDIR\runtime\bin\java.exe"
    ${EndIf}
    ${If} $0 = 0
      # ERROR_MORE_DATA: at least 1 process uses the files.
      System::Call 'RSTRTMGR::RmGetList(i R8, *i .r1, *i 0 r2, p 0, *i .r3) i .r0'
      ${If} $0 = ${ERROR_MORE_DATA}
        StrCpy $R9 1
      ${EndIf}
    ${EndIf}
    !insertmacro RestartManager_EndSession $R8
  ${EndIf}
!macroend

# Closes the Lockwell app that runs from $INSTDIR. While it's open it starts the controller
# again, every few seconds. Changes $0 and $R8.
!macro LOCKWELL_CLOSE_APP
  !insertmacro RestartManager_StartSession $R8
  ${If} $R8 != ""
    !insertmacro RestartManager_RegisterFile $R8 "$INSTDIR\${MAINBINARYNAME}.exe"
    ${If} $0 = 0
      !insertmacro RestartManager_Shutdown $R8
    ${EndIf}
    !insertmacro RestartManager_EndSession $R8
  ${EndIf}
!macroend

# Asks the Lockwell in $INSTDIR to lock every item and stop, as the signed-in user, and doesn't
# wait. With --unattended the controller keeps what the locks have to say (changes that didn't
# reach storage, for example), and the app shows it the next time it opens: nobody reads this
# window. A lockwell.exe from before that option answers with exit code 2, and gets the older
# command. The setup program can't see the exit code of a program it starts as the user, so
# cmd.exe does. Changes $0.
!macro LOCKWELL_ASK_TO_STOP
  nsis_tauri_utils::RunAsUser "$SYSDIR\cmd.exe" `/D /S /C ""$INSTDIR\lockwell.exe" shutdown --unattended & if errorlevel 2 if not errorlevel 3 "$INSTDIR\lockwell.exe" shutdown"`
  Pop $0
!macroend

# Carries on once Lockwell doesn't run from $INSTDIR. When it does, the user chooses: Yes
# locks every item and stops Lockwell, No stops the setup program. Closing the app stops an
# operation it runs, and Lockwell then undoes it. A silent run always stops.
!macro LOCKWELL_WAIT_UNTIL_STOPPED
  !insertmacro LOCKWELL_CHECK_RUNNING
  ${If} $R9 = 1
    ${IfNot} ${Cmd} `MessageBox MB_YESNO|MB_ICONEXCLAMATION "Lockwell is running, and some items may be unlocked.$\r$\n$\r$\nClick Yes to lock every item and stop Lockwell. Save your work in files from Lockwell drives first. A lock, restore or password change that's still running is stopped and undone.$\r$\n$\r$\nClick No to stop here." /SD IDNO IDYES`
      Abort "Lockwell is still running. Nothing was changed."
    ${EndIf}
    !insertmacro LOCKWELL_STOP
  ${EndIf}
!macroend

# Stops Lockwell, or the setup program when the user gives up.
!macro LOCKWELL_STOP
  ${Do}
    !insertmacro LOCKWELL_CLOSE_APP
    DetailPrint "Locking every item and stopping Lockwell"
    ${For} $R7 1 ${LOCKWELL_STOP_WAIT_SECS}
      IntOp $0 $R7 % ${LOCKWELL_STOP_AGAIN_SECS}
      ${If} $0 = 1
        !insertmacro LOCKWELL_ASK_TO_STOP
      ${EndIf}
      Sleep 1000
      !insertmacro LOCKWELL_CHECK_RUNNING
      ${IfThen} $R9 = 0 ${|} ${Break} ${|}
    ${Next}
    ${IfThen} $R9 = 0 ${|} ${ExitDo} ${|}
    ${IfNot} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Lockwell couldn't stop yet.$\r$\n$\r$\nIf a file from a Lockwell drive is still open, close it. If a lock, restore or password change was running, Lockwell is still undoing it, which can take a few minutes.$\r$\n$\r$\nThen click Retry." /SD IDCANCEL IDRETRY`
      Abort "Lockwell is still running. Nothing was changed."
    ${EndIf}
  ${Loop}
!macroend

# $R9 = 1 when $INSTDIR is a folder in Program Files, with ".." parts resolved, else 0. A short
# (8.3) name isn't recognised, so it counts as elsewhere. Changes $0 to $3.
!macro LOCKWELL_CHECK_IN_PROGRAM_FILES
  StrCpy $R9 0
  System::Call 'kernel32::GetFullPathNameW(w "$INSTDIR", i ${NSIS_MAX_STRLEN}, w .r0, p 0) i .r1'
  ${If} $1 > 0
  ${AndIf} $1 < ${NSIS_MAX_STRLEN}
    !insertmacro LOCKWELL_CHECK_IS_INSIDE "$PROGRAMFILES64\"
    !insertmacro LOCKWELL_CHECK_IS_INSIDE "$PROGRAMFILES32\"
  ${EndIf}
!macroend

# $R9 = 1 when the path in $0 is longer than FOLDER, which ends in "\", and starts with it.
!macro LOCKWELL_CHECK_IS_INSIDE FOLDER
  StrLen $2 "${FOLDER}"
  StrCpy $3 $0 $2
  ${If} $3 == "${FOLDER}"
  ${AndIf} $0 != "${FOLDER}"
    StrCpy $R9 1
  ${EndIf}
!macroend

# NSIS calls this for every folder the user types or picks. Abort turns the Install button off.
Function .onVerifyInstDir
  Push $0
  Push $1
  Push $2
  Push $3
  Push $R9
  !insertmacro LOCKWELL_CHECK_IN_PROGRAM_FILES
  StrCpy $0 $R9
  Pop $R9
  Pop $3
  Pop $2
  Pop $1
  ${If} $0 = 0
    Pop $0
    Abort
  ${EndIf}
  Pop $0
FunctionEnd

# The same check again before anything is copied, for a silent run (/S /D=) and an update of a
# Lockwell that was installed elsewhere. Refusing is the simple, safe way: an access list set on
# a folder doesn't help when its parent belongs to someone else, or the disk has none (exFAT).
!macro LOCKWELL_REQUIRE_PROGRAM_FILES
  !insertmacro LOCKWELL_CHECK_IN_PROGRAM_FILES
  ${If} $R9 = 0
    # The installer made the folder already. This only removes an empty one.
    SetOutPath "$TEMP"
    RMDir "$INSTDIR"
    MessageBox MB_OK|MB_ICONEXCLAMATION "Lockwell can only be installed in Program Files.$\r$\n$\r$\nIn other folders, another account on this computer could usually replace its programs, and they see every password you type.$\r$\n$\r$\nRun this setup program again and keep the folder it suggests, $PROGRAMFILES64\Lockwell." /SD IDOK
    Abort "The install folder isn't in Program Files. Nothing was changed."
  ${EndIf}
!macroend

# Said once, before anything is removed. An update and a silent run don't ask.
!macro LOCKWELL_CONFIRM_UNINSTALL
  ${If} $UpdateMode <> 1
  ${AndIf} $PassiveMode <> 1
    ${IfNot} ${Cmd} `MessageBox MB_OKCANCEL|MB_ICONINFORMATION "Your locked items stay locked. To open them later, you need Lockwell or Cryptomator, and their passwords.$\r$\n$\r$\nIf a lock, restore or password change was interrupted, finish it first: click Cancel, open Lockwell and go to Recovery. Only this computer can finish it.$\r$\n$\r$\nClick OK to uninstall Lockwell." /SD IDOK IDOK`
      Abort "Nothing was changed."
    ${EndIf}
  ${EndIf}
!macroend

# Stops when $INSTDIR has a character outside ASCII (code page 20127). WC_NO_BEST_FIT_CHARS
# (0x400) stops an accented letter from turning into the letter without its accent, which
# would let it through.
!macro LOCKWELL_CHECK_ASCII_PATH
  System::Call 'kernel32::WideCharToMultiByte(i 20127, i 0x400, w "$INSTDIR", i -1, m .r1, i ${NSIS_MAX_STRLEN}, p 0, *i 0 r2) i .r0'
  ${If} $0 = 0
  ${OrIf} $2 <> 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "Choose another folder for Lockwell. Its path can only use English letters (A to Z), digits, spaces and common symbols, because Java can't read other characters there.$\r$\n$\r$\nThe folder the setup program suggests, $PROGRAMFILES64\Lockwell, works." /SD IDOK
    Abort "The install folder's path has a character Java can't read. Nothing was changed."
  ${EndIf}
!macroend

# WinFsp keeps its folder in the 32-bit registry view, as Lockwell's Java worker reads it.
!macro LOCKWELL_OFFER_WINFSP
  ClearErrors
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\WinFsp" "InstallDir"
  ${If} ${Errors}
  ${OrIf} $0 == ""
    ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONQUESTION "Lockwell needs WinFsp to unlock items. WinFsp is a free driver from winfsp.dev that shows your unlocked files as a drive.$\r$\n$\r$\nInstall WinFsp ${LOCKWELL_WINFSP_VERSION} now?$\r$\n$\r$\nWithout it, you can lock items but not unlock them. To install it later, run this setup program again." /SD IDNO IDYES`
      InitPluginsDir
      File "/oname=$PLUGINSDIR\winfsp.msi" "${LOCKWELL_WINFSP_MSI}"
      DetailPrint "Installing WinFsp ${LOCKWELL_WINFSP_VERSION}"
      StrCpy $1 "-1"
      ExecWait '"$SYSDIR\msiexec.exe" /i "$PLUGINSDIR\winfsp.msi" /passive /norestart' $1
      Delete "$PLUGINSDIR\winfsp.msi"
      ${If} $1 = 3010
        MessageBox MB_OK|MB_ICONINFORMATION "WinFsp is installed. Restart your computer before you unlock an item." /SD IDOK
      ${ElseIf} $1 <> 0
        MessageBox MB_OK|MB_ICONEXCLAMATION "WinFsp wasn't installed (error $1).$\r$\n$\r$\nYou can lock items, but you can't unlock them until WinFsp is installed. Run this setup program again to try again, or get WinFsp from winfsp.dev." /SD IDOK
      ${EndIf}
    ${Else}
      DetailPrint "WinFsp wasn't installed. Lockwell can lock items but not unlock them."
    ${EndIf}
  ${EndIf}
!macroend

# "Lock folder..." and "Lock file..." in File Explorer, and Lockwell as the app for locked items,
# for the signed-in user. It runs as that user, so it doesn't wait.
!macro LOCKWELL_REGISTER_SHELL
  nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" "register-shell"
  Pop $0
  ${If} $0 <> 0
    DetailPrint "Couldn't add Lockwell to File Explorer. Run $\"$INSTDIR\lockwell.exe$\" register-shell to add it."
  ${EndIf}
!macroend

# Deletes HKCU\KEY when it has no subkeys and no values, the default value included.
# Changes $0 and $1.
!macro LOCKWELL_DELETE_KEY_IF_EMPTY KEY
  ClearErrors
  ReadRegStr $0 HKCU "${KEY}" ""
  ${If} ${Errors}
    EnumRegKey $0 HKCU "${KEY}" 0
    EnumRegValue $1 HKCU "${KEY}" 0
    ${If} $0 == ""
    ${AndIf} $1 == ""
      DeleteRegKey HKCU "${KEY}"
    ${EndIf}
  ${EndIf}
!macroend

# Lockwell's values in an extension key, as crates/platform-api/src/registry.rs removes them:
# the OpenWithProgids entry, and the default value and Content Type when they still hold
# Lockwell's data. Keys left empty go too.
!macro LOCKWELL_REMOVE_EXTENSION EXT PROGID MIME
  DeleteRegValue HKCU "${LOCKWELL_CLASSES}\.${EXT}\OpenWithProgids" "${PROGID}"
  !insertmacro LOCKWELL_DELETE_KEY_IF_EMPTY "${LOCKWELL_CLASSES}\.${EXT}\OpenWithProgids"
  ReadRegStr $0 HKCU "${LOCKWELL_CLASSES}\.${EXT}" ""
  ${If} $0 == "${PROGID}"
    DeleteRegValue HKCU "${LOCKWELL_CLASSES}\.${EXT}" ""
  ${EndIf}
  ReadRegStr $0 HKCU "${LOCKWELL_CLASSES}\.${EXT}" "Content Type"
  ${If} $0 == "${MIME}"
    DeleteRegValue HKCU "${LOCKWELL_CLASSES}\.${EXT}" "Content Type"
  ${EndIf}
  !insertmacro LOCKWELL_DELETE_KEY_IF_EMPTY "${LOCKWELL_CLASSES}\.${EXT}"
!macroend

# The registration "register-shell" wrote (packaging/windows/README.md, "What gets written"),
# when it opens this copy of Lockwell. A Lockwell elsewhere, such as a build of its own,
# keeps its entries.
!macro LOCKWELL_UNREGISTER_SHELL
  ReadRegStr $0 HKCU "${LOCKWELL_CLASSES}\Lockwell.ProtectedFolder\shell\open\command" ""
  StrCpy $1 "$\"$INSTDIR\${MAINBINARYNAME}.exe$\""
  StrLen $2 $1
  StrCpy $3 $0 $2
  ${If} $3 == $1
    DeleteRegKey HKCU "${LOCKWELL_CLASSES}\Lockwell.ProtectedFolder"
    DeleteRegKey HKCU "${LOCKWELL_CLASSES}\Lockwell.ProtectedFile"
    DeleteRegKey HKCU "${LOCKWELL_CLASSES}\Directory\shell\Lockwell.Lock"
    DeleteRegKey HKCU "${LOCKWELL_CLASSES}\*\shell\Lockwell.LockFile"
    !insertmacro LOCKWELL_REMOVE_EXTENSION "lwfolder" "Lockwell.ProtectedFolder" "application/x-lockwell-folder"
    !insertmacro LOCKWELL_REMOVE_EXTENSION "lwfile" "Lockwell.ProtectedFile" "application/x-lockwell-file"
    System::Call 'shell32::SHChangeNotify(i ${SHCNE_ASSOCCHANGED}, i 0, p 0, p 0)'
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro LOCKWELL_REQUIRE_PROGRAM_FILES
  !insertmacro LOCKWELL_CHECK_ASCII_PATH
  !insertmacro LOCKWELL_WAIT_UNTIL_STOPPED
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro LOCKWELL_OFFER_WINFSP
  !insertmacro LOCKWELL_REGISTER_SHELL
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro LOCKWELL_CONFIRM_UNINSTALL
  !insertmacro LOCKWELL_WAIT_UNTIL_STOPPED
!macroend

# An update (/UPDATE) installs the new version right after, which registers again.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    !insertmacro LOCKWELL_UNREGISTER_SHELL
  ${EndIf}
!macroend
