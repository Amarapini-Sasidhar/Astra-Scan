; ============================================================
;  Astra-Scan — Inno Setup Installer Script
;  Installs to C:\Program Files\Astra-Scan (64-bit, admin install).
;  Logs and runtime cache stay in per-user %LOCALAPPDATA%\Astra-Scan\.
;  Prerequisites:
;    Inno Setup 6.x  https://jrsoftware.org/isinfo.php
;
;  Build with:
;    iscc installer\Astra-Scan-Setup.iss
;  or via the helper script:
;    .\installer\build-installer.ps1
; ============================================================

#define MyAppName        "Astra-Scan"
#define MyAppVersion     "0.2.0"
#define MyAppPublisher   "Astra-Scan"
#define MyAppURL         "https://astra-scan.local"
#define MyAppExeName     "Astra-Scan.exe"
#define MyAppExeId       "Astra-Scan.exe"
#define SourceDir        "..\dist\Astra-Scan"
#define MyAppDescription "Web Vulnerability Scanner"

; ─── Setup ───────────────────────────────────────────────────
[Setup]
; Unique GUID — never change this or Windows will treat re-installs as new apps
AppId={{A8F8B9D8-4E65-4F46-9C55-A57A20260615}

AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/support
AppUpdatesURL={#MyAppURL}/downloads
AppCopyright=Copyright (C) 2024-2026 {#MyAppPublisher}

; ---- Install location (Program Files, 64-bit) ---------------
; Installs to C:\Program Files\Astra-Scan — same as VS Code, Chrome, 7-Zip.
DefaultDirName={commonpf64}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes

; ---- Privileges ---------------------------------------------
; Admin required to write to Program Files and HKLM registry.
PrivilegesRequired=admin

; ---- Platform -----------------------------------------------
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

; ---- Output -------------------------------------------------
OutputDir=output
OutputBaseFilename=Astra-Scan-Setup-{#MyAppVersion}
SetupIconFile=..\desktop\astra-scan.ico

; ---- Compression --------------------------------------------
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes

; ---- Appearance ---------------------------------------------
WizardStyle=modern
WizardSizePercent=120
DisableWelcomePage=no

; ---- Version resource (EXE Properties > Details) -----------
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCopyright=Copyright (C) 2024-2026 {#MyAppPublisher}

; ---- Upgrade handling ---------------------------------------
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
UsePreviousAppDir=yes
UsedUserAreasWarning=no

; ─── Languages ───────────────────────────────────────────────
[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

; ─── Tasks ───────────────────────────────────────────────────
[Tasks]
Name: "desktopicon"; \
  Description: "Create a &desktop shortcut"; \
  GroupDescription: "Additional shortcuts:"; \
  Flags: unchecked

; ─── Files ───────────────────────────────────────────────────
[Files]
Source: "{#SourceDir}\*"; \
  DestDir: "{app}"; \
  Flags: ignoreversion recursesubdirs createallsubdirs

; ─── Icons / Shortcuts ───────────────────────────────────────
[Icons]
; All-users Start Menu (visible to every account on the PC)
Name: "{commonprograms}\{#MyAppName}"; \
  Filename: "{app}\{#MyAppExeName}"; \
  WorkingDir: "{app}"; \
  Comment: "{#MyAppDescription}"

; Optional Desktop shortcut
Name: "{autodesktop}\{#MyAppName}"; \
  Filename: "{app}\{#MyAppExeName}"; \
  WorkingDir: "{app}"; \
  Comment: "{#MyAppDescription}"; \
  Tasks: desktopicon

; ─── Registry ────────────────────────────────────────────────
[Registry]
; App Paths in HKLM — system-wide, Windows resolves exe by name for all users
; (same as how Chrome, VS Code, 7-Zip register themselves)
Root: HKLM; \
  Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{#MyAppExeId}"; \
  ValueType: string; ValueName: ""; \
  ValueData: "{app}\{#MyAppExeName}"; \
  Flags: uninsdeletekey

Root: HKLM; \
  Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{#MyAppExeId}"; \
  ValueType: string; ValueName: "Path"; \
  ValueData: "{app}"; \
  Flags: uninsdeletekey

Root: HKLM; \
  Subkey: "SOFTWARE\{#MyAppPublisher}\{#MyAppName}"; \
  ValueType: string; ValueName: "InstallDir"; \
  ValueData: "{app}"; \
  Flags: uninsdeletekey

Root: HKLM; \
  Subkey: "SOFTWARE\{#MyAppPublisher}\{#MyAppName}"; \
  ValueType: string; ValueName: "Version"; \
  ValueData: "{#MyAppVersion}"; \
  Flags: uninsdeletekey

Root: HKLM; \
  Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{{A8F8B9D8-4E65-4F46-9C55-A57A20260615}_is1"; \
  ValueType: string; ValueName: "UninstallString"; \
  ValueData: """{app}\unins000.exe"" /SILENT"; \
  Flags: uninsdeletekey

; ─── Run after install ───────────────────────────────────────
[Run]
Filename: "{app}\{#MyAppExeName}"; \
  Description: "Launch {#MyAppName}"; \
  Flags: nowait postinstall skipifsilent

; ─── Uninstall cleanup ───────────────────────────────────────
[UninstallDelete]
; Remove logs folder
Type: filesandordirs; Name: "{localappdata}\{#MyAppName}\logs"

; ─── Custom Code ─────────────────────────────────────────────
[Code]

// ── Upgrade detection ──────────────────────────────────────
function GetUninstallString(): String;
var
  sUnInstPath: String;
  sUnInstallString: String;
begin
  sUnInstPath := ExpandConstant(
    'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#emit SetupSetting("AppId")}_is1');
  sUnInstallString := '';
  if not RegQueryStringValue(HKCU, sUnInstPath, 'UninstallString', sUnInstallString) then
    RegQueryStringValue(HKLM, sUnInstPath, 'UninstallString', sUnInstallString);
  Result := sUnInstallString;
end;

function IsUpgrade(): Boolean;
begin
  Result := (GetUninstallString() <> '');
end;

function UnInstallOldVersion(): Integer;
var
  sUnInstallString: String;
  iResultCode: Integer;
begin
  Result := 0;
  sUnInstallString := GetUninstallString();
  if sUnInstallString <> '' then begin
    sUnInstallString := RemoveQuotes(sUnInstallString);
    if Exec(sUnInstallString, '/SILENT /NORESTART /SUPPRESSMSGBOXES', '',
            SW_HIDE, ewWaitUntilTerminated, iResultCode) then
      Result := iResultCode
    else
      Result := 1;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then begin
    if IsUpgrade() then begin
      UnInstallOldVersion();
    end;
  end;
end;

// ── User-data cleanup on uninstall ────────────────────────
var
  UninstallCleanData: Boolean;

function IsVerySilent(): Boolean;
var
  i: Integer;
begin
  Result := False;
  for i := 1 to ParamCount do begin
    if CompareText(ParamStr(i), '/VERYSILENT') = 0 then begin
      Result := True;
      Break;
    end;
  end;
end;

function InitializeUninstall(): Boolean;
var
  Form: TSetupForm;
  PromptLabel: TLabel;
  CleanCheckBox: TNewCheckBox;
  OKButton, CancelButton: TNewButton;
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/F /IM Astra-Scan.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := True; // Default to proceed for silent installations
  UninstallCleanData := False;

  if IsVerySilent() then begin
    Exit;
  end;

  Result := False; // Default to cancel if closed or aborted

  // Create custom confirmation form
  Form := CreateCustomForm(ScaleX(420), ScaleY(150), False, False);
  Form.Caption := 'Uninstall Astra-Scan';
  Form.Position := poScreenCenter;
  Form.BorderStyle := bsDialog;

  // Prompt Label
  PromptLabel := TLabel.Create(Form);
  PromptLabel.Parent := Form;
  PromptLabel.Left := ScaleX(20);
  PromptLabel.Top := ScaleY(20);
  PromptLabel.Width := Form.ClientWidth - ScaleX(40);
  PromptLabel.Height := ScaleY(40);
  PromptLabel.AutoSize := False;
  PromptLabel.WordWrap := True;
  PromptLabel.Caption := 'Are you sure you want to completely remove Astra-Scan and all of its components?';

  // Checkbox
  CleanCheckBox := TNewCheckBox.Create(Form);
  CleanCheckBox.Parent := Form;
  CleanCheckBox.Left := ScaleX(20);
  CleanCheckBox.Top := ScaleY(65);
  CleanCheckBox.Width := Form.ClientWidth - ScaleX(40);
  CleanCheckBox.Caption := 'Also remove all Astra-Scan scan history, reports, and settings';
  CleanCheckBox.Checked := False;

  // OK (Uninstall) Button
  OKButton := TNewButton.Create(Form);
  OKButton.Parent := Form;
  OKButton.Width := ScaleX(90);
  OKButton.Height := ScaleY(25);
  OKButton.Left := Form.ClientWidth - ScaleX(210);
  OKButton.Top := Form.ClientHeight - ScaleY(40);
  OKButton.Caption := '&Uninstall';
  OKButton.ModalResult := mrOk;
  OKButton.Default := True;

  // Cancel Button
  CancelButton := TNewButton.Create(Form);
  CancelButton.Parent := Form;
  CancelButton.Width := ScaleX(90);
  CancelButton.Height := ScaleY(25);
  CancelButton.Left := Form.ClientWidth - ScaleX(110);
  CancelButton.Top := Form.ClientHeight - ScaleY(40);
  CancelButton.Caption := 'Cancel';
  CancelButton.ModalResult := mrCancel;

  if Form.ShowModal() = mrOk then begin
    Result := True;
    UninstallCleanData := CleanCheckBox.Checked;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDataPath: String;
begin
  if CurUninstallStep = usPostUninstall then begin
    if UninstallCleanData then begin
      AppDataPath := ExpandConstant('{localappdata}\{#MyAppName}');
      if DirExists(AppDataPath) then begin
        DelTree(AppDataPath, True, True, True);
      end;
    end;
  end;
end;

function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  Result := True;
  Exec('taskkill.exe', '/F /IM Astra-Scan.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;
