; Inno Setup script for RADAR: installs for the current user only, no administrator rights.
; Built by packaging/build.ps1:  ISCC /DAppVersion=1.0.0 packaging\radar.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{57D5ACF4-9066-4DD4-993D-02728CD26DD8}
AppName=RADAR
AppVersion={#AppVersion}
AppVerName=RADAR {#AppVersion}
AppPublisher=The RADAR authors
AppPublisherURL=https://github.com/EXepCion/RADAR
AppSupportURL=https://github.com/EXepCion/RADAR/issues
AppComments=Risky Activity Data Analyzer and Reporter, for Microsoft Entra ID
VersionInfoVersion={#AppVersion}
VersionInfoDescription=RADAR setup
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\RADAR
DisableDirPage=yes
DefaultGroupName=RADAR
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=RADAR-{#AppVersion}-setup
SetupIconFile=build\radar.ico
UninstallDisplayIcon={app}\RADAR.exe
UninstallDisplayName=RADAR
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; RADAR holds this while it runs: the installer asks to close it before replacing files
AppMutex=Local\RADAR.instance
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Start RADAR when I sign in to Windows"; GroupDescription: "Options:"

[Files]
Source: "..\dist\RADAR\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; an example of a check of your own, inactive until renamed (kept on uninstall like the rest of your data)
Source: "..\templates\example_plugin.py"; DestDir: "{localappdata}\RADAR\plugins"; DestName: "_example_plugin.py.txt"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
Name: "{userprograms}\RADAR"; Filename: "{app}\RADAR.exe"; Comment: "Risky Activity Data Analyzer and Reporter, for Microsoft Entra ID"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RADAR"; ValueData: """{app}\RADAR.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\RADAR.exe"; Description: "Start RADAR now"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
{ RADAR's own "Update now" starts this installer silently with /UPDATE=1 /RELAUNCH="<its RADAR.exe>" as the
  last thing it does while it closes. Without those two switches nothing here does anything: an install by hand
  is as it always was. }

function InitializeSetup(): Boolean;
var
  Waited: Integer;
begin
  { RADAR is closing at this moment. Wait for it to be gone: this runs before Setup's own "RADAR is running"
    check, which in a silent install does not wait but gives up. }
  if ExpandConstant('{param:UPDATE|0}') = '1' then begin
    Waited := 0;
    while CheckForMutexes('Local\RADAR.instance') and (Waited < 120) do begin
      Sleep(500);
      Waited := Waited + 1;
    end;
    Log(Format('Update: waited %d ms for RADAR to close', [Waited * 500]));
  end;
  Result := True;
end;

procedure DeinitializeSetup();
var
  Exe: String;
  ResultCode, Waited: Integer;
begin
  { Start RADAR again - after an install that worked and after one that did not (then it is the old version, which
    says so). The path is handed over because the program folder is not known here when Setup ends early. }
  Exe := ExpandConstant('{param:RELAUNCH|}');
  if (Exe <> '') and (CompareText(ExtractFileName(Exe), 'RADAR.exe') = 0) and FileExists(Exe) then begin
    { A RADAR that is still closing (Setup gave up waiting for it) would only be handed the start and then end:
      nothing would be running. Give it another minute to be gone first. }
    Waited := 0;
    while CheckForMutexes('Local\RADAR.instance') and (Waited < 120) do begin
      Sleep(500);
      Waited := Waited + 1;
    end;
    if Exec(Exe, '', ExtractFileDir(Exe), SW_SHOWNORMAL, ewNoWait, ResultCode) then
      Log('Update: RADAR started again')
    else
      Log(Format('Update: RADAR could not be started again (%d)', [ResultCode]));
  end;
end;

[Messages]
; Your settings, alerts and the sign-in history stay in %LOCALAPPDATA%\RADAR when RADAR is removed.
ConfirmUninstall=Remove RADAR from this PC?%n%nYour settings, alerts and the stored sign-in history in %LOCALAPPDATA%\RADAR are kept. Delete that folder yourself if you want them gone.
