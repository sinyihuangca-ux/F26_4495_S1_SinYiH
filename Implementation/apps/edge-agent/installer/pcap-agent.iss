; Inno Setup script for the PCAP Edge Agent (Windows installer users download from the website).
;
; Build (on Windows, Inno Setup 6.3+), after `go build` has produced ..\dist\pcap-agent.exe:
;   iscc /DDefaultServer=http://192.168.1.50:8080 installer\pcap-agent.iss
;   (optional) /DUploadKey=<key>   must match UPLOAD_KEY on the server. Note: anyone who has the
;                                  installer can extract the key, so it only keeps out casual misuse.
; Output: installer\Output\PcapAgent-Setup-<version>.exe
;
; What the installer does
;   1. Checks that Npcap (the packet capture driver) is installed; if not, offers its download page.
;   2. Asks for the server address, the user's User ID and a Computer ID (pre-filled from the
;      Windows computer name), and checks them with the server before installing.
;   3. Installs pcap-agent.exe and registers it as the "PCAP Edge Agent" Windows service
;      (automatic start, restarts after a crash), then starts it.
; Re-running the installer (upgrade) keeps the existing settings unless /RECONFIGURE is given.
;
; Silent install (IT / scripted):
;   PcapAgent-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /SERVER=http://192.168.1.50:8080 /USERID=oke123 /COMPUTERID=laptop_12
;   (add /RECONFIGURE to replace existing settings)
; Uninstall removes the service; the agent folder (settings + unsent captures) is deleted on request.

#define AppName "PCAP Edge Agent"
#define AppVersion "1.1.0"
#define AppPublisher "F26 4495 Project"
#define AppExe "pcap-agent.exe"
#ifndef DefaultServer
  #define DefaultServer "http://localhost:8080"
#endif
#ifndef UploadKey
  #define UploadKey ""
#endif

[Setup]
AppId={{A24DEC06-C440-4B53-AB39-2E23CB678881}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\PcapAgent
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
OutputBaseFilename=PcapAgent-Setup-{#AppVersion}
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
SetupLogging=yes
CloseApplications=no

[Files]
Source: "..\dist\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion

[UninstallRun]
Filename: "{app}\{#AppExe}"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[Code]
const
  NpcapUrl = 'https://npcap.com/#download';
  IdChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-';
  { Exit codes of `pcap-agent configure` }
  ExitNetwork = 4;

var
  SetupPage: TInputQueryWizardPage;
  ConfigMessage: String;
  Configured: Boolean;

function AgentHome: String;
begin
  Result := ExpandConstant('{commonappdata}\PcapAgent');
end;

function AlreadyConfigured: Boolean;
begin
  Result := FileExists(AgentHome + '\config.json') and
            (Pos('/RECONFIGURE', Uppercase(GetCmdTail)) = 0);
end;

function NpcapInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll'));
end;

{ IDs become folder names on the server: letters, digits, '.', '_' and '-' only. }
function ValidId(S: String): Boolean;
var
  I: Integer;
begin
  Result := (Length(S) >= 1) and (Length(S) <= 64) and (S <> '.') and (S <> '..');
  for I := 1 to Length(S) do
    if Pos(S[I], IdChars) = 0 then
      Result := False;
end;

{ Default Computer ID: the Windows computer name with any other character replaced by '-'. }
function DefaultComputerId: String;
var
  I: Integer;
begin
  Result := ExpandConstant('{computername}');
  for I := 1 to Length(Result) do
    if Pos(Result[I], IdChars) = 0 then
      Result[I] := '-';
  if Length(Result) > 64 then
    Result := Copy(Result, 1, 64);
end;

function InitializeSetup: Boolean;
var
  ErrorCode: Integer;
begin
  Result := True;
  if not NpcapInstalled then
  begin
    if WizardSilent then
      Log('Npcap is not installed; the agent will start capturing once it is installed.')
    else if MsgBox('This agent needs Npcap, the free packet capture driver used by Wireshark.' + #13#10 + #13#10 +
                   'Click Yes to open the Npcap download page. Install Npcap with its default options, ' +
                   'then run this setup again.' + #13#10 + #13#10 +
                   'Click No to continue without it (the agent will wait until Npcap is installed).',
                   mbConfirmation, MB_YESNO) = IDYES then
    begin
      ShellExec('open', NpcapUrl, '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
      Result := False;
    end;
  end;
end;

procedure InitializeWizard;
begin
  SetupPage := CreateInputQueryPage(wpWelcome,
    'Set up this computer',
    'Tell the server who this computer belongs to.',
    'Enter your User ID from the website. The Computer ID names this computer in your account; ' +
    'keep the suggested name or choose your own. Use only letters, digits, ".", "_" and "-".');
  SetupPage.Add('Server address:', False);
  SetupPage.Add('User ID:', False);
  SetupPage.Add('Computer ID:', False);
  SetupPage.Values[0] := ExpandConstant('{param:SERVER|{#DefaultServer}}');
  SetupPage.Values[1] := ExpandConstant('{param:USERID|}');
  SetupPage.Values[2] := ExpandConstant('{param:COMPUTERID|}');
  if SetupPage.Values[2] = '' then
    SetupPage.Values[2] := DefaultComputerId;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = SetupPage.ID) and AlreadyConfigured;
end;

function Clean(S: String): String;
begin
  Result := Trim(S);
  StringChangeEx(Result, '"', '', True);
end;

{ Runs `pcap-agent.exe configure` (extracted to the temp folder). Returns its exit code; Msg gets its message. }
function RunConfigure(Server, UserId, ComputerId: String; SkipCheck: Boolean; var Msg: String): Integer;
var
  ResultCode: Integer;
  Params, ResultFile: String;
  Text: AnsiString;
begin
  ExtractTemporaryFile('{#AppExe}');
  ResultFile := ExpandConstant('{tmp}\configure-result.txt');
  DeleteFile(ResultFile);
  Params := 'configure --server "' + Server + '" --user-id "' + UserId + '" --computer-id "' + ComputerId +
            '" --result-file "' + ResultFile + '"';
  if '{#UploadKey}' <> '' then
    Params := Params + ' --upload-key "{#UploadKey}"';
  if SkipCheck then
    Params := Params + ' --skip-check';
  if not Exec(ExpandConstant('{tmp}\{#AppExe}'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Msg := 'Could not start the setup step (' + SysErrorMessage(ResultCode) + ').';
    Result := -1;
    exit;
  end;
  Text := '';
  LoadStringFromFile(ResultFile, Text);
  Msg := String(Text);
  if Msg = '' then
    Msg := 'The setup step failed (exit code ' + IntToStr(ResultCode) + ').';
  Result := ResultCode;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Server, UserId, ComputerId, Msg: String;
  Code: Integer;
begin
  Result := True;
  if (CurPageID <> SetupPage.ID) or Configured then
    exit;
  { Inno Setup also calls this in silent installs (simulated Next clicks); returning False there
    ends setup, so messages go through SuppressibleMsgBox and the log. }
  Server := Clean(SetupPage.Values[0]);
  UserId := Clean(SetupPage.Values[1]);
  ComputerId := Clean(SetupPage.Values[2]);
  if (Server = '') or (UserId = '') or (ComputerId = '') then
  begin
    Log('Missing server address, User ID or Computer ID (silent install: /SERVER= /USERID= /COMPUTERID=).');
    SuppressibleMsgBox('Please fill in the server address, your User ID and a Computer ID.', mbError, MB_OK, IDOK);
    Result := False;
    exit;
  end;
  if not ValidId(UserId) or not ValidId(ComputerId) then
  begin
    Log('Invalid User ID or Computer ID: ' + UserId + ' / ' + ComputerId);
    SuppressibleMsgBox('The User ID and Computer ID may only contain letters, digits, ".", "_" and "-" ' +
                       '(no spaces, up to 64 characters).', mbError, MB_OK, IDOK);
    Result := False;
    exit;
  end;

  WizardForm.NextButton.Enabled := False;
  try
    Code := RunConfigure(Server, UserId, ComputerId, False, Msg);
    { Server down right now: let the user keep the settings; the agent keeps captures and uploads later. }
    if (Code = ExitNetwork) and
       (SuppressibleMsgBox(Msg + #13#10 + #13#10 + 'Save these settings anyway? The agent will keep its ' +
                           'captures and upload them when the server is reachable.',
                           mbConfirmation, MB_YESNO, IDNO) = IDYES) then
      Code := RunConfigure(Server, UserId, ComputerId, True, Msg)
    else if Code <> 0 then
      SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
  finally
    WizardForm.NextButton.Enabled := True;
  end;
  if Code = 0 then
  begin
    Configured := True;
    ConfigMessage := Msg;
  end
  else
  begin
    Log('Setup step failed: ' + Msg);
    Result := False;
  end;
end;

{ Stop a running agent before upgrading, so its exe can be replaced. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop PcapAgent', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if ResultCode = 0 then
    Sleep(3000);
end;

procedure RunAgent(Params: String; var ResultCode: Integer);
begin
  Exec(ExpandConstant('{app}\{#AppExe}'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Log('pcap-agent ' + Params + ' -> exit code ' + IntToStr(ResultCode));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    RunAgent('service uninstall', ResultCode); { replace any older registration }
    RunAgent('service install', ResultCode);
    if ResultCode <> 0 then
    begin
      SuppressibleMsgBox('The agent was installed but could not be registered as a Windows service ' +
        '(exit code ' + IntToStr(ResultCode) + '). See the setup log for details.', mbError, MB_OK, IDOK);
      exit;
    end;
    RunAgent('service start', ResultCode);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  Status: String;
begin
  if CurPageID = wpFinished then
  begin
    if Configured then
      Status := ConfigMessage
    else
      Status := 'This computer was already set up; the existing settings were kept.';
    if not NpcapInstalled then
      Status := Status + #13#10#13#10 + 'Npcap is not installed yet: install it from ' + NpcapUrl +
                ' and the agent will start capturing automatically.';
    WizardForm.FinishedLabel.Caption := Status + #13#10#13#10 +
      'The agent runs in the background as the "PCAP Edge Agent" service and starts with Windows. ' +
      'Settings and logs are in ' + AgentHome + '.';
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and DirExists(AgentHome) then
  begin
    if UninstallSilent or (MsgBox('Also delete this computer''s settings and any captures that were not ' +
         'uploaded yet?' + #13#10 + '(' + AgentHome + ')', mbConfirmation, MB_YESNO) = IDYES) then
      DelTree(AgentHome, True, True, True);
  end;
end;
