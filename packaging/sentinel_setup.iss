; Sentinel DLP AI - Inno Setup 6 Installer Script
; Đóng gói ứng dụng Desktop (SentinelDLP.exe) + Background Security Agent (SentinelAgent.exe)
; Tách biệt dữ liệu người dùng sang %LOCALAPPDATA%\SentinelDLPAI để bảo toàn khi nâng cấp hoặc gỡ cài đặt.

#ifndef MyAppVersion
  #define MyAppVersion "2.2.0"
#endif

#define MyAppName "Sentinel DLP AI"
#define MyAppPublisher "Sentinel Security"
#define MyAppExeName "SentinelDLP.exe"
#define MyAgentExeName "SentinelAgent.exe"
#define MyAppURL "https://github.com/buianhduc/sentinel-dlp-ai"

[Setup]
AppId={{D9B4E73A-8C12-4F55-9A3B-5B1D6C72E901}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir=..\dist_installer
OutputBaseFilename=Sentinel-DLP-AI-Setup
SetupIconFile=..\resources\icons\app_icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=force
CloseApplicationsFilter=SentinelDLP.exe,SentinelAgent.exe
RestartApplications=yes
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Tạo biểu tượng Sentinel DLP AI ngoài Desktop"; GroupDescription: "Lối tắt ứng dụng:"
Name: "startupicon"; Description: "Tự động khởi chạy bảo vệ nền cùng Windows"; GroupDescription: "Tùy chọn khởi động:"
Name: "checkollama"; Description: "Kiểm tra môi trường Ollama Local AI sau khi cài đặt"; GroupDescription: "Trí tuệ nhân tạo cục bộ (Tùy chọn):"

[Files]
; Toàn bộ Desktop GUI, Security Agent và thư viện _internal do PyInstaller tạo ra
Source: "..\dist\SentinelDLP\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Gỡ cài đặt {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SentinelDLPAgent"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: startupicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Khởi chạy {#MyAppName} ngay"; Flags: nowait postinstall skipifsilent

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode, Tries: Integer;
  StopSignal: String;
begin
  Result := '';
  // 1. Gửi tín hiệu dừng an toàn cho Security Agent trước để kịp đóng SQLite/Quarantine
  StopSignal := ExpandConstant('{localappdata}\SentinelDLPAI\data\agent.stop');
  ForceDirectories(ExtractFilePath(StopSignal));
  SaveStringToFile(StopSignal, 'installer-upgrade', False);

  Tries := 0;
  while CheckForMutexes('SentinelDLPAI_Agent_Mutex') and (Tries < 12) do
  begin
    Sleep(500);
    Tries := Tries + 1;
  end;

  // 2. Fallback đóng tiến trình nếu vẫn còn đang giữ file trước khi ghi đè nâng cấp
  if CheckForMutexes('SentinelDLPAI_Agent_Mutex') then
    Exec('taskkill.exe', '/F /IM {#MyAgentExeName} /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM {#MyAppExeName} /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  DeleteFile(StopSignal);
  Sleep(500);
end;

function IsOllamaInstalled(): Boolean;
var
  LocalOllama, ProgramOllama: String;
begin
  LocalOllama := ExpandConstant('{localappdata}\Programs\Ollama\ollama.exe');
  ProgramOllama := ExpandConstant('{pf}\Ollama\ollama.exe');
  Result := FileExists(LocalOllama) or FileExists(ProgramOllama) or (FileSearch('ollama.exe', GetEnv('PATH')) <> '');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('checkollama') and (not WizardSilent()) then
  begin
    if not IsOllamaInstalled() then
    begin
      if MsgBox(
        'Không tìm thấy Ollama trên máy tính.' + #13#10 +
        'Sentinel DLP AI vẫn bảo vệ tệp tin, USB và UEBA bình thường ở chế độ ngoại tuyến.' + #13#10#13#10 +
        'Bạn có muốn mở trang tải Ollama chính thức để cài đặt Trợ lý AI (Qwen) không?',
        mbInformation, MB_YESNO) = IDYES then
      begin
        ShellExec('open', 'https://ollama.com/download/windows', '', '', SW_SHOW, ewNoWait, ResultCode);
      end;
    end;
  end;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode, Tries: Integer;
  StopSignal: String;
begin
  Result := True;
  StopSignal := ExpandConstant('{localappdata}\SentinelDLPAI\data\agent.stop');
  if DirExists(ExtractFilePath(StopSignal)) then
  begin
    SaveStringToFile(StopSignal, 'uninstall', False);
    Tries := 0;
    while CheckForMutexes('SentinelDLPAI_Agent_Mutex') and (Tries < 12) do
    begin
      Sleep(500);
      Tries := Tries + 1;
    end;
  end;
  if CheckForMutexes('SentinelDLPAI_Agent_Mutex') then
    Exec('taskkill.exe', '/F /IM {#MyAgentExeName} /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM {#MyAppExeName} /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  DeleteFile(StopSignal);
  Sleep(400);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent()) then
  begin
    DataDir := ExpandConstant('{localappdata}\SentinelDLPAI');
    if DirExists(DataDir) then
    begin
      if MsgBox(
        'Bạn có muốn xóa toàn bộ cơ sở dữ liệu sự cố, cấu hình và vùng cách ly (Quarantine) tại:' + #13#10 +
        DataDir + #13#10#13#10 +
        'Chọn [No] để giữ lại dữ liệu nếu bạn dự định cài đặt lại hoặc nâng cấp sau này.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
