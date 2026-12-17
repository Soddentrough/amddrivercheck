#ifndef MyAppVersion
  #define MyAppVersion "5.0.0"
#endif
#ifndef StageDir
  #define StageDir "..\dist\drivercheck-v" + MyAppVersion
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
AppId={{8F4C2E91-7A5B-4D3E-9C12-6B8A0E5D1F34}
AppName=DriverCheck
AppVersion={#MyAppVersion}
AppVerName=DriverCheck v{#MyAppVersion}
AppPublisher=DriverCheck Contributors
AppPublisherURL=https://github.com/Soddentrough/amddrivercheck
DefaultDirName={autopf}\DriverCheck
DefaultGroupName=DriverCheck
AllowNoIcons=yes
OutputDir={#OutputDir}
OutputBaseFilename=DriverCheck-Setup-v{#MyAppVersion}
SetupIconFile=..\app\DriverCheck.App\Assets\drivercheck.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\DriverCheck.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\DriverCheck"; Filename: "{app}\DriverCheck.exe"
Name: "{group}\DriverCheck (CLI Menu)"; Filename: "{app}\Run-Diagnostics.bat"
Name: "{group}\{cm:UninstallProgram,DriverCheck}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\DriverCheck"; Filename: "{app}\DriverCheck.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\DriverCheck.exe"; Description: "{cm:LaunchProgram,DriverCheck}"; Flags: nowait postinstall skipifsilent
