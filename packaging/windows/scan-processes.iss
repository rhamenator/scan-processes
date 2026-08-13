#define AppName "Process Scanner"
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{B012F613-1B88-4D02-8EF2-A98C0C78D162}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\Process Scanner
DefaultGroupName={#AppName}
OutputDir=..\..\artifacts
OutputBaseFilename=scan-processes-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes

[Files]
Source: "..\..\dist\scan-processes.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\config.json"; DestDir: "{app}"; Flags: onlyifdoesntexist

[Icons]
Name: "{group}\Process Scanner"; Filename: "{app}\scan-processes.exe"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Check: NeedsPathUpdate

[Code]
function NeedsPathUpdate(): Boolean;
begin
  Result := Pos(ExpandConstant('{app}'), GetEnv('PATH')) = 0;
end;
