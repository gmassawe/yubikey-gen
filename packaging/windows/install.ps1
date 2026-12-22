# Non-admin per-user installer for YubiKey Gen on Windows (portable ZIP release).
# Installs yubikey-gen.exe into %LOCALAPPDATA%\Programs\YubiKey Gen and registers a Start Menu shortcut.
# Does not require administrator privileges or modify system drivers or physical YubiKeys.

param(
    [switch]$DesktopShortcut
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceBin = Join-Path $ScriptDir "yubikey-gen.exe"
if (-not (Test-Path $SourceBin)) {
    throw "yubikey-gen.exe was not found next to install.ps1. Run this script from the extracted release folder."
}

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\YubiKey Gen"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Copy-Item -Force $SourceBin (Join-Path $InstallDir "yubikey-gen.exe")
foreach ($extra in @("yubikey-gen.ico", "README.md", "LICENSE", "uninstall.ps1")) {
    $candidate = Join-Path $ScriptDir $extra
    if (Test-Path $candidate) {
        Copy-Item -Force $candidate (Join-Path $InstallDir $extra)
    }
}

$TargetExe = Join-Path $InstallDir "yubikey-gen.exe"
$IconPath = Join-Path $InstallDir "yubikey-gen.ico"

$WshShell = New-Object -ComObject WScript.Shell

$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
$StartShortcut = $WshShell.CreateShortcut((Join-Path $StartMenuDir "YubiKey Gen.lnk"))
$StartShortcut.TargetPath = $TargetExe
$StartShortcut.WorkingDirectory = $InstallDir
$StartShortcut.Description = "YubiKey provisioning and management application"
if (Test-Path $IconPath) {
    $StartShortcut.IconLocation = "$IconPath,0"
}
$StartShortcut.Save()

if ($DesktopShortcut) {
    $DesktopDir = [Environment]::GetFolderPath("Desktop")
    $DesktopLnk = $WshShell.CreateShortcut((Join-Path $DesktopDir "YubiKey Gen.lnk"))
    $DesktopLnk.TargetPath = $TargetExe
    $DesktopLnk.WorkingDirectory = $InstallDir
    $DesktopLnk.Description = "YubiKey provisioning and management application"
    if (Test-Path $IconPath) {
        $DesktopLnk.IconLocation = "$IconPath,0"
    }
    $DesktopLnk.Save()
}

Write-Host "Installed YubiKey Gen for current user:"
Write-Host "  Executable:  $TargetExe"
Write-Host "  Start Menu:  $(Join-Path $StartMenuDir 'YubiKey Gen.lnk')"
Write-Host "Run '& `"$TargetExe`" --health-check' to verify standalone startup."
Write-Host "For zero-disk-write sessions, launch with: '& `"$TargetExe`" --ephemeral'"
