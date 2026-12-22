# Safe uninstaller for per-user Windows ZIP installs of YubiKey Gen.
# For MSI/NSIS installations, use Windows Settings -> Installed Apps.
# Preserves user settings, profiles, and reports by default.
# Pass -PurgeData to explicitly confirm removal of app-owned %APPDATA% / %LOCALAPPDATA% directories.
# Never removes Windows smart card services, USB drivers, GnuPG, OpenSSH, or modifies physical YubiKeys.

param(
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\YubiKey Gen"
$StartMenuLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\YubiKey Gen.lnk"
$DesktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "YubiKey Gen.lnk"

if (Test-Path $StartMenuLnk) { Remove-Item -Force $StartMenuLnk }
if (Test-Path $DesktopLnk) { Remove-Item -Force $DesktopLnk }
if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed $InstallDir"
} else {
    Write-Host "$InstallDir not present (already removed or installed via MSI/NSIS)."
}

Write-Host "Shared Windows drivers, smart card services, GnuPG/SSH data, and physical YubiKeys were not touched."

$RoamingDir = Join-Path $env:APPDATA "yubikey-gen"
$LocalDir = Join-Path $env:LOCALAPPDATA "yubikey-gen"

if (-not $PurgeData) {
    Write-Host "User settings, custom profiles, and logs were preserved:"
    Write-Host "  $RoamingDir"
    Write-Host "  $LocalDir"
    Write-Host "Re-run with -PurgeData if you explicitly want to delete these app-owned directories."
    exit 0
}

Write-Host ""
Write-Host "The following YubiKey Gen application-owned directories will be permanently deleted:"
Write-Host "  - $RoamingDir"
Write-Host "  - $LocalDir"
$Confirm = Read-Host "Type PURGE to confirm removal"
if ($Confirm -ne "PURGE") {
    Write-Host "Cancelled. User data preserved."
    exit 0
}

foreach ($dir in @($RoamingDir, $LocalDir)) {
    if ((Test-Path $dir) -and ($dir -like "*\yubikey-gen")) {
        Remove-Item -Recurse -Force $dir
    }
}

Write-Host "Removed YubiKey Gen application-owned Windows directories."
