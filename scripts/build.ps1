# Build Lockwell for Windows: the browser host, the desktop app and its MSI installer,
# and a zip of the browser extension.
#
#   powershell -ExecutionPolicy Bypass -File scripts\build.ps1
#
# Needs: Rust (stable, MSVC), Node.js 20+, and the WebView2 runtime (built into Windows 11).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$triple = (rustc -vV | Select-String "^host:").ToString().Split(" ")[1]
Write-Host "Building lockwell-host for $triple"
cargo build --release -p lockwell-host
New-Item -ItemType Directory -Force -Path desktop\binaries | Out-Null
Copy-Item target\release\lockwell-host.exe "desktop\binaries\lockwell-host-$triple.exe" -Force

Write-Host "Building the UI"
npm --prefix desktop\ui ci
npm --prefix desktop\ui run build

Write-Host "Building Lockwell and its installer"
Push-Location desktop
& .\ui\node_modules\.bin\tauri.cmd build
Pop-Location

Write-Host "Packing the browser extension"
Compress-Archive -Path extension\* -DestinationPath target\lockwell-extension.zip -Force

Write-Host ""
Write-Host "Installer:  $(Get-ChildItem target\release\bundle\msi\*.msi | Select-Object -First 1)"
Write-Host "Extension:  $root\extension  (load unpacked)  or  target\lockwell-extension.zip"
