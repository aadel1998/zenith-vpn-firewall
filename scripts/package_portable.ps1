[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $Root "build"
$UiDist = Join-Path $Root "ui_web\dist"
$DistRoot = Join-Path $Root "dist"
$PortableDir = Join-Path $DistRoot "ZenithStudio-Portable-win64"
$ZipOut = Join-Path $DistRoot "ZenithStudio-Portable-win64.zip"

if (-not (Test-Path (Join-Path $BuildDir "ZenithStudio.exe"))) {
    throw "ZenithStudio.exe not found in $BuildDir"
}
if (-not (Test-Path (Join-Path $BuildDir "ZenithEngine.exe"))) {
    throw "ZenithEngine.exe not found in $BuildDir"
}
if (-not (Test-Path (Join-Path $UiDist "index.html"))) {
    throw "ui_web/dist/index.html not found"
}

if (Test-Path $PortableDir) { Remove-Item -Recurse -Force $PortableDir }
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableDir "ui") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableDir "data") | Out-Null

Copy-Item (Join-Path $BuildDir "ZenithStudio.exe") $PortableDir -Force
Copy-Item (Join-Path $BuildDir "ZenithEngine.exe") $PortableDir -Force
Copy-Item (Join-Path $Root "third_party\windivert\x64\WinDivert.dll") $PortableDir -Force
Copy-Item (Join-Path $Root "third_party\windivert\x64\WinDivert64.sys") $PortableDir -Force
Copy-Item (Join-Path $UiDist "*") (Join-Path $PortableDir "ui") -Recurse -Force

$QuickStart = @"
Zenith VPN Firewall - Portable Windows 10/11 (x64)
==================================================

1. Copy this entire folder anywhere (USB drive, Desktop, or another Windows 10/11 x64 PC).
2. Double-click ZenithStudio.exe.
3. Accept the Administrator (UAC) prompt so ZenithEngine.exe can activate Windows Filtering
   Platform (WFP) Kill Switch rules and signed WinDivert packet routing.
4. Select your Primary VPN (or assign different VPNs per app/website):
   - ExpressVPN, Windscribe, Hide.me, Hotspot Shield, Tailscale, WireGuard, OpenVPN,
     Windows IKEv2/SSTP, or Mobile Hotspot / USB Tether.
5. Add Applications or Websites/IPs and select "VPN Only (Strict Kill Switch)".
   If that VPN disconnects or is offline, selected apps/websites are immediately blocked
   at the Windows kernel level with zero leaks.

Notes:
- All rules are saved portably in .\data\config.json using %LOCALAPPDATA% / %PROGRAMFILES%
  variables and VPN vendor matchers so your rules carry over to other PCs.
- Optional: Inside Settings -> Install Service, you can install ZenithFirewallService
  as an automatic LocalSystem background service for boot-time Kill Switch protection.
"@
Set-Content -Path (Join-Path $PortableDir "README.txt") -Value $QuickStart -Encoding UTF8

if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
Compress-Archive -Path $PortableDir -DestinationPath $ZipOut -CompressionLevel Optimal

Write-Host "[package] Portable folder: $PortableDir"
Write-Host "[package] Portable ZIP:    $ZipOut"
Get-ChildItem $PortableDir | Select-Object Name, Length | Format-Table -AutoSize
