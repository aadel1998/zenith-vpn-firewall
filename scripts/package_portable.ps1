[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $Root "build"
$UiDist = Join-Path $Root "ui_web\dist"
$DistRoot = Join-Path $Root "dist"
$PortableDir = Join-Path $DistRoot "ZenithVPN-Portable-win64"
$ZipOut = Join-Path $DistRoot "ZenithVPN-Portable-win64.zip"

if (-not (Test-Path (Join-Path $BuildDir "ZenithVPN.exe"))) {
    throw "ZenithVPN.exe not found in $BuildDir"
}
if (-not (Test-Path (Join-Path $BuildDir "ZenithEngine.exe"))) {
    throw "ZenithEngine.exe not found in $BuildDir"
}
if (-not (Test-Path (Join-Path $UiDist "index.html"))) {
    throw "ui_web/dist/index.html not found"
}

# Never archive a working installation or touch its data directory.
$InstallDir = $PortableDir
$Stage = Join-Path $DistRoot ([guid]::NewGuid().ToString())
$PortableDir = Join-Path $Stage 'ZenithVPN-Portable-win64'
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableDir "ui") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableDir "data") | Out-Null

Copy-Item (Join-Path $BuildDir "ZenithVPN.exe") $PortableDir -Force
Copy-Item (Join-Path $BuildDir "ZenithEngine.exe") $PortableDir -Force
Copy-Item (Join-Path $Root "third_party\windivert\x64\WinDivert.dll") $PortableDir -Force
Copy-Item (Join-Path $Root "third_party\windivert\x64\WinDivert64.sys") $PortableDir -Force
Copy-Item (Join-Path $UiDist "*") (Join-Path $PortableDir "ui") -Recurse -Force

$QuickStart = @"
Zenith VPN Firewall - Portable Windows 10/11 (x64)
==================================================

1. Copy this entire folder anywhere (USB drive, Desktop, or another Windows 10/11 x64 PC).
2. Double-click ZenithVPN.exe.
3. Accept the Administrator (UAC) prompt so ZenithEngine.exe can activate Windows Filtering
   Platform (WFP) Kill Switch rules and signed WinDivert packet routing.
4. Select your Primary VPN (or assign different VPNs per app/website):
   - ExpressVPN, Windscribe, Hide.me, Hotspot Shield, Tailscale, WireGuard, OpenVPN,
     Windows IKEv2/SSTP, or Mobile Hotspot / USB Tether.
5. Open Applications > Lock an app, tick the apps and confirm. Choose VPN Only for custom rules.
   If that VPN disconnects or is offline, selected apps/websites are immediately blocked
   according to your rules. Verify protection before using sensitive apps.
6. Open Help & setup in the sidebar or read USER_GUIDE.txt for detailed steps.

Notes:
- All rules are saved portably in .\data\config.json using %LOCALAPPDATA% / %PROGRAMFILES%
  variables and VPN vendor matchers so your rules carry over to other PCs.
- Optional: Inside Settings -> Install Service, you can install ZenithFirewallService
  as an automatic LocalSystem background service for boot-time Kill Switch protection.
"@
Set-Content -Path (Join-Path $PortableDir "README.txt") -Value $QuickStart -Encoding UTF8

Copy-Item "$Root\docs\USER_GUIDE.md" "$PortableDir\USER_GUIDE.txt"
Copy-Item "$Root\LICENSE","$Root\THIRD_PARTY_NOTICES.md" -Destination $PortableDir
$licenses = New-Item -ItemType Directory -Path "$PortableDir\licenses"
Copy-Item "$Root\third_party\windivert\LICENSE" "$licenses\WinDivert.txt"
Copy-Item "$Root\third_party\webview2\LICENSE.txt" "$licenses\WebView2.txt"
Copy-Item "$Root\third_party\webview2\NOTICE.txt" "$licenses\WebView2-NOTICE.txt"
Copy-Item "$Root\ui_web\node_modules\react\LICENSE" "$licenses\React.txt"
Copy-Item "$Root\ui_web\node_modules\react-dom\LICENSE" "$licenses\ReactDOM.txt"
Copy-Item "$Root\ui_web\node_modules\lucide-react\LICENSE" "$licenses\Lucide.txt"
Compress-Archive -LiteralPath $PortableDir -DestinationPath "$Stage\release.zip" -CompressionLevel Optimal
Move-Item -LiteralPath "$Stage\release.zip" -Destination $ZipOut -Force
if (Test-Path -LiteralPath $InstallDir) {
    Write-Warning 'Existing installation preserved. Use the new ZIP for a clean install.'
} else {
    Move-Item -LiteralPath $PortableDir -Destination $InstallDir
    $PortableDir = $InstallDir
    Remove-Item -LiteralPath $Stage
}

Write-Host "[package] Portable folder: $PortableDir"
Write-Host "[package] Portable ZIP:    $ZipOut"
Get-ChildItem $PortableDir | Select-Object Name, Length | Format-Table -AutoSize
