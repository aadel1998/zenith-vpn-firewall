<#
.SYNOPSIS
    Downloads and verifies third-party SDKs/binaries required to build Zenith Studio.
    All assets remain local inside third_party/ so builds are reproducible.
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$ThirdParty = Join-Path $RootDir "third_party"
New-Item -ItemType Directory -Force -Path $ThirdParty | Out-Null

function Download-File {
    param([string]$Url, [string]$OutFile)
    if ((Test-Path $OutFile) -and -not $Force) {
        Write-Host "[skip] Already downloaded: $OutFile"
        return
    }
    Write-Host "[download] $Url -> $OutFile"
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
}

# 1. WinDivert 2.2.2 (Signed kernel driver WinDivert64.sys + WinDivert.dll + headers)
$WinDivertDir = Join-Path $ThirdParty "windivert"
$WinDivertZip = Join-Path $ThirdParty "WinDivert-2.2.2-A.zip"
if (-not (Test-Path (Join-Path $WinDivertDir "x64\WinDivert64.sys")) -or $Force) {
    Download-File "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" $WinDivertZip
    $ExtractTmp = Join-Path $ThirdParty "_tmp_windivert"
    if (Test-Path $ExtractTmp) { Remove-Item -Recurse -Force $ExtractTmp }
    Expand-Archive -Path $WinDivertZip -DestinationPath $ExtractTmp -Force
    $Inner = Get-ChildItem $ExtractTmp -Directory | Select-Object -First 1
    if (Test-Path $WinDivertDir) { Remove-Item -Recurse -Force $WinDivertDir }
    Move-Item -Path $Inner.FullName -Destination $WinDivertDir
    Remove-Item -Recurse -Force $ExtractTmp
}

$SysPath = Join-Path $WinDivertDir "x64\WinDivert64.sys"
$DllPath = Join-Path $WinDivertDir "x64\WinDivert.dll"
$SysSig = Get-AuthenticodeSignature $SysPath
$DllSig = Get-AuthenticodeSignature $DllPath
Write-Host "[verify] WinDivert64.sys signature status: $($SysSig.Status) ($($SysSig.SignerCertificate.Subject))"
Write-Host "[verify] WinDivert.dll   signature status: $($DllSig.Status) ($($DllSig.SignerCertificate.Subject))"
if ($SysSig.Status -ne 'Valid') {
    throw "WinDivert64.sys signature is NOT valid: $($SysSig.Status)"
}

# 2. Microsoft.Web.WebView2 NuGet SDK (headers + WebView2LoaderStatic.lib)
$WebView2Dir = Join-Path $ThirdParty "webview2"
$WebView2Nupkg = Join-Path $ThirdParty "Microsoft.Web.WebView2.nupkg.zip"
if (-not (Test-Path (Join-Path $WebView2Dir "build\native\include\WebView2.h")) -or $Force) {
    Download-File "https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/1.0.2903.40" $WebView2Nupkg
    if (Test-Path $WebView2Dir) { Remove-Item -Recurse -Force $WebView2Dir }
    Expand-Archive -Path $WebView2Nupkg -DestinationPath $WebView2Dir -Force
}
Write-Host "[verify] WebView2.h exists: $(Test-Path (Join-Path $WebView2Dir 'build\native\include\WebView2.h'))"
Write-Host "[verify] WebView2LoaderStatic.lib exists: $(Test-Path (Join-Path $WebView2Dir 'build\native\x64\WebView2LoaderStatic.lib'))"

# 3. nlohmann/json single header (v3.11.3)
$JsonDir = Join-Path $ThirdParty "nlohmann"
New-Item -ItemType Directory -Force -Path $JsonDir | Out-Null
$JsonHpp = Join-Path $JsonDir "json.hpp"
Download-File "https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp" $JsonHpp

# 4. doctest single header (v2.4.11) for unit tests
$DoctestDir = Join-Path $ThirdParty "doctest"
New-Item -ItemType Directory -Force -Path $DoctestDir | Out-Null
$DoctestH = Join-Path $DoctestDir "doctest.h"
Download-File "https://raw.githubusercontent.com/doctest/doctest/v2.4.11/doctest/doctest.h" $DoctestH

Write-Host "[done] All third-party dependencies ready in $ThirdParty"
