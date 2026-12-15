[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipDeps
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if (-not $SkipDeps) {
    & (Join-Path $PSScriptRoot "fetch_deps.ps1")
}

Write-Host "=== [1/4] Building Frontend (ui_web) ==="
Push-Location (Join-Path $Root "ui_web")
try {
    if (-not (Test-Path "node_modules")) {
        npm install --no-audit --no-fund
    }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "ui_web build failed" }
} finally {
    Pop-Location
}

Write-Host "=== [2/4] Building Native C++20 Engine, UI Host & Tests ==="
$Vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $Vcvars)) {
    throw "MSVC vcvars64.bat not found at $Vcvars"
}

$BuildCmd = "`"$Vcvars`" && cmake -S `"$Root`" -B `"$Root\build`" -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build `"$Root\build`""
cmd /c $BuildCmd
if ($LASTEXITCODE -ne 0) { throw "CMake build failed" }

if (-not $SkipTests) {
    Write-Host "=== [3/4] Running C++ Unit & Integration Tests ==="
    # ctest ships with CMake inside the VS toolchain, so run it from the vcvars environment
    # (a plain PowerShell session usually has no ctest on PATH).
    $TestCmd = "`"$Vcvars`" >nul && ctest --test-dir `"$Root\build`" --output-on-failure"
    cmd /c $TestCmd
    if ($LASTEXITCODE -ne 0) { throw "ctest failed" }
    & (Join-Path $Root "build\zenith_live_tests.exe")
    if ($LASTEXITCODE -ne 0) { throw "zenith_live_tests failed" }
}

Write-Host "=== [4/4] Packaging Portable Distribution ==="
& (Join-Path $PSScriptRoot "package_portable.ps1")
Write-Host "=== Build Complete ==="
