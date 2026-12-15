# Invoked by live_test.ps1 after user approval. The process handle stays with
# the watchdog, so another engine started later cannot be terminated by name.
param(
    [Parameter(Mandatory)][string]$TokenFile,
    [Parameter(Mandatory)][ValidateRange(1, 86400)][int]$MaxSeconds
)
$ErrorActionPreference = 'Stop'
$build = Join-Path (Split-Path -Parent $PSScriptRoot) 'build'
if ((Get-Process ZenithEngine -ErrorAction SilentlyContinue) -or
    (Get-Service ZenithFirewallService -ErrorAction SilentlyContinue)) {
    throw 'An installed service or running engine prevents this test.'
}
$child = Start-Process -FilePath (Join-Path $build 'ZenithEngine.exe') -ArgumentList '--token-file', ('"' + $TokenFile + '"') -WorkingDirectory $build -WindowStyle Hidden -PassThru
try {
    $null = $child.WaitForExit($MaxSeconds * 1000)
} finally {
    if (-not $child.HasExited) {
        $child.Kill()
        $null = $child.WaitForExit(5000)
    }
}
