<#
.SYNOPSIS
  Offline recorder for "my chat / internet dies when the VPN connects". Waits for a new VPN
  adapter to appear, then every few seconds logs adapters, routes, DNS, the engine process and
  which programs can reach the internet. Runs without internet; read the log afterwards.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\vpn_diag.ps1 -Minutes 10
#>
param(
    [int]$Minutes = 10,
    [string]$Out = (Join-Path (Split-Path -Parent $PSScriptRoot) 'build\vpn_diag.txt')
)

function Log([string]$s) { Add-Content -Path $Out -Value ((Get-Date).ToString('HH:mm:ss') + ' ' + $s) -Encoding utf8 }

function Ip([scriptblock]$f) {
    try { $r = (& $f | Out-String).Trim() } catch { $r = '' }
    if ($r -match '^\d{1,3}(\.\d{1,3}){3}$') { $r } else { 'NO_INTERNET' }
}

function Snapshot([string]$why) {
    Log "===== $why"
    Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
        Log ("adapter up: '{0}' | '{1}' | if={2} | luid={3}" -f $_.Name, $_.InterfaceDescription, $_.ifIndex, $_.NetLuid)
    }
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' } |
        ForEach-Object { Log ("ipv4: if={0} '{1}' {2}/{3}" -f $_.ifIndex, $_.InterfaceAlias, $_.IPAddress, $_.PrefixLength) }
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1' } |
        ForEach-Object { Log ("route: {0} if={1} via {2} metric={3}" -f $_.DestinationPrefix, $_.ifIndex, $_.NextHop, $_.RouteMetric) }
    Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object ServerAddresses |
        ForEach-Object { Log ("dns: if={0} '{1}' {2}" -f $_.InterfaceIndex, $_.InterfaceAlias, ($_.ServerAddresses -join ',')) }
}

Set-Content -Path $Out -Value "vpn_diag started $(Get-Date -Format s)" -Encoding utf8
$base = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
Snapshot 'start'

$end = (Get-Date).AddMinutes($Minutes)
$seenNew = $false
while ((Get-Date) -lt $end) {
    $upNow = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
    $new = @($upNow | Where-Object { $base -notcontains $_ })
    $gone = @($base | Where-Object { $upNow -notcontains $_ })
    if ($new.Count -or $gone.Count) {
        Snapshot ("adapters changed: new=" + ($new -join ',') + " gone=" + ($gone -join ','))
        $base = $upNow
        $seenNew = $true
    }

    $eng = Get-Process ZenithEngine -ErrorAction SilentlyContinue
    $engTxt = if ($eng) { "cpu={0:N1}s threads={1} mb={2}" -f $eng.CPU, $eng.Threads.Count, [int]($eng.WorkingSet64 / 1MB) } else { 'not running' }
    $pipe = Test-Path '\\.\pipe\ZenithStudioFirewallIPC'
    $curl = Ip { & curl.exe -s -m 5 https://api.ipify.org }
    $ps = Ip { Invoke-RestMethod https://api.ipify.org -TimeoutSec 5 }
    $dns = try { (Resolve-DnsName api.ipify.org -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Select-Object -First 1).IPAddress } catch { 'DNS_FAIL' }
    $ping = if (Test-Connection 1.1.1.1 -Count 1 -Quiet -ErrorAction SilentlyContinue) { 'ok' } else { 'fail' }
    Log ("check: curl={0} powershell={1} dns={2} ping1.1.1.1={3} engine[{4}] pipe={5}" -f $curl, $ps, $dns, $ping, $engTxt, $pipe)
    Start-Sleep 3
}
Snapshot 'end'
Log "done (adapter change seen: $seenNew)"
