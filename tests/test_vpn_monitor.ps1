$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../scripts/vpn_monitor.ps1"
# Load only pure helpers and the probe launcher. Never start a live engine in CI.
$tokens=$null
$errors=$null
$tree=[System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path "$PSScriptRoot/../scripts/live_test.ps1").Path,[ref]$tokens,[ref]$errors)
if ($errors) { throw $errors }
foreach ($fn in $tree.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -in 'Convert-AgResult','Invoke-AgProbe','Get-AntigravityIps'},$true)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Assert-Equal($actual,$expected) {
    if ($actual -cne $expected) { throw "Expected $expected, got $actual" }
}
$wifi = @{ifIndex=30;Status='Up';HardwareInterface=$true}
$vpn = @{ifIndex=12;Status='Disconnected';InterfaceDescription='ExpressVPN'}
$snapshot = @{status=@{active_primary_vpn_up=$false};adapters=@(@{vendor_tag='expressvpn';if_index=12})}
$links = @($wifi,$vpn)
# The metric-9000 default route remains on index 12 but Windows selects 30.
Assert-Equal (Get-VpnLinkState $snapshot $links 30 expressvpn) down
Assert-Equal (Get-VpnLinkState $snapshot $links 12 expressvpn) transition
Assert-Equal (Get-VpnLinkState $snapshot $links $null expressvpn) transition
$vpn.Status='Up'
Assert-Equal (Get-VpnLinkState $snapshot $links 30 expressvpn) transition
$snapshot.status.active_primary_vpn_up=$true
Assert-Equal (Get-VpnLinkState $snapshot $links 12 expressvpn) up
Assert-Equal (Get-VpnLinkState $snapshot $links 30 expressvpn) transition
$snapshot.status.active_primary_vpn_up=$null
Assert-Equal (Get-VpnLinkState $snapshot $links 30 expressvpn) transition
function Log($line) { $script:lastLog=$line }
$script:VpnVendorTag='expressvpn'
function Invoke-Rpc { @{result=@{status=@{portable_mode=$true; wfp_active=$true; divert_active=$true}}} }
function Get-NetAdapter { $links }
function Find-NetRoute { throw 'No route during reconnect' }
Assert-Equal (Read-VpnLink) transition
foreach ($code in 'NET_AbortError','NET_EACCES','CURL_28') {
    Assert-Equal (Convert-AgResult $code) NO_INTERNET
}
foreach ($code in '','HTTP_503','SPAWN_ERROR','999.1.2.3','garbage','CURL_22') {
    Assert-Equal (Convert-AgResult $code) PROBE_ERROR
}
$script:AgExe=(Get-Command node.exe).Source
Assert-Equal (Invoke-AgProbe self "console.log('192.0.2.1')" 1) '192.0.2.1'
Assert-Equal (Invoke-AgProbe self "process.exit(2)" 1) PROBE_ERROR
if ($lastLog -notmatch 'exit_2') {throw 'Missing exit code'}
Assert-Equal (Invoke-AgProbe self "console.log('NET_AbortError')" 1) NO_INTERNET
if ($lastLog -notmatch 'NET_AbortError elapsed_ms=') {throw 'Missing error detail'}
Write-Host 'VPN monitor and process probe checks passed'
