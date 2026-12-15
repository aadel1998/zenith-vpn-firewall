# The selected route, not the count of route table entries, determines egress.
# A disconnected ExpressVPN adapter can retain an unused default route.
function Get-VpnLinkState($Snapshot, $Adapters, $BestIndex, $Vendor) {
    $state = $Snapshot.status
    if ($state.active_primary_vpn_up -isnot [bool] -or !$BestIndex -or !$Adapters) { return 'transition' }
    $indices = @($Snapshot.adapters | Where-Object { $_.vendor_tag -eq $Vendor -and $_.if_index } |
        ForEach-Object { $_.if_index })
    $live = @($Adapters | Where-Object { $_.Status -eq 'Up' })
    $vpn = @($live | Where-Object {
        $_.ifIndex -in $indices -or ($Vendor -eq 'expressvpn' -and
        "$($_.Name) $($_.InterfaceDescription)" -match 'ExpressVPN')
    } | ForEach-Object { $_.ifIndex })
    $physical = @($live | Where-Object { $_.HardwareInterface } | ForEach-Object { $_.ifIndex })
    if (!$state.active_primary_vpn_up -and !$vpn.Count -and $BestIndex -in $physical) { return 'down' }
    if ($state.active_primary_vpn_up -and $BestIndex -in $vpn) { return 'up' }
    return 'transition'
}

function Read-VpnLink {
    $snap = (Invoke-Rpc 'get_snapshot' -TimeoutMs 5000).result
    if (!$snap.status.portable_mode -or !$snap.status.wfp_active -or !$snap.status.divert_active -or $snap.status.last_error) {
        throw 'Test engine protection unavailable'
    }
    try {
        $links = @(Get-NetAdapter -ErrorAction Stop)
        $best = Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction Stop | Select-Object -First 1
    } catch {
        Log 'Network changing, waiting for a usable route'
        return 'transition'
    }
    $link = Get-VpnLinkState $snap $links $best.InterfaceIndex $VpnVendorTag
    Log "link=$link engine=$($snap.status.active_primary_vpn_up) bestIf=$($best.InterfaceIndex)"
    return $link
}
