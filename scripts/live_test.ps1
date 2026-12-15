<#
.SYNOPSIS
  End-to-end kill-switch test on a real PC: locks Microsoft Edge (and a test "parent" program's
  children) to the Primary VPN, then checks which public IP each program gets.

.DESCRIPTION
  While the engine runs, a bug could cut this PC's network, including any AI agent driving the test.
  So the whole test runs offline from this one script, writes results to a file as it goes, and a
  watchdog force-stops the engine after -MaxSeconds no matter what.

  Results: build\live_test_result.txt

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\live_test.ps1 -Label vpn_on
#>
[CmdletBinding()]
param(
    [string]$Label = 'run',
    [string]$VpnVendorTag = 'expressvpn',
    [int]$MaxSeconds = 180,
    # Watch mode: after locking, keep checking every few seconds for this long, and pop up
    # "disconnect the VPN now" / "reconnect it now" so a person can drop the VPN mid-use.
    [int]$WatchSeconds = 0
)
if ($WatchSeconds -gt 0 -and $MaxSeconds -lt $WatchSeconds + 240) { $MaxSeconds = $WatchSeconds + 240 }

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'vpn_monitor.ps1')
$Root = Split-Path -Parent $PSScriptRoot
if ((Get-Process ZenithEngine -ErrorAction SilentlyContinue) -or
    (Get-Service ZenithFirewallService -ErrorAction SilentlyContinue)) {
    throw 'Use an isolated test PC without an installed Zenith service or active engine.'
}
$Build = Join-Path $Root 'build'
$Result = Join-Path $Build 'live_test_result.txt'
$Pipe = 'ZenithStudioFirewallIPC'

# Run this script as your normal user. Only the engine runs as admin (one UAC prompt):
# headless Edge exits silently when started elevated, and real apps run un-elevated anyway.

function Log([string]$line) {
    $stamp = (Get-Date).ToString('HH:mm:ss')
    Add-Content -Path $Result -Value "$stamp $line" -Encoding utf8
}

function Invoke-Rpc([string]$Method, $Params = @{}, [int]$TimeoutMs = 10000) {
    $req = @{ id = '1'; method = $Method; params = $Params; auth_token = $script:Token } |
        ConvertTo-Json -Depth 20 -Compress
    $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $Pipe, [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::Asynchronous)
    try {
        $c.Connect(3000)
        $body = [Text.Encoding]::UTF8.GetBytes($req)
        $c.Write([BitConverter]::GetBytes([uint32]$body.Length), 0, 4)
        $c.Write($body, 0, $body.Length)
        $c.Flush()
        $read = {
            param($n)
            $buf = New-Object byte[] $n; $got = 0
            while ($got -lt $n) {
                $t = $c.ReadAsync($buf, $got, $n - $got)
                if (-not $t.Wait($TimeoutMs)) { throw "RPC $Method timed out" }
                if ($t.Result -le 0) { throw "RPC ${Method}: pipe closed" }
                $got += $t.Result
            }
            , $buf
        }
        $hdr = & $read 4
        $len = [BitConverter]::ToUInt32($hdr, 0)
        $payload = & $read $len
        return ([Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json)
    } finally {
        $c.Dispose()
    }
}

function Get-PublicIp([scriptblock]$Fetch) {
    try { $ip = (& $Fetch | Out-String).Trim() } catch { $ip = '' }
    if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') { return $ip }
    return 'NO_INTERNET'
}

function Probe([string]$Phase) {
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    $prof = Join-Path $env:TEMP "zenith_edge_${PID}_$Phase"
    $dom = Join-Path $env:TEMP 'zenith_live_edge.txt'
    $edgeIp = Get-PublicIp {
        Remove-Item $dom -ErrorAction SilentlyContinue
        $p = Start-Process $edge -ArgumentList @('--headless=new', '--disable-gpu', '--no-first-run',
            "--user-data-dir=$prof", '--timeout=10000', '--dump-dom', 'https://api.ipify.org') `
            -RedirectStandardOutput $dom -RedirectStandardError "$dom.err" -PassThru -WindowStyle Hidden
        $edgeChild=$null
        $established=$false
        $timer=[Diagnostics.Stopwatch]::StartNew()
        while (!$p.HasExited -and $timer.Elapsed.TotalSeconds -lt 25) {
            if (!$edgeChild) {
                $edgeChild=Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='msedge.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'network.mojom.NetworkService' } | Select-Object -First 1
            }
            if ($edgeChild -and !$established) {
                $established=[bool](netstat.exe -ano -p tcp | Where-Object {$_ -match (':443\s+ESTABLISHED\s+'+$edgeChild.ProcessId+'\s*$')})
            }
            Start-Sleep -Milliseconds 100
        }
        if (!$p.HasExited) { $p.Kill() }
        $flowCount=0
        if ($edgeChild) {
            try {
                $flowCount=@((Invoke-Rpc 'get_snapshot').result.recent_flows | Where-Object { $_.pid -eq $edgeChild.ProcessId -and $_.remote_port -eq 443 -and $_.action_taken -eq 'VPN_ROUTED' }).Count
            } catch {}
        }
        Log "Edge child phase=$Phase pid=$($edgeChild.ProcessId) established443=$established routed443=$flowCount"

        $t = Get-Content $dom -Raw -ErrorAction SilentlyContinue
        if ($t -match '(\d{1,3}(\.\d{1,3}){3})') { $Matches[1] }
    }
    $childIp = Get-PublicIp { & $script:Parent /c 'curl.exe -s -m 10 https://api.ipify.org' }
    $curlIp = Get-PublicIp { & curl.exe -s -m 10 https://api.ipify.org }
    $psIp = Get-PublicIp { Invoke-RestMethod https://api.ipify.org -TimeoutSec 10 }
    $ag = Get-AntigravityIps 10
    $script:blockedAll=($edgeIp -eq 'NO_INTERNET' -and $childIp -eq 'NO_INTERNET' -and
        (!$script:AgExe -or ($ag.Self -eq 'NO_INTERNET' -and $ag.Child -eq 'NO_INTERNET')) -and
        $curlIp -ne 'NO_INTERNET' -and $psIp -ne 'NO_INTERNET')
    $script:reachedAll = ($edgeIp -ne 'NO_INTERNET' -and $childIp -ne 'NO_INTERNET' -and
        (!$script:AgExe -or (($ag.Self -as [ipaddress]) -and ($ag.Child -as [ipaddress]))))
    Log ("[{0}] edge(locked)={1} | child_of_locked={2} | antigravity(locked)={3} | antigravity_child={4} | curl(free)={5} | powershell(free)={6}" -f `
        $Phase, $edgeIp, $childIp, $ag.Self, $ag.Child, $curlIp, $psIp)
}

# Antigravity is an Electron app: with ELECTRON_RUN_AS_NODE=1 its own Antigravity.exe runs a
# script, so we can make the real locked exe fetch the IP, and start curl.exe as its child.
function Get-AntigravityIps([int]$TimeoutSec = 6) {
    if (-not $script:AgExe) { return @{ Self = 'n/a'; Child = 'n/a' } }
    $ms = $TimeoutSec * 1000
    $selfJs = "const c=new AbortController();const t=setTimeout(()=>c.abort(),$ms);" +
              "fetch('https://api.ipify.org',{signal:c.signal}).then(async r=>console.log(r.ok?await r.text():'HTTP_'+r.status))" +
              ".catch(e=>console.log('NET_'+(e.cause?.code||e.name))).finally(()=>clearTimeout(t))"
    $childJs = "const r=require('child_process').spawnSync('curl.exe',['-fsS','-m','$TimeoutSec','https://api.ipify.org']);" +
               "console.log(r.error?'SPAWN_ERROR':r.status?'CURL_'+r.status:String(r.stdout||'').trim())"
    $self = Invoke-AgProbe 'self' $selfJs $TimeoutSec
    $child = Invoke-AgProbe 'child' $childJs $TimeoutSec
    return @{ Self = $self; Child = $child }
}

function Convert-AgResult([string]$OutputText) {
    $value = $OutputText.Trim()
    if ($value -match '^\d{1,3}(\.\d{1,3}){3}$' -and $value -as [ipaddress]) { return $value }
    if ($value -match '^(NET_(AbortError|ENETUNREACH|EHOSTUNREACH|EACCES|EPERM|ETIMEDOUT|ECONNRESET|UND_ERR_CONNECT_TIMEOUT|ENOTFOUND|EAI_AGAIN)|CURL_(6|7|28|56))$') {
        return 'NO_INTERNET'
    }
    return 'PROBE_ERROR'
}

function Invoke-AgProbe([string]$Kind, [string]$Code, [int]$TimeoutSec) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo.FileName = $script:AgExe
    $p.StartInfo.Arguments = '-e "' + $Code + '"'
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.RedirectStandardOutput = $true
    $p.StartInfo.RedirectStandardError = $true
    $p.StartInfo.CreateNoWindow = $true
    $p.StartInfo.EnvironmentVariables['ELECTRON_RUN_AS_NODE'] = '1'
    $reason = 'launch_failed'
    try {
        $null = $p.Start()
        $out = $p.StandardOutput.ReadToEndAsync()
        $null = $p.StandardError.ReadToEndAsync()
        $reason = 'process_timeout'
        if (!$p.WaitForExit(($TimeoutSec + 8) * 1000)) {
            try { $p.Kill() } catch {}
            return 'PROBE_ERROR'
        }
        $reason = "exit_$($p.ExitCode)"
        if ($p.ExitCode -ne 0 -or !$out.Wait(1000)) { return 'PROBE_ERROR' }
        $value = $out.Result.Trim()
        $result = Convert-AgResult $value
        $reason = if ($value -cmatch '^(NET_|HTTP_|CURL_|SPAWN_)[a-zA-Z0-9_]{1,48}$') { $value }
                  elseif ($result -eq 'PROBE_ERROR') { 'invalid_output' } else { 'ok' }
        return $result
    } catch { return 'PROBE_ERROR' }
    finally {
        $p.Dispose()
        Log "Antigravity $Kind result=$reason elapsed_ms=$($timer.ElapsedMilliseconds)"
    }
}

function Show-Note([string]$text, [int]$seconds = 25) {
    # Non-blocking desktop popup + beep, so the person running the test knows what to do now.
    $safe = $text.Replace("'", "''")
    Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command',
        "(New-Object -ComObject WScript.Shell).Popup('$safe', $seconds, 'Zenith live test', 0x40 + 0x40000) | Out-Null" | Out-Null
    try { [console]::Beep(880, 300); [console]::Beep(660, 300) } catch {}
}

function Quick-Ip([scriptblock]$Fetch) { Get-PublicIp $Fetch }

function Watch-Drop {
    $dropAt = 25
    if (!$script:AgExe) { Log 'Antigravity missing, skipping its checks' }
    if (!$script:reachedAll -or (Read-VpnLink) -ne 'up') { throw 'Connected baseline incomplete' }
    $downCount = 0
    $upCount = 0
    $offlinePassed = $false
    $dropShown = $false; $reconnectShown = $false

    # A long download started by the locked parent BEFORE the drop. It must be cut when the VPN
    # drops (existing connections are killed), not keep flowing over Wi-Fi.
    # 50 MB at 40 KB/s takes ~20 minutes, so it is still running when the VPN drops.
    # (The 200 MB size used before is refused by the server, so the "download" ended at once.)
    # The file grows as data arrives, so its size shows whether bytes still flow after the drop.
    $dl = Join-Path $env:TEMP 'zenith_live_download.txt'
    $script:dlProgress = Join-Path $env:TEMP 'zenith_live_download.bin'
    $dlProgress = $script:dlProgress
    Remove-Item $dl, $dlProgress -ErrorAction SilentlyContinue
    $dlProc = $script:downloadParent = Start-Process $script:Parent -ArgumentList '/c', ('curl.exe -s -o "' + $dlProgress + '" --limit-rate 40k -m ' + ($WatchSeconds + 30) +
        ' -w "bytes=%{size_download} exit=%{exitcode} error=%{errormsg}" "https://speed.cloudflare.com/__down?bytes=50000000" > "' + $dl + '" 2>&1') `
        -WindowStyle Hidden -PassThru
    Log 'watch: long download started by the locked parent'

    Show-Note "Keep $VpnVendorTag CONNECTED for now." 15
    $start = Get-Date
    while (((Get-Date) - $start).TotalSeconds -lt $WatchSeconds) {
        $t = [int]((Get-Date) - $start).TotalSeconds
        if (-not $dropShown -and $t -ge $dropAt) {
            $downloadStarted = !$dlProc.HasExited -and (Get-Item $dlProgress -ErrorAction SilentlyContinue).Length -gt 0
            Show-Note "DISCONNECT $VpnVendorTag NOW. Wait for confirmed reconnect prompt." 120; $dropShown = $true; Log "watch t=${t}s: >>> asked to DISCONNECT the VPN"
        }
        if ($script:Dog.HasExited) { throw 'Watchdog exited' }
        $vpnUp = Read-VpnLink
        if ($dropShown -and !$reconnectShown -and $vpnUp -eq 'down') {
            $downCount++
            if ($downCount -ge 2) {
                Probe 'verified_down'
                if ((Read-VpnLink) -ne 'down') { throw 'VPN changed during offline checks' }
                $offlinePassed = $script:blockedAll -and $dlProc.HasExited -and $downloadStarted
                Log "Confirmed drop. Offline checks passed=$offlinePassed"
                $reconnectShown = $true
                Show-Note "VPN confirmed down. RECONNECT $VpnVendorTag NOW." 120
                continue
            }
        } else { $downCount = 0 }
        if ($reconnectShown -and $vpnUp -eq 'up') {
            $upCount++
            if ($upCount -ge 2) { break }
        } else { $upCount = 0 }
        $child = Quick-Ip { & $script:Parent /c 'curl.exe -s -m 5 https://api.ipify.org' }
        $free = Quick-Ip { & curl.exe -s -m 5 https://api.ipify.org }
        $ag = Get-AntigravityIps 5
        $dlState = if ($dlProc.HasExited) { 'ENDED' } else { 'running' }
        $dlBytes = (Get-Item $dlProgress -ErrorAction SilentlyContinue).Length
        Log ("watch t={0,3}s vpn_up={1,-5} child_of_locked={2,-15} antigravity={3,-15} antigravity_child={4,-15} curl(free)={5,-15} download={6} bytes={7}" -f `
            $t, $vpnUp, $child, $ag.Self, $ag.Child, $free, $dlState, $dlBytes)
        Start-Sleep 2
    }
    if (!$reconnectShown) { throw 'Timed out without a confirmed VPN drop' }
    if ($upCount -lt 2) { throw 'Timed out waiting for VPN recovery' }
    Log ('watch: long download result: ' + ((Get-Content $dl -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' '))
    Probe 'watch_end'
    if (!$script:reachedAll -or (Read-VpnLink) -ne 'up') { throw 'Recovery probes incomplete' }
    if (!$offlinePassed) { throw 'Offline checks or long download failed. Review the log.' }
    Show-Note 'Zenith test: done. You can close this.' 10
}

# --- Start --------------------------------------------------------------------------------------
Remove-Item $Result -Force -ErrorAction SilentlyContinue
Set-Content -Path $Result -Value "Zenith live test '$Label' $(Get-Date -Format s)" -Encoding utf8

if (Get-Process ZenithEngine -ErrorAction SilentlyContinue) {
    Log 'ABORT: ZenithEngine.exe is already running. Close it first.'
    exit 2
}

$script:Parent = Join-Path $Build 'zparent.exe'
Copy-Item "$env:SystemRoot\System32\cmd.exe" $script:Parent -Force

$agDir = Join-Path $env:LOCALAPPDATA 'Programs\Antigravity'
$script:AgExe = if (Test-Path (Join-Path $agDir 'Antigravity.exe')) { Join-Path $agDir 'Antigravity.exe' } else { $null }
Log ("antigravity: " + $(if ($script:AgExe) { $script:AgExe } else { 'not installed, skipped' }))

$adapters = Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "$($_.Name)[$($_.ifIndex)]" }
Log ("adapters up: " + ($adapters -join ', '))


$raw = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($raw)
$script:Token = ($raw | ForEach-Object { $_.ToString('x2') }) -join ''
$tokFile = Join-Path $env:TEMP "zenith_live_$PID.tok"
Set-Content $tokFile $script:Token -NoNewline -Encoding ascii

$exitCode = 0
try {
    # This elevated process owns only its test child and exits as soon as the child does.
    $watchdog = Join-Path $PSScriptRoot 'live_watchdog.ps1'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -TokenFile "{1}" -MaxSeconds {2}' -f $watchdog, $tokFile, $MaxSeconds
    $script:Dog = Start-Process powershell.exe -ArgumentList $arguments -Verb RunAs -WorkingDirectory $Build -WindowStyle Hidden -PassThru
    Log "engine started as admin; watchdog force-stops it after $MaxSeconds s"
    $up = $false
    for ($i = 0; $i -lt 150; $i++) { if (Test-Path "\\.\pipe\$Pipe") { $up = $true; break }; Start-Sleep 1 }
    if (-not $up) { throw 'engine pipe never came up' }
    Start-Sleep 2

    $snap = Invoke-Rpc 'get_snapshot'
    if (!$snap.ok -or !$snap.result.status.portable_mode) { throw 'Expected portable test engine' }
    $settings = $snap.result.config.settings
    $settings.primary_vpn = @{ mode = 'SPECIFIC_ADAPTER'; vendor_tag = $VpnVendorTag; description_pattern = '';
                               alias_pattern = ''; preferred_guid = '' }
    $r = Invoke-Rpc 'set_settings' @{ settings = $settings }; Log "set_settings ok=$($r.ok) $($r.error)"

    if (!$r.ok) { throw 'Failed to set test VPN' }
    $sel = @{ mode = 'PRIMARY_VPN'; vendor_tag = ''; description_pattern = ''; alias_pattern = ''; preferred_guid = '' }
    $common = @{ enabled = $true; action = 'VPN_ONLY'; target_adapter = $sel; allow_lan = $true; block_ipv6_leak = $true;
                 force_vpn_dns = $true; kill_existing_on_drop = $true; include_children = $true }
    $edgeRule = $common.Clone()
    $edgeRule += @{ id = 'live_test_edge'; display_name = 'Edge (live test)'; match_type = 'FOLDER_TREE';
                    pattern = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\*"; raw_path_hint = '' }
    $parentRule = $common.Clone()
    $parentRule += @{ id = 'live_test_parent'; display_name = 'Locked parent (live test)'; match_type = 'EXACT_PATH';
                      pattern = $script:Parent; raw_path_hint = $script:Parent }
    $rules = @($edgeRule, $parentRule)
    if ($script:AgExe) {
        $agRule = $common.Clone()
        $agRule += @{ id = 'live_test_antigravity'; display_name = 'Antigravity (live test)'; match_type = 'FOLDER_TREE';
                      pattern = '%LOCALAPPDATA%\Programs\Antigravity\*'; raw_path_hint = $script:AgExe }
        $rules += $agRule
    }
    foreach ($rule in $rules) {
        $r = Invoke-Rpc 'upsert_app_rule' @{ rule = $rule } -TimeoutMs 20000
        if (!$r.ok) { throw "Failed to install $($rule.id)" }
        Log "add rule $($rule.id) ok=$($r.ok) $($r.error)"
    }
    Start-Sleep 4

    $st = (Invoke-Rpc 'get_snapshot').result.status
    Log ("engine: elevated={0} wfp={1} divert={2} filters={3} primary='{4}' vpn_up={5} err='{6}'" -f `
        $st.is_elevated, $st.wfp_active, $st.divert_active, $st.wfp_filter_count, $st.active_primary_vpn_name,
        $st.active_primary_vpn_up, $st.last_error)

    if (!$st.wfp_active -or !$st.divert_active -or !$st.wfp_filter_count -or $st.last_error) { throw 'Test protection unavailable' }
    Probe 'engine_on'
    if ($WatchSeconds -gt 0) { Watch-Drop }

    $st = (Invoke-Rpc 'get_snapshot').result.status
    Log ("after probe: rpc_alive=yes routed_pkts={0} blocked_pkts={1}" -f $st.total_vpn_routed_packets, $st.total_blocked_packets)

    foreach ($id in 'live_test_edge', 'live_test_parent', 'live_test_antigravity') {
        try { $null = Invoke-Rpc 'delete_app_rule' @{ id = $id } -TimeoutMs 20000 } catch { Log "delete $id failed: $_" }
    }
    try { $null = Invoke-Rpc 'shutdown_engine' } catch { Log "shutdown rpc failed: $_" }
} catch {
    Log "ERROR: $_"
    $exitCode = 1
} finally {
    if ($script:downloadParent -and !$script:downloadParent.HasExited) {
        Get-CimInstance Win32_Process -Filter "Name='curl.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ParentProcessId -eq $script:downloadParent.Id -and $_.CommandLine -match 'zenith_live_download.bin' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -ErrorAction SilentlyContinue }
    }
    if ($exitCode -and $script:Dog -and !$script:Dog.HasExited) {
        try { $null = Invoke-Rpc 'shutdown_engine' } catch {}
    }
    for ($i = 0; $i -lt 15 -and (Get-Process ZenithEngine -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
    if (Get-Process ZenithEngine -ErrorAction SilentlyContinue) {
        Log 'engine did not stop in 15 s: waiting for the watchdog to force-stop it'
        if ($script:Dog) { $script:Dog.WaitForExit(($MaxSeconds + 10) * 1000) | Out-Null }
        $exitCode = 1
    }
    Log ("engine still running: " + [bool](Get-Process ZenithEngine -ErrorAction SilentlyContinue))
    Remove-Item $tokFile -ErrorAction SilentlyContinue

    Log "done exit=$exitCode"
}
exit $exitCode
