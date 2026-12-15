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
if ($WatchSeconds -gt 0 -and $MaxSeconds -lt $WatchSeconds + 120) { $MaxSeconds = $WatchSeconds + 120 }

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if ((Get-Process ZenithEngine -ErrorAction SilentlyContinue) -or
    (Get-Service ZenithFirewallService -ErrorAction SilentlyContinue)) {
    throw 'Use an isolated test PC without an installed Zenith service or active engine.'
}
$Build = Join-Path $Root 'build'
$Result = Join-Path $Build 'live_test_result.txt'
$Engine = Join-Path $Build 'ZenithEngine.exe'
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
    $prof = Join-Path $env:TEMP 'zenith_live_edge_profile'
    $dom = Join-Path $env:TEMP 'zenith_live_edge.txt'
    $edgeIp = Get-PublicIp {
        Remove-Item $dom -ErrorAction SilentlyContinue
        $p = Start-Process $edge -ArgumentList @('--headless=new', '--disable-gpu', '--no-first-run',
            "--user-data-dir=$prof", '--timeout=10000', '--dump-dom', 'https://api.ipify.org') `
            -RedirectStandardOutput $dom -RedirectStandardError "$dom.err" -PassThru -WindowStyle Hidden
        if (-not $p.WaitForExit(25000)) { $p.Kill() }
        $t = Get-Content $dom -Raw -ErrorAction SilentlyContinue
        if ($t -match '(\d{1,3}(\.\d{1,3}){3})') { $Matches[1] }
    }
    $childIp = Get-PublicIp { & $script:Parent /c 'curl.exe -s -m 10 https://api.ipify.org' }
    $curlIp = Get-PublicIp { & curl.exe -s -m 10 https://api.ipify.org }
    $psIp = Get-PublicIp { Invoke-RestMethod https://api.ipify.org -TimeoutSec 10 }
    $ag = Get-AntigravityIps 10
    Log ("[{0}] edge(locked)={1} | child_of_locked={2} | antigravity(locked)={3} | antigravity_child={4} | curl(free)={5} | powershell(free)={6}" -f `
        $Phase, $edgeIp, $childIp, $ag.Self, $ag.Child, $curlIp, $psIp)
}

# Antigravity is an Electron app: with ELECTRON_RUN_AS_NODE=1 its own Antigravity.exe runs a
# script, so we can make the real locked exe fetch the IP, and start curl.exe as its child.
function Get-AntigravityIps([int]$TimeoutSec = 6) {
    if (-not $script:AgExe) { return @{ Self = 'n/a'; Child = 'n/a' } }
    $ms = $TimeoutSec * 1000
    $selfJs = "const c=new AbortController();const t=setTimeout(()=>c.abort(),$ms);" +
              "fetch('https://api.ipify.org',{signal:c.signal}).then(r=>r.text()).then(x=>{clearTimeout(t);console.log(x)}).catch(()=>console.log(''))"
    $childJs = "const r=require('child_process').spawnSync('curl.exe',['-s','-m','$TimeoutSec','https://api.ipify.org']);" +
               "console.log(String(r.stdout||'').trim())"
    $self = Get-PublicIp { Invoke-Captured $script:AgExe @('-e', $selfJs) ($TimeoutSec + 8) @{ ELECTRON_RUN_AS_NODE = '1' } }
    $child = Get-PublicIp { Invoke-Captured $script:AgExe @('-e', $childJs) ($TimeoutSec + 8) @{ ELECTRON_RUN_AS_NODE = '1' } }
    return @{ Self = $self; Child = $child }
}

# Antigravity.exe is a window (GUI) program. From a script file, PowerShell's `& exe` does not
# capture what such a program prints, so start it directly and read its stdout.
function Invoke-Captured([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec, [hashtable]$Env = @{}) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = ($ArgList | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[$k] = $Env[$k] }
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $null = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch {}; return '' }
    return $out.Result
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
    $reconnectAt = [Math]::Max($dropAt + 30, $WatchSeconds - 45)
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
    $dlProc = Start-Process $script:Parent -ArgumentList '/c', ('curl.exe -s -o "' + $dlProgress + '" --limit-rate 40k -m ' + ($WatchSeconds + 30) +
        ' -w "bytes=%{size_download} exit=%{exitcode} error=%{errormsg}" "https://speed.cloudflare.com/__down?bytes=50000000" > "' + $dl + '" 2>&1') `
        -WindowStyle Hidden -PassThru
    Log 'watch: long download started by the locked parent'

    Show-Note 'Zenith test: keep ExpressVPN CONNECTED for now. I will tell you when to disconnect it.' 15
    $start = Get-Date
    while (((Get-Date) - $start).TotalSeconds -lt $WatchSeconds) {
        $t = [int]((Get-Date) - $start).TotalSeconds
        if (-not $dropShown -and $t -ge $dropAt) {
            Show-Note 'Zenith test: DISCONNECT ExpressVPN NOW.' 25; $dropShown = $true; Log "watch t=${t}s: >>> asked to DISCONNECT the VPN"
        }
        if (-not $reconnectShown -and $t -ge $reconnectAt) {
            Show-Note 'Zenith test: RECONNECT ExpressVPN NOW.' 25; $reconnectShown = $true; Log "watch t=${t}s: >>> asked to RECONNECT the VPN"
        }
        $vpnUp = '?'
        try { $vpnUp = (Invoke-Rpc 'get_snapshot' -TimeoutMs 5000).result.status.active_primary_vpn_up } catch { $vpnUp = 'RPC_FAIL' }
        $child = Quick-Ip { & $script:Parent /c 'curl.exe -s -m 5 https://api.ipify.org' }
        $free = Quick-Ip { & curl.exe -s -m 5 https://api.ipify.org }
        $ag = Get-AntigravityIps 5
        $dlState = if ($dlProc.HasExited) { 'ENDED' } else { 'running' }
        $dlBytes = (Get-Item $dlProgress -ErrorAction SilentlyContinue).Length
        Log ("watch t={0,3}s vpn_up={1,-5} child_of_locked={2,-15} antigravity={3,-15} antigravity_child={4,-15} curl(free)={5,-15} download={6} bytes={7}" -f `
            $t, $vpnUp, $child, $ag.Self, $ag.Child, $free, $dlState, $dlBytes)
        Start-Sleep 2
    }
    if (-not $dlProc.HasExited) { try { $dlProc.Kill() } catch {} }
    Log ('watch: long download result: ' + ((Get-Content $dl -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' '))
    Probe 'watch_end'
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
Probe 'before_engine'

$raw = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($raw)
$script:Token = ($raw | ForEach-Object { $_.ToString('x2') }) -join ''
$tokFile = Join-Path $env:TEMP "zenith_live_$PID.tok"
Set-Content $tokFile $script:Token -NoNewline -Encoding ascii

$exitCode = 0
try {
    # One elevated cmd starts the engine and is also the watchdog: after MaxSeconds it force-stops
    # the engine, even if this script, PowerShell or the network freezes.
    $launch = "start `"`" /b `"$Engine`" --token-file `"$tokFile`" & timeout /t $MaxSeconds /nobreak >nul & taskkill /F /IM ZenithEngine.exe"
    $script:Dog = Start-Process cmd.exe -ArgumentList '/c', $launch -Verb RunAs -WorkingDirectory $Build -WindowStyle Hidden -PassThru
    Log "engine started as admin; watchdog force-stops it after $MaxSeconds s"
    $up = $false
    for ($i = 0; $i -lt 150; $i++) { if (Test-Path "\\.\pipe\$Pipe") { $up = $true; break }; Start-Sleep 1 }
    if (-not $up) { throw 'engine pipe never came up' }
    Start-Sleep 2

    $snap = Invoke-Rpc 'get_snapshot'
    $settings = $snap.result.config.settings
    $settings.primary_vpn = @{ mode = 'SPECIFIC_ADAPTER'; vendor_tag = $VpnVendorTag; description_pattern = '';
                               alias_pattern = ''; preferred_guid = '' }
    $r = Invoke-Rpc 'set_settings' @{ settings = $settings }; Log "set_settings ok=$($r.ok) $($r.error)"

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
        Log "add rule $($rule.id) ok=$($r.ok) $($r.error)"
    }
    Start-Sleep 4

    $st = (Invoke-Rpc 'get_snapshot').result.status
    Log ("engine: elevated={0} wfp={1} divert={2} filters={3} primary='{4}' vpn_up={5} err='{6}'" -f `
        $st.is_elevated, $st.wfp_active, $st.divert_active, $st.wfp_filter_count, $st.active_primary_vpn_name,
        $st.active_primary_vpn_up, $st.last_error)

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
    for ($i = 0; $i -lt 15 -and (Get-Process ZenithEngine -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
    if (Get-Process ZenithEngine -ErrorAction SilentlyContinue) {
        Log 'engine did not stop in 15 s: waiting for the watchdog to force-stop it'
        if ($script:Dog) { $script:Dog.WaitForExit(($MaxSeconds + 10) * 1000) | Out-Null }
        $exitCode = 1
    }
    Log ("engine still running: " + [bool](Get-Process ZenithEngine -ErrorAction SilentlyContinue))
    Remove-Item $tokFile -ErrorAction SilentlyContinue
    Probe 'after_engine'
    Log "done exit=$exitCode"
}
exit $exitCode
