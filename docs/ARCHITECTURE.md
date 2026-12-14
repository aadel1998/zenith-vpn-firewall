# Technical Architecture

## Design Goals

1. **Zero Custom Unsigned Drivers**: Load cleanly on Windows 10/11 x64 with Secure Boot enabled and without Windows Test-Signing Mode.
2. **Coexist With Commercial VPN Clients**: Avoid hijacking `0.0.0.0/1` with an extra TUN adapter that fights ExpressVPN, Windscribe, or WireGuard route watchers.
3. **Fail-Closed Kill Switch**: Guarantee that `VPN_ONLY` rules never leak traffic over Wi-Fi or Ethernet—even during VPN drops or unexpected engine termination.
4. **Accurate Per-Website Isolation**: Handle shared CDN IPs (Cloudflare, AWS, Akamai) and OS-level `svchost.exe` (`Dnscache`) DNS queries.

---

## 1. Privilege Separation & IPC

Zenith separates UI presentation from kernel enforcement:
- **`ZenithStudio.exe` (Un-elevated User Process)**: Hosts Microsoft Edge WebView2 (`WebView2LoaderStatic.lib`), extracts native `.exe` icons via Windows Imaging Component (`wincodec`), handles native file/folder dialogs (`IFileDialog` / `GetOpenFileNameW`), and runs the system tray icon.
- **`ZenithEngine.exe` (Elevated Admin or `LocalSystem` Service)**: Manages Windows Filtering Platform (`Fwpuclnt.dll`), WinDivert (`WinDivert64.sys`), Winsock `IP_UNICAST_IF` upstream sockets, and `config.json` persistence.
- **IPC Transport**: Length-prefixed UTF-8 JSON-RPC over `\\.\pipe\ZenithStudioFirewallIPC` created with `PIPE_REJECT_REMOTE_CLIENTS` and a 256-bit `BCryptGenRandom` session token in portable mode.

---

## 2. Fail-Closed Windows Filtering Platform (WFP) Sublayer

In `engine/wfp_firewall.cpp`, Zenith registers a dedicated provider and sublayer (`kSublayerGuid`, weight `0x7FFF`) inside the Windows Base Filtering Engine (BFE). Both fail-closed `BLOCK` rules and dynamic `PERMIT` rules share this **same sublayer** so weights arbitrate deterministically:

- **Low-Weight Fallback `BLOCK` (weight 3)**: Blocks external IPv4/IPv6 traffic (optionally allowing loopback and RFC1918 LAN at higher weight).
- **High-Weight Dynamic `PERMIT` (weight 10, `FWPM_SESSION_FLAG_DYNAMIC`)**:
  - When a `VPN_ONLY` app's target VPN is **UP** and owns the default route: permits `FWPM_CONDITION_ALE_APP_ID` only when `FWPM_CONDITION_IP_LOCAL_INTERFACE == target_vpn_luid`.
  - When cross-interface WinDivert steering is active: permits the app at ALE only while `ZenithEngine.exe`'s dynamic session is alive.
  - If `ZenithEngine.exe` crashes or is killed, Windows BFE automatically purges all `FWPM_SESSION_FLAG_DYNAMIC` filters, exposing the fallback `BLOCK` filter immediately.
- **Active Connection Severing**: Whenever a VPN transitions `UP -> DOWN` (detected via `NotifyIpInterfaceChange` / `NotifyRouteChange2`), `WfpFirewall::kill_leaking_tcp_connections` calls `SetTcpEntry(..., MIB_TCP_STATE_DELETE_TCB)` and `DivertEngine::abort_interface_sessions` aborts all proxied sockets bound to that interface.

---

## 3. Data Plane: WinDivert + Loopback NAT + `IP_UNICAST_IF`

### Process Attribution
`DivertEngine` opens `WINDIVERT_LAYER_SOCKET` (`WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY`) to map `(protocol, local_port)` to `{pid, exe_path, process_name}` before the first SYN/UDP datagram hits the network layer, backed by `GetExtendedTcpTable` / `GetExtendedUdpTable` for sockets created before Zenith started.

### Native Fast-Path vs. Cross-Interface Steering
- **Fast-Path**: If `GetBestRoute2` already routes the packet out the rule's target VPN `ifIndex` (and no domain SNI split-routing is active), packets pass unmodified at native kernel speed while WFP enforces the interface LUID lock.
- **Cross-Interface TCP Steering**: Outbound packets whose OS route differs from the rule's target adapter (e.g., routing via VPN B while Wi-Fi or VPN A is default, or bypassing a VPN via Wi-Fi) are rewritten via **Loopback NAT** (`127.0.0.1:nat_port -> 127.0.0.1:PROXY_TCP_PORT`). `TransparentTcpProxy` accepts the connection and opens an upstream socket pinned with:
  1. `setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, &htonl(target_if_index), ...)`
  2. `bind(sock, target_adapter_ipv4_addr)`
  If the secondary VPN adapter lacks a `0.0.0.0/0` route, `RouteManager::ensure_transient_route_v4` adds a transient high-metric (`9000`) route removed cleanly on shutdown.
- **Cross-Interface UDP Relay**: Outbound non-DNS UDP packets needing cross-interface steering are relayed through per-session UDP sockets bound via `IP_UNICAST_IF + bind(target_ip)`, with inbound replies re-injected via `WinDivertSend`.

---

## 4. Per-Website DNS & TLS SNI Pipeline

1. **DNS Interception (`UDP/53`)**: Outbound queries from browsers or Windows `Dnscache` (`svchost.exe`) are parsed (`DnsSniInspector::parse_dns_query`):
   - If the queried domain matches a `VPN_ONLY` rule whose target VPN is offline (or `BLOCK`), Zenith synthesizes and injects an `RCODE=5 (REFUSED)` reply—preventing ISP DNS leaks.
   - If the target VPN is online, the query is forwarded over a UDP socket strictly bound to the target VPN (`IP_UNICAST_IF`) to that VPN's DNS server, A/AAAA records are cached in `DomainIpCache`, and the reply is injected back to the requester.
2. **TLS SNI & HTTP Host Inspection**: On ports `80` and `443`, `TransparentTcpProxy` peeks the initial `ClientHello` / HTTP request header to extract the exact hostname (`SNI` / `Host:`), allowing two websites hosted behind the exact same Cloudflare/CDN IP to route differently (e.g., `siteA.com` locked to ExpressVPN while `siteB.com` bypasses direct).
3. **QUIC & DoH/DoT Guards**: Optional settings drop UDP/443 QUIC fallback (causing browsers to use inspectable TLS/TCP) and block port 853 DoT / known public DoH endpoints on non-VPN adapters.
