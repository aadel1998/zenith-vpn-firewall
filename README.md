# Zenith VPN Firewall

**A portable, kernel-enforced per-application and per-website VPN router & fail-closed firewall for Windows 10/11 (x64).**

Zenith lets you pick **any VPN or network adapter installed on your Windows system**—including ExpressVPN, Windscribe, Hide.me, Hotspot Shield, Tailscale, WireGuard, OpenVPN, WireSock, X-VPN, Windows built-in IKEv2/SSTP/L2TP VPNs, Mobile Hotspots, or USB Tethers—and enforce exactly which applications and websites use which connection, with **zero internet leaks if the VPN drops**.

---

## Key Features

- **Universal VPN & Adapter Discovery**: Automatically detects active and offline VPN clients, Windows RAS profiles, Mobile Hotspots/RNDIS tethers, and physical Wi-Fi/Ethernet NICs while filtering out NDIS LightWeight Filter (`-0000`) shims.
- **Per-Application Firewall & Multi-VPN Split-Tunneling**:
  - `VPN_ONLY` (**Strict Kill Switch**): Locks the application exclusively to the selected VPN interface. If that VPN is offline or disconnects, traffic is blocked immediately at the kernel level—zero fallback to Wi-Fi/Ethernet.
  - `DIRECT_ONLY`: Bypasses active system VPNs via your physical WAN adapter.
  - `BLOCK_WAN` / `BLOCK` / `ALLOW` / `PROMPT` (interactive Ask popup).
  - Bind different applications to **different VPNs simultaneously** (or bind to `Primary VPN` controlled from the top bar).
- **Per-Website & CIDR Routing with DNS/SNI Lock**:
  - Intercepts outbound DNS (`UDP/53`) queries, synthesizing `REFUSED` when a protected domain's VPN is offline or forwarding queries exclusively inside the target VPN tunnel (`IP_UNICAST_IF`).
  - Inspects TLS `ClientHello` SNI and HTTP `Host:` headers so shared CDN IPs (Cloudflare, AWS, Akamai) route accurately per website.
  - Optional IPv6 leak guard, DoH/DoT bypass guard, and QUIC (`UDP/443`) fallback guard.
- **Portable Across Any Windows 10/11 x64 Computer**:
  - Compiles statically (`/MT` CRT + `WebView2LoaderStatic.lib`) with **zero** VC++ Redistributable, `.NET`, Python, or Node.js runtime requirements on target machines.
  - Compatible with **Secure Boot ON** (uses built-in Windows Filtering Platform + official Authenticode-signed `WinDivert64.sys`).
  - Stores rules portably in `data/config.json` using environment variables (`%LOCALAPPDATA%`, `%PROGRAMFILES%`, `%USERPROFILE%`) and vendor/description adapter matchers.
  - Includes optional one-click **Background Windows Service** (`ZenithFirewallService`) mode inside Settings.

---

## System Architecture

```mermaid
flowchart TD
    UI["ZenithStudio.exe (Un-elevated Win32 + Edge WebView2 React UI)"] <-->|"Length-Prefixed JSON-RPC over Named Pipe"| Core["ZenithEngine.exe (Elevated LocalSystem / Admin Engine)"]

    subgraph Kernel["Windows 10/11 Kernel & Network Stack"]
        WFP["Windows Filtering Platform (Fwpuclnt.dll / BFE)"]
        WD["Signed WinDivert 2.2.2 (SOCKET + NETWORK)"]
        Adapters["ExpressVPN · Windscribe · Hide.me · Hotspot · Tailscale · WireGuard · Wi-Fi"]
    end

    Core -->|"Persistent Fail-Closed Block + Dynamic Session Permit"| WFP
    Core -->|"Socket PID Tracking + Loopback NAT + DNS/SNI"| WD
    Core -->|"IP_UNICAST_IF + bind(adapter_ip) Sockets"| Adapters
```

Read the full deep dive in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Quick Start (Portable Distribution)

1. Download or build the portable release (`dist/ZenithStudio-Portable-win64.zip`).
2. Extract anywhere on any Windows 10/11 (x64) PC (Desktop, USB drive, etc.).
3. Run `ZenithStudio.exe` and accept the **Administrator (UAC)** prompt so `ZenithEngine.exe` can manage Windows WFP filters and load `WinDivert64.sys`.
4. Select your **Primary VPN**, then add Applications or Websites with **VPN Only (Strict Kill Switch)**.

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) and [docs/PORTABILITY_AND_DEPLOYMENT.md](docs/PORTABILITY_AND_DEPLOYMENT.md).

---

## Building From Source

### Prerequisites (Build Machine Only)
- Windows 10/11 x64
- Visual Studio 2022 / Build Tools 2022 (MSVC C++20 x64 + Windows 10/11 SDK)
- CMake 3.24+ & Ninja
- Node.js 18+ & npm

### Build, Test & Package

```powershell
# 1. Fetch & verify third-party SDKs (WinDivert 2.2.2, WebView2 SDK, nlohmann/json, doctest)
powershell -ExecutionPolicy Bypass -File .\scripts\fetch_deps.ps1

# 2. Build frontend, C++20 binaries, run tests, and package portable ZIP
powershell -ExecutionPolicy Bypass -File .\scripts\build_all.ps1
```

Outputs are generated in:
- `dist\ZenithStudio-Portable-win64\`
- `dist\ZenithStudio-Portable-win64.zip`

---

## Testing

- **Unit Tests** (`build\zenith_unit_tests.exe` / `ctest`):
  - Portable path normalization, rule precedence, Kill Switch offline blocking, multi-VPN separation, protected VPN infrastructure exemptions, DNS wire parsing & `REFUSED` synthesis, TLS `ClientHello` SNI & HTTP `Host` parsing, CIDR matching, and adapter vendor classification.
- **Live Integration Tests** (`build\zenith_live_tests.exe`):
  - Non-elevated: verifies `RouteManager::get_best_if_v4`, `ProcessResolver`, and `IP_UNICAST_IF` socket binding.
  - Elevated (run from Administrator terminal): verifies live `WfpFirewall` BFE sublayer/filter lifecycle and `WinDivert64.sys` driver loading.

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| `shared/` | Shared IPC JSON-RPC protocol, portable rule models, and Win32 UTF-8/path helpers |
| `engine/` | C++20 privileged core (`ZenithEngine.exe`): WFP, WinDivert, IOCP proxy, DNS/SNI, adapter discovery |
| `ui_host/` | Un-elevated Win32 + WebView2 desktop shell (`ZenithStudio.exe`), WIC icon extractor, tray & pipe client |
| `ui_web/` | React 19 + TypeScript + Tailwind CSS frontend UI |
| `tests/` | `doctest` unit & live integration tests |
| `scripts/` | Dependency downloader, build orchestrator, icon generator, portable packager |
| `docs/` | Detailed architecture, user guide, and portability documentation |

---

## License

Licensed under the [MIT License](LICENSE). See `LICENSE` for third-party component notices.
