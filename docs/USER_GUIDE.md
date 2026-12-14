# User Guide

## 1. Selecting Your Primary VPN

1. Open `ZenithStudio.exe` and accept the Administrator UAC prompt.
2. In the top bar, open the **Primary VPN** dropdown (or click **Set Primary** on any card in **Overview -> System VPNs & Interfaces**).
3. Zenith automatically labels discovered adapters by vendor:
   - Commercial VPNs: ExpressVPN, Windscribe, Hide.me, Hotspot Shield, Proton VPN, NordVPN, Mullvad, Surfshark, X-VPN
   - Tunnels & Mesh: Tailscale, WireGuard, OpenVPN, WireSock, AmneziaWG
   - Windows Built-in VPNs: IKEv2, SSTP, L2TP, PPTP RAS profiles
   - Hotspots & Physical NICs: Mobile Hotspot / Wi-Fi Direct, USB RNDIS Tether, Wi-Fi, Ethernet

> **Note on Third-Party VPN "Network Lock" Settings**: If your VPN client (such as ExpressVPN or Windscribe) has its own global "Network Lock / Firewall" enabled, it blocks all non-VPN adapters system-wide. Locking apps *to* that VPN works either way; if you want to use Zenith's **Direct Bypass** (`DIRECT_ONLY`) rules alongside `VPN_ONLY` rules, turn off the third-party client's built-in global lock so Zenith manages split-tunneling and kill-switch enforcement.

---

## 2. Adding Applications (`Applications` Tab)

Click **+ Add Application** and select an app from:
- **Running**: Live processes with native app icons.
- **Installed**: Programs discovered from Start Menu shortcuts and Windows App Paths.
- **Browse `.exe` / Browse Folder**: Select any executable or an entire installation folder (`FOLDER_TREE`, catching child helper executables automatically).

### Available App Behaviors
| Behavior | Effect |
| --- | --- |
| **VPN Only** | Routes exclusively through the selected VPN (Primary or a specific VPN). **Blocks 100% of internet access if that VPN is offline.** |
| **Direct Bypass** | Sends traffic directly out your physical Wi-Fi/Ethernet NIC, bypassing any active system VPN. |
| **Block WAN** | Blocks internet access while allowing local LAN traffic (`192.168.x.x`, `10.x.x.x`, `172.16.x.x`). |
| **Block All** | Blocks both internet and local network traffic. |
| **Allow** | Uses normal Windows routing. |
| **Ask** | Holds connection and displays an interactive popup decision toast. |

Each app rule also offers quick toggles for **IPv6** (leak guard), **DNS** (tunnel-bound DNS), and **LAN** access.

---

## 3. Routing & Locking Websites (`Websites & IPs` Tab)

1. Enter a domain (`ifconfig.me`), wildcard (`*.openai.com`), or IPv4 CIDR (`104.16.0.0/12`).
2. Pick **VPN Only**, **Direct Bypass**, or **Block**, and choose the target VPN.
3. Keep **VPN DNS** and **Strict SNI** enabled for reliable per-domain isolation even across shared CDNs.
4. Learned IPs appear automatically on each website card as DNS/TLS traffic flows.

---

## 4. Verifying Zero Leaks (`Leak Audit` Tab)

Click **Run Audit** to:
- Probe every active VPN and physical adapter independently (`IP_UNICAST_IF`) and inspect each adapter's real **Public Exit IP** and **DNS Server**.
- Inspect the live **Windows Filtering Platform (BFE)** kernel filter list enforced by Zenith.
