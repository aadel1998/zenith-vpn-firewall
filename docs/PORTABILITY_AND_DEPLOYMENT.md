# Portability & Deployment Across Computers

Zenith VPN Firewall is engineered to move seamlessly across Windows 10/11 (x64) machines with zero setup dependencies.

## Why It Works Out-of-the-Box on Other PCs

1. **Zero Runtime Dependencies**:
   - Both `ZenithStudio.exe` and `ZenithEngine.exe` compile statically against the MSVC Runtime (`/MT`) and `WebView2LoaderStatic.lib`.
   - Target machines do **not** need Visual C++ Redistributable, `.NET`, Python, or Node.js installed (only Windows 10/11's built-in Edge WebView2 runtime).
2. **Secure Boot Compatible**:
   - Kernel enforcement uses Windows' built-in Base Filtering Engine (WFP) alongside official Authenticode-signed `WinDivert64.sys` (v2.2.2). No Test-Signing Mode or Secure Boot changes are required.
3. **Portable Rule Encoding (`data/config.json`)**:
   - Application paths automatically normalize user/system prefixes (`%LOCALAPPDATA%`, `%APPDATA%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%USERPROFILE%`, `%WINDIR%`) or can match by process basename (`chrome.exe`).
   - Target VPNs store portable vendor tags (`expressvpn`, `windscribe`, `hideme`, `hotspot_shield`, `tailscale`, etc.) and description patterns, automatically resolving to the target computer's local adapter `ifIndex` and `LUID`.

## Portable Mode vs. Windows Service Mode

- **Portable Mode (Default)**:
  - Copy `dist/ZenithStudio-Portable-win64/` anywhere (USB stick, Desktop, OneDrive, another PC).
  - Run `ZenithStudio.exe` -> accept UAC -> rules save in `.\data\config.json` right inside the portable folder.
  - Closing `ZenithStudio.exe` cleanly stops `ZenithEngine.exe` and removes dynamic/transient WFP & route entries.
- **Background Service Mode (Optional)**:
  - In **Settings -> Background Service**, click **Install Service** to register `ZenithFirewallService` (`LocalSystem`, auto-start depending on `BFE` and `Tcpip`).
  - Allows launching `ZenithStudio.exe` without a UAC prompt each time and supports persistent background protection.
  - Configuration in Service Mode is stored in `%ProgramData%\ZenithStudio\config.json` (and profiles can be moved anytime via **Export .json / Import .json**).
