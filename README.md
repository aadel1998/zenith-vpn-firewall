# Zenith VPN Firewall

Choose the VPN that an app or website should use on Windows.<br>
Lock an app and the programs it starts, including terminals and tools.<br>
If the VPN drops, Zenith aims to block those connections while leaving other apps online.

**1.0.2.** ExpressVPN drop and recovery were observed on one Windows 11 computer. [See the test results and limits](docs/RELEASE_REVIEW.md). Verify with a non-sensitive app before relying on a rule.

![First run in browser preview](docs/after-dark.png)

## Help and setup

Open **Help & setup** in the sidebar or read the [step-by-step user guide](docs/USER_GUIDE.md). Search for a topic such as Chrome, offline or backup. The same guide is included as USER_GUIDE.txt in the portable ZIP.

![Help and setup in the offline preview](docs/help.png)

## Quick start

1. On Windows 10 or 11 x64, download the portable ZIP and compare its published SHA-256 with `Get-FileHash .\ZenithVPN-Portable-win64.zip`. Extract all files to a trusted local folder. Keep the DLL and driver alongside the programs. Install the Microsoft Edge WebView2 Runtime if missing.
2. Open ZenithVPN.exe. The engine requests elevation to configure the firewall. Zenith's executables are unsigned, so SmartScreen may show an unknown publisher warning. Check your download source and checksum before deciding whether to continue.
3. Connect your VPN, then select **Primary VPN**. Leave **Global Lock** off for per-app protection.
4. Open **Applications → Lock an app**. Search, select apps and confirm. Whole-folder matching covers helpers in the installation directory. Child matching follows programs started elsewhere. Review shared folders before saving.
5. For sites, open **Websites & IPs** and enter domains or address ranges. Test the public IP from the actual locked app with the VPN connected, disconnected and restored. Compare with an unlocked app.

## VPN compatibility

Zenith uses an existing Windows network adapter. It does not provide a VPN subscription. Candidates include ExpressVPN, Hide.me, Windscribe, WireGuard, OpenVPN, Windows VPNs and Tailscale with an exit node. Select the adapter manually if automatic detection is ambiguous. A mesh connection alone does not establish internet routing. Provider versions and split-tunnel modes vary.

## How it works and where it can fall short

Windows Filtering Platform applies executable blocks and temporary VPN permissions. WinDivert supports packet steering, child matching and website inspection. See [architecture](docs/ARCHITECTURE.md).

- An adapter marked connected does not prove which public IP a specific app uses.
- Child locking requires a functioning engine and WinDivert. Process discovery can lag. Folder pre-scanning has depth and file-count limits.
- Windows shares its DNS cache. Encrypted lookups, hidden hostnames and shared addresses can prevent reliable site matching. Lock the whole application for sensitive work.
- Local network access can be allowed separately. Review that setting if a local proxy can reach the internet.
- Service mode uses a shared policy on this computer. Keep the service installation in a folder only trusted administrators can modify.

## FAQ

**Will rules survive a restart?** Portable mode uses data/config.json and ends on a clean exit. In Settings, choose Keep protection on after restart and install the service for persistent app blocks. Service rules live in %ProgramData%\ZenithStudio.

**Why is my app offline?** Check the selected VPN, engine status and rule target. Check Leak Audit before changing a rule. A disconnected or mismatched adapter can leave the app blocked.

**How do I uninstall?** Export rules first. In Settings choose **Uninstall Service** before moving or deleting the installation. Confirm removal, exit Zenith from the tray, and check connectivity. If removal fails, retain the installation for recovery. Back up any local data before removing files.

## Build from source

Use Windows x64, Visual Studio 2022 Build Tools with Desktop C++, Windows SDK, Ninja, CMake 3.24+ and Node.js 22+. From an x64 Native Tools shell with PowerShell:

```powershell
./scripts/fetch_deps.ps1
npm ci --prefix ui_web
npm --prefix ui_web run build
node ui_web/test-bridge.mjs
node ui_web/test-poll.mjs
./tests/test_vpn_monitor.ps1
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2
./build/zenith_unit_tests.exe
./scripts/package_portable.ps1
```

Use the new ZIP in dist. Packaging preserves any existing installation. See [Contributing](CONTRIBUTING.md), [security reporting](SECURITY.md), [changes](CHANGELOG.md) and [third-party notices](THIRD_PARTY_NOTICES.md). Zenith code is [MIT licensed](LICENSE).
