#include "adapter_inventory.hpp"

#include <ras.h>
#include <raserror.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

#include "win_helpers.hpp"

namespace zenith {

namespace {

bool is_apipa_v4(const IN_ADDR& addr) {
    const uint32_t ip = ntohl(addr.s_addr);
    // 169.254.0.0/16
    return (ip & 0xFFFF0000u) == 0xA9FE0000u;
}

bool is_loopback_v4(const IN_ADDR& addr) {
    const uint32_t ip = ntohl(addr.s_addr);
    return (ip & 0xFF000000u) == 0x7F000000u;
}

bool is_link_local_v6(const IN6_ADDR& addr) {
    return IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_LOOPBACK(&addr);
}

std::string sockaddr_to_string(const SOCKADDR* sa) {
    if (!sa) return {};
    char buf[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        auto* sin = reinterpret_cast<const SOCKADDR_IN*>(sa);
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        return buf;
    }
    if (sa->sa_family == AF_INET6) {
        auto* sin6 = reinterpret_cast<const SOCKADDR_IN6*>(sa);
        inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        return buf;
    }
    return {};
}

bool contains_ci(const std::string& haystack_lower, const char* needle) {
    return haystack_lower.find(needle) != std::string::npos;
}

struct VendorRule {
    const char* needle;
    const char* vendor_tag;
    const char* label_prefix;
    AdapterCategory category;
};

static constexpr VendorRule kVendorRules[] = {
    {"expressvpn", "expressvpn", "ExpressVPN", AdapterCategory::VPN_COMMERCIAL},
    {"windscribe", "windscribe", "Windscribe VPN", AdapterCategory::VPN_COMMERCIAL},
    {"hide.me", "hideme", "Hide.me VPN", AdapterCategory::VPN_COMMERCIAL},
    {"hideme", "hideme", "Hide.me VPN", AdapterCategory::VPN_COMMERCIAL},
    {"hotspot shield", "hotspot_shield", "Hotspot Shield", AdapterCategory::VPN_COMMERCIAL},
    {"hotspotshield", "hotspot_shield", "Hotspot Shield", AdapterCategory::VPN_COMMERCIAL},
    {"hydra", "hotspot_shield", "Hotspot Shield (Hydra)", AdapterCategory::VPN_COMMERCIAL},
    {"protonvpn", "protonvpn", "Proton VPN", AdapterCategory::VPN_COMMERCIAL},
    {"proton", "protonvpn", "Proton VPN", AdapterCategory::VPN_COMMERCIAL},
    {"nordlynx", "nordvpn", "NordVPN (NordLynx)", AdapterCategory::VPN_COMMERCIAL},
    {"nordvpn", "nordvpn", "NordVPN", AdapterCategory::VPN_COMMERCIAL},
    {"mullvad", "mullvad", "Mullvad VPN", AdapterCategory::VPN_COMMERCIAL},
    {"surfshark", "surfshark", "Surfshark VPN", AdapterCategory::VPN_COMMERCIAL},
    {"x-vpn", "xvpn", "X-VPN", AdapterCategory::VPN_COMMERCIAL},
    {"xvpn", "xvpn", "X-VPN", AdapterCategory::VPN_COMMERCIAL},
    {"cyberghost", "cyberghost", "CyberGhost VPN", AdapterCategory::VPN_COMMERCIAL},
    {"private internet access", "pia", "Private Internet Access", AdapterCategory::VPN_COMMERCIAL},
    {"pia ", "pia", "Private Internet Access", AdapterCategory::VPN_COMMERCIAL},
    {"wiresock", "wiresock", "WireSock VPN", AdapterCategory::VPN_TUNNEL},
    {"tailscale", "tailscale", "Tailscale", AdapterCategory::VPN_TUNNEL},
    {"wireguard", "wireguard", "WireGuard Tunnel", AdapterCategory::VPN_TUNNEL},
    {"openvpn", "openvpn", "OpenVPN", AdapterCategory::VPN_TUNNEL},
    {"wintun", "wintun", "Wintun VPN", AdapterCategory::VPN_TUNNEL},
    {"tap-windows", "openvpn", "TAP-Windows VPN", AdapterCategory::VPN_TUNNEL},
    {"amnezia", "amneziawg", "AmneziaWG", AdapterCategory::VPN_TUNNEL},
    {"wan miniport (ikev2)", "ras_vpn", "Windows VPN (IKEv2)", AdapterCategory::VPN_RAS},
    {"wan miniport (sstp)", "ras_vpn", "Windows VPN (SSTP)", AdapterCategory::VPN_RAS},
    {"wan miniport (l2tp)", "ras_vpn", "Windows VPN (L2TP)", AdapterCategory::VPN_RAS},
    {"wan miniport (pptp)", "ras_vpn", "Windows VPN (PPTP)", AdapterCategory::VPN_RAS},
    {"wi-fi direct", "mobile_hotspot", "Mobile Hotspot / Wi-Fi Direct", AdapterCategory::HOTSPOT_TETHER},
    {"hosted network", "mobile_hotspot", "Mobile Hotspot", AdapterCategory::HOTSPOT_TETHER},
    {"rndis", "mobile_hotspot", "USB Tether / Mobile Hotspot", AdapterCategory::HOTSPOT_TETHER},
    {"vmware", "vmware", "VMware Virtual Adapter", AdapterCategory::VIRTUAL_OTHER},
    {"hyper-v", "hyperv", "Hyper-V / WSL Switch", AdapterCategory::VIRTUAL_OTHER},
    {"wsl", "hyperv", "WSL Virtual Adapter", AdapterCategory::VIRTUAL_OTHER},
    {"virtualbox", "virtualbox", "VirtualBox Host-Only", AdapterCategory::VIRTUAL_OTHER},
    {"km-test loopback", "loopback", "Loopback Test Adapter", AdapterCategory::VIRTUAL_OTHER},
    {"kernel debug", "virtual_other", "Kernel Debug Adapter", AdapterCategory::VIRTUAL_OTHER},
    {"teredo", "virtual_other", "Teredo Tunnel", AdapterCategory::VIRTUAL_OTHER},
    {"6to4", "virtual_other", "6to4 Adapter", AdapterCategory::VIRTUAL_OTHER},
    {"ip-https", "virtual_other", "IP-HTTPS Tunnel", AdapterCategory::VIRTUAL_OTHER},
    {"wan miniport (network monitor)", "virtual_other", "WAN Miniport Monitor", AdapterCategory::VIRTUAL_OTHER},
    {"wan miniport (ip", "virtual_other", "WAN Miniport (IP)", AdapterCategory::VIRTUAL_OTHER},
    {"wan miniport (pppoe)", "virtual_other", "WAN Miniport (PPPoE)", AdapterCategory::VIRTUAL_OTHER},
};

bool is_generic_tunnel_tag(const std::string& tag) {
    return tag == "openvpn" || tag == "wireguard" || tag == "wintun" || tag == "vpn_generic";
}

// Tunnel programs that VPN apps ship and start for each connection.
bool is_tunnel_helper_name(const std::string& base_lower) {
    if (base_lower.rfind("openvpn", 0) == 0) return true;   // openvpn.exe, openvpn-*.exe
    if (base_lower.rfind("wireguard", 0) == 0) return true; // wireguard.exe, wireguard-go.exe
    if (base_lower.rfind("wg", 0) == 0) return true;        // wg.exe, wgservice.exe
    if (base_lower.rfind("amneziawg", 0) == 0) return true;
    if (base_lower.find("tunnel") != std::string::npos) return true;
    return false;
}

// Vendor tags of VPN apps whose tunnel program is running right now. Needs to run elevated
// to read the path of tunnel programs started by a VPN service.
std::vector<std::string> running_tunnel_owner_vendors() {
    std::vector<std::string> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            const std::string base = util::to_lower_ascii(util::wide_to_utf8(pe.szExeFile));
            if (!is_tunnel_helper_name(base)) continue;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!h) continue;
            wchar_t buf[MAX_PATH * 2]{};
            DWORD len = static_cast<DWORD>(std::size(buf));
            if (QueryFullProcessImageNameW(h, 0, buf, &len)) {
                std::string vendor = AdapterInventory::vendor_from_process_path(util::wide_to_utf8(buf));
                if (!vendor.empty() && std::find(out.begin(), out.end(), vendor) == out.end()) out.push_back(vendor);
            }
            CloseHandle(h);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

void scan_installed_vpn_clients(std::vector<AdapterInfo>& out_adapters,
                                const std::unordered_set<std::string>& present_vendors) {
    struct KnownClient {
        const wchar_t* reg_pattern;
        const char* vendor_tag;
        const char* display_name;
        const char* description;
    };
    static constexpr KnownClient kKnownClients[] = {
        {L"expressvpn", "expressvpn", "ExpressVPN (Installed)", "ExpressVPN Client"},
        {L"windscribe", "windscribe", "Windscribe VPN (Offline)", "Windscribe Client Virtual Adapter"},
        {L"hide.me", "hideme", "Hide.me VPN (Offline)", "Hide.me VPN Client"},
        {L"hotspot shield", "hotspot_shield", "Hotspot Shield (Offline)", "Hotspot Shield Client"},
        {L"wireguard", "wireguard", "WireGuard (Installed)", "WireGuard Tunnel"},
        {L"tailscale", "tailscale", "Tailscale (Installed)", "Tailscale Tunnel"},
        {L"x-vpn", "xvpn", "X-VPN (Installed)", "X-VPN Client"},
        {L"proton vpn", "protonvpn", "Proton VPN (Installed)", "Proton VPN Client"},
        {L"nordvpn", "nordvpn", "NordVPN (Installed)", "NordVPN Client"},
        {L"mullvad", "mullvad", "Mullvad VPN (Installed)", "Mullvad VPN Client"},
    };

    static constexpr const wchar_t* kUninstallRoots[] = {
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    };

    std::unordered_set<std::string> found_clients;
    for (const auto* root_path : kUninstallRoots) {
        HKEY hRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, root_path, 0, KEY_READ, &hRoot) != ERROR_SUCCESS) {
            continue;
        }
        DWORD index = 0;
        wchar_t subkey[256]{};
        DWORD subkey_len = 256;
        while (RegEnumKeyExW(hRoot, index++, subkey, &subkey_len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            subkey_len = 256;
            HKEY hSub = nullptr;
            if (RegOpenKeyExW(hRoot, subkey, 0, KEY_READ, &hSub) == ERROR_SUCCESS) {
                wchar_t name_buf[512]{};
                DWORD name_bytes = sizeof(name_buf);
                DWORD type = 0;
                if (RegQueryValueExW(hSub, L"DisplayName", nullptr, &type, reinterpret_cast<LPBYTE>(name_buf), &name_bytes) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    std::wstring wname(name_buf);
                    std::wstring wlower = util::to_lower_wide(wname);
                    for (const auto& kc : kKnownClients) {
                        if (wlower.find(kc.reg_pattern) != std::wstring::npos) {
                            found_clients.insert(kc.vendor_tag);
                        }
                    }
                }
                RegCloseKey(hSub);
            }
        }
        RegCloseKey(hRoot);
    }

    for (const auto& kc : kKnownClients) {
        if (found_clients.count(kc.vendor_tag) && !present_vendors.count(kc.vendor_tag)) {
            AdapterInfo info;
            info.id = std::string("installed:") + kc.vendor_tag;
            info.friendly_name = kc.display_name;
            info.display_name = kc.display_name;
            info.description = kc.description;
            info.vendor_tag = kc.vendor_tag;
            info.category = AdapterCategory::VPN_COMMERCIAL;
            info.is_up = false;
            info.is_connected = false;
            info.is_installed_only = true;
            out_adapters.push_back(std::move(info));
        }
    }
}

void scan_ras_vpn_entries(std::vector<AdapterInfo>& out_adapters) {
    DWORD size = sizeof(RASENTRYNAMEW) * 16;
    DWORD count = 0;
    std::vector<BYTE> buf(size);
    auto* entries = reinterpret_cast<LPRASENTRYNAMEW>(buf.data());
    entries[0].dwSize = sizeof(RASENTRYNAMEW);

    DWORD res = RasEnumEntriesW(nullptr, nullptr, entries, &size, &count);
    if (res == ERROR_BUFFER_TOO_SMALL) {
        buf.resize(size);
        entries = reinterpret_cast<LPRASENTRYNAMEW>(buf.data());
        entries[0].dwSize = sizeof(RASENTRYNAMEW);
        res = RasEnumEntriesW(nullptr, nullptr, entries, &size, &count);
    }
    if (res != ERROR_SUCCESS || count == 0) return;

    for (DWORD i = 0; i < count; ++i) {
        std::string name = util::wide_to_utf8(entries[i].szEntryName);
        AdapterInfo info;
        info.id = "ras:" + util::to_lower_ascii(name);
        info.friendly_name = name;
        info.display_name = name + " (Windows RAS VPN)";
        info.description = "Windows Dial-up/IKEv2/SSTP/L2TP Profile: " + name;
        info.vendor_tag = "ras_vpn";
        info.category = AdapterCategory::VPN_RAS;
        info.is_installed_only = true;
        out_adapters.push_back(std::move(info));
    }
}

} // namespace

AdapterInventory::~AdapterInventory() {
    stop_watching();
}

std::string AdapterInventory::vendor_from_process_path(const std::string& exe_path) {
    std::string p = util::to_lower_ascii(exe_path);
    std::replace(p.begin(), p.end(), '/', '\\');
    // Only commercial VPN apps: a plain OpenVPN / WireGuard install says nothing about who owns it.
    for (const auto& rule : kVendorRules) {
        if (rule.category != AdapterCategory::VPN_COMMERCIAL) continue;
        if (contains_ci(p, rule.needle)) return rule.vendor_tag;
    }
    return {};
}

int AdapterInventory::attribute_generic_tunnels(std::vector<AdapterInfo>& adapters,
                                                const std::vector<std::string>& tunnel_owner_vendors) {
    // Drop vendors whose own (clearly named) adapter is already up: that adapter is theirs.
    std::vector<std::string> owners;
    for (const auto& v : tunnel_owner_vendors) {
        bool has_own = false;
        for (const auto& a : adapters) has_own |= (a.is_up && a.vendor_tag == v);
        if (!has_own && std::find(owners.begin(), owners.end(), v) == owners.end()) owners.push_back(v);
    }
    // Two VPN apps tunnelling at once: we can't tell which adapter is whose, so guess nothing.
    if (owners.size() != 1) return 0;
    const std::string& vendor = owners.front();

    const char* label = vendor.c_str();
    for (const auto& rule : kVendorRules) {
        if (vendor == rule.vendor_tag) { label = rule.label_prefix; break; }
    }

    int changed = 0;
    for (auto& a : adapters) {
        if (!a.is_up || a.if_index == 0 || !is_generic_tunnel_tag(a.vendor_tag)) continue;
        a.vendor_tag = vendor;
        a.category = AdapterCategory::VPN_COMMERCIAL;
        a.display_name = std::string(label) + " (" + (a.friendly_name.empty() ? a.description : a.friendly_name) + ")";
        ++changed;
    }
    return changed;
}

void AdapterInventory::classify_adapter(
    const std::string& friendly_name,
    const std::string& description,
    IFTYPE if_type,
    std::string& out_vendor_tag,
    std::string& out_display_name,
    AdapterCategory& out_category) {

    const std::string combined_lower = util::to_lower_ascii(friendly_name + " " + description);

    for (const auto& rule : kVendorRules) {
        if (contains_ci(combined_lower, rule.needle)) {
            out_vendor_tag = rule.vendor_tag;
            out_category = rule.category;
            if (!friendly_name.empty() && util::to_lower_ascii(friendly_name).find(rule.needle) != std::string::npos) {
                out_display_name = friendly_name;
            } else if (!friendly_name.empty()) {
                out_display_name = std::string(rule.label_prefix) + " (" + friendly_name + ")";
            } else {
                out_display_name = rule.label_prefix;
            }
            return;
        }
    }

    if (if_type == IF_TYPE_SOFTWARE_LOOPBACK) {
        out_vendor_tag = "loopback";
        out_category = AdapterCategory::VIRTUAL_OTHER;
        out_display_name = friendly_name.empty() ? "Loopback" : friendly_name;
        return;
    }

    if (if_type == IF_TYPE_IEEE80211) {
        out_vendor_tag = "wifi";
        out_category = AdapterCategory::PHYSICAL_WAN;
        out_display_name = friendly_name.empty() ? "Wi-Fi" : (friendly_name + " (Wi-Fi)");
        return;
    }

    if (if_type == IF_TYPE_ETHERNET_CSMACD) {
        out_vendor_tag = "ethernet";
        out_category = AdapterCategory::PHYSICAL_WAN;
        out_display_name = friendly_name.empty() ? "Ethernet" : (friendly_name + " (Ethernet)");
        return;
    }

    if (if_type == IF_TYPE_PROP_VIRTUAL || if_type == IF_TYPE_TUNNEL || if_type == IF_TYPE_PPP) {
        out_vendor_tag = "vpn_generic";
        out_category = AdapterCategory::VPN_TUNNEL;
        out_display_name = friendly_name.empty() ? description : (friendly_name + " (Virtual Tunnel)");
        return;
    }

    out_vendor_tag = "other";
    out_category = AdapterCategory::VIRTUAL_OTHER;
    out_display_name = friendly_name.empty() ? description : friendly_name;
}

std::vector<AdapterInfo> AdapterInventory::scan() {
    std::vector<AdapterInfo> result;

    // 1. Fetch routing table to know default route & per-interface default route presence
    std::unordered_map<uint32_t, bool> iface_has_default_v4;
    uint32_t best_default_if_index = 0;
    uint64_t best_default_metric = UINT64_MAX;

    std::unordered_map<uint32_t, uint32_t> iface_metrics;
    PMIB_IPINTERFACE_TABLE ip_iface_table = nullptr;
    if (GetIpInterfaceTable(AF_INET, &ip_iface_table) == NO_ERROR && ip_iface_table) {
        for (ULONG i = 0; i < ip_iface_table->NumEntries; ++i) {
            iface_metrics[ip_iface_table->Table[i].InterfaceIndex] = ip_iface_table->Table[i].Metric;
        }
        FreeMibTable(ip_iface_table);
    }

    PMIB_IPFORWARD_TABLE2 fwd_table = nullptr;
    if (GetIpForwardTable2(AF_INET, &fwd_table) == NO_ERROR && fwd_table) {
        for (ULONG i = 0; i < fwd_table->NumEntries; ++i) {
            const auto& row = fwd_table->Table[i];
            const uint8_t prefix = row.DestinationPrefix.PrefixLength;
            // Full default route (0.0.0.0/0) or OpenVPN split-default (0.0.0.0/1, 128.0.0.0/1)
            if (prefix == 0 || prefix == 1) {
                iface_has_default_v4[row.InterfaceIndex] = true;
                const uint32_t if_metric = iface_metrics.count(row.InterfaceIndex) ? iface_metrics[row.InterfaceIndex] : 0;
                // Prefer /1 over /0 if tie, otherwise lowest effective metric
                const uint64_t score = (static_cast<uint64_t>(row.Metric + if_metric) << 8) + (1 - prefix);
                if (score < best_default_metric) {
                    best_default_metric = score;
                    best_default_if_index = row.InterfaceIndex;
                }
            }
        }
        FreeMibTable(fwd_table);
    }

    // 2. Fetch interface byte counters and filter-interface LUIDs via GetIfTable2
    std::unordered_map<uint64_t, std::pair<uint64_t, uint64_t>> iface_bytes;
    std::unordered_set<uint64_t> filter_luids;
    PMIB_IF_TABLE2 if_table = nullptr;
    if (GetIfTable2(&if_table) == NO_ERROR && if_table) {
        for (ULONG i = 0; i < if_table->NumEntries; ++i) {
            const auto& row = if_table->Table[i];
            if (row.InterfaceAndOperStatusFlags.FilterInterface) {
                filter_luids.insert(row.InterfaceLuid.Value);
            }
            iface_bytes[row.InterfaceLuid.Value] = {row.InOctets, row.OutOctets};
        }
        FreeMibTable(if_table);
    }

    // 3. Enumerate real adapters via GetAdaptersAddresses (exclude NDIS light-weight filter shims)
    ULONG buf_len = 64 * 1024;
    std::vector<BYTE> buf(buf_len);
    const ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
    }

    std::unordered_set<std::string> present_vendors;

    if (ret == NO_ERROR) {
        for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
            if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if (filter_luids.count(aa->Luid.Value) > 0) continue;

            std::string raw_desc = aa->Description ? util::wide_to_utf8(aa->Description) : "";
            std::string raw_desc_lower = util::to_lower_ascii(raw_desc);
            if (raw_desc_lower.find("-qos packet scheduler") != std::string::npos ||
                raw_desc_lower.find("-wfp ") != std::string::npos ||
                raw_desc_lower.find("packet filter driver") != std::string::npos ||
                raw_desc_lower.find("filter driver-00") != std::string::npos ||
                raw_desc_lower.find("lightweight filter") != std::string::npos) {
                continue;
            }

            AdapterInfo info;
            info.if_index = aa->IfIndex;
            info.luid = aa->Luid.Value;
            info.guid = aa->AdapterName ? util::to_lower_ascii(aa->AdapterName) : "";
            info.friendly_name = aa->FriendlyName ? util::wide_to_utf8(aa->FriendlyName) : "";
            info.description = aa->Description ? util::wide_to_utf8(aa->Description) : "";
            info.interface_metric = iface_metrics.count(aa->IfIndex) ? iface_metrics[aa->IfIndex] : aa->Ipv4Metric;

            classify_adapter(info.friendly_name, info.description, aa->IfType,
                             info.vendor_tag, info.display_name, info.category);

            info.id = !info.guid.empty() ? ("guid:" + info.guid) : ("luid:" + std::to_string(info.luid));

            const bool oper_up = (aa->OperStatus == IfOperStatusUp);

            for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                const auto* sa = ua->Address.lpSockaddr;
                if (!sa) continue;
                if (sa->sa_family == AF_INET) {
                    const auto* sin = reinterpret_cast<const SOCKADDR_IN*>(sa);
                    if (!is_apipa_v4(sin->sin_addr) && !is_loopback_v4(sin->sin_addr)) {
                        info.ipv4_addresses.push_back(sockaddr_to_string(sa));
                        info.has_ipv4 = true;
                    }
                } else if (sa->sa_family == AF_INET6) {
                    const auto* sin6 = reinterpret_cast<const SOCKADDR_IN6*>(sa);
                    if (!is_link_local_v6(sin6->sin6_addr)) {
                        info.ipv6_addresses.push_back(sockaddr_to_string(sa));
                        info.has_ipv6 = true;
                    }
                }
            }

            for (auto* gw = aa->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
                const auto* sa = gw->Address.lpSockaddr;
                if (sa && sa->sa_family == AF_INET) {
                    info.gateways_v4.push_back(sockaddr_to_string(sa));
                }
            }

            for (auto* dns = aa->FirstDnsServerAddress; dns != nullptr; dns = dns->Next) {
                const auto* sa = dns->Address.lpSockaddr;
                if (sa && sa->sa_family == AF_INET) {
                    info.dns_v4.push_back(sockaddr_to_string(sa));
                }
            }

            if (auto it = iface_bytes.find(info.luid); it != iface_bytes.end()) {
                info.rx_bytes = it->second.first;
                info.tx_bytes = it->second.second;
            }

            info.has_default_v4_route = iface_has_default_v4.count(info.if_index) > 0;
            info.is_default_route = (info.if_index != 0 && info.if_index == best_default_if_index);
            info.is_up = oper_up && (info.has_ipv4 || info.has_ipv6);
            info.is_connected = info.is_up;

            // Track discovered VPN vendors so we don't duplicate offline installed entries
            if (info.category == AdapterCategory::VPN_COMMERCIAL ||
                info.category == AdapterCategory::VPN_TUNNEL) {
                present_vendors.insert(info.vendor_tag);
            }

            result.push_back(std::move(info));
        }
    }

    // 3b. Label plain OpenVPN / WireGuard / Wintun adapters with the VPN app that runs them
    //     (e.g. Hide.me uses a plain "OpenVPN Data Channel Offload" adapter).
    bool any_generic_up = false;
    for (const auto& a : result) any_generic_up |= (a.is_up && is_generic_tunnel_tag(a.vendor_tag));
    if (any_generic_up && attribute_generic_tunnels(result, running_tunnel_owner_vendors()) > 0) {
        for (const auto& a : result) {
            if (a.is_up && a.category == AdapterCategory::VPN_COMMERCIAL) present_vendors.insert(a.vendor_tag);
        }
    }

    // 4. Add installed-but-disconnected VPNs & Windows RAS profiles so users can bind rules pre-connect
    scan_ras_vpn_entries(result);
    scan_installed_vpn_clients(result, present_vendors);

    // Sort: Connected VPNs first, then Offline VPNs, then Hotspots/Physical WAN, then Virtual/Other
    auto rank_cat = [](const AdapterInfo& a) -> int {
        if (a.category == AdapterCategory::VPN_COMMERCIAL || a.category == AdapterCategory::VPN_TUNNEL || a.category == AdapterCategory::VPN_RAS) {
            return a.is_up ? 0 : 1;
        }
        if (a.category == AdapterCategory::HOTSPOT_TETHER) return a.is_up ? 2 : 3;
        if (a.category == AdapterCategory::PHYSICAL_WAN) return a.is_up ? 4 : 5;
        return 6;
    };

    std::sort(result.begin(), result.end(), [&](const AdapterInfo& a, const AdapterInfo& b) {
        int ra = rank_cat(a), rb = rank_cat(b);
        if (ra != rb) return ra < rb;
        if (a.is_default_route != b.is_default_route) return a.is_default_route > b.is_default_route;
        return a.display_name < b.display_name;
    });

    {
        std::lock_guard<std::mutex> lock(mu_);
        cached_ = result;
    }
    return result;
}

std::vector<AdapterInfo> AdapterInventory::get_cached() const {
    std::lock_guard<std::mutex> lock(mu_);
    return cached_;
}

std::optional<AdapterInfo> AdapterInventory::find_best_direct_wan(const std::vector<AdapterInfo>& adapters) {
    // Prefer an UP Physical WAN (or Hotspot/Tether) with a default route or gateway
    const AdapterInfo* best = nullptr;
    for (const auto& a : adapters) {
        if (!a.is_up || !a.has_ipv4) continue;
        if (a.category != AdapterCategory::PHYSICAL_WAN && a.category != AdapterCategory::HOTSPOT_TETHER) continue;
        if (!best) {
            best = &a;
            continue;
        }
        bool a_gw = !a.gateways_v4.empty() || a.has_default_v4_route;
        bool b_gw = !best->gateways_v4.empty() || best->has_default_v4_route;
        if (a_gw && !b_gw) {
            best = &a;
        } else if (a_gw == b_gw && a.interface_metric < best->interface_metric) {
            best = &a;
        }
    }
    if (best) return *best;
    return std::nullopt;
}

std::optional<AdapterInfo> AdapterInventory::resolve_selector(
    const AdapterSelector& selector,
    const AdapterSelector& primary_vpn_selector,
    const std::vector<AdapterInfo>& adapters) {

    if (selector.mode == SelectorMode::DIRECT_WAN) {
        return find_best_direct_wan(adapters);
    }

    const AdapterSelector& eff = (selector.mode == SelectorMode::PRIMARY_VPN) ? primary_vpn_selector : selector;

    // If Primary VPN is unconfigured, auto-pick the best connected *internet* VPN.
    // Mesh networks (Tailscale, ZeroTier) are tunnels too, but without an exit node they only
    // reach your own devices. Picking one would make "VPN only" apps look protected while they
    // either have no internet or get a transient default route through the mesh.
    if (eff.vendor_tag.empty() && eff.description_pattern.empty() && eff.preferred_guid.empty() && eff.alias_pattern.empty()) {
        const AdapterInfo* best = nullptr;
        int best_score = -1;
        for (const auto& a : adapters) {
            if (!a.is_up || !a.has_ipv4) continue;
            if (a.category != AdapterCategory::VPN_COMMERCIAL && a.category != AdapterCategory::VPN_TUNNEL &&
                a.category != AdapterCategory::VPN_RAS) {
                continue;
            }
            const bool mesh = (a.vendor_tag == "tailscale" || a.vendor_tag == "zerotier");
            if (mesh && !a.has_default_v4_route) continue; // mesh without exit node
            int score = 0;
            if (a.has_default_v4_route) score += 100;    // the VPN that actually carries internet traffic
            if (a.category == AdapterCategory::VPN_COMMERCIAL) score += 20;
            if (a.category == AdapterCategory::VPN_RAS) score += 10;
            if (score > best_score) {
                best_score = score;
                best = &a;
            }
        }
        if (best) return *best;
        return std::nullopt;
    }

    // 1. Exact GUID match (fast-path on current machine)
    if (!eff.preferred_guid.empty()) {
        const std::string g_lower = util::to_lower_ascii(eff.preferred_guid);
        for (const auto& a : adapters) {
            if (!a.guid.empty() && a.guid == g_lower) return a;
        }
    }

    // 2. Vendor tag + description pattern (portable across computers!)
    const std::string desc_pat = util::to_lower_ascii(eff.description_pattern);
    const std::string alias_pat = util::to_lower_ascii(eff.alias_pattern);

    const AdapterInfo* best_match = nullptr;
    int best_score = -1;

    for (const auto& a : adapters) {
        int score = 0;
        if (!eff.vendor_tag.empty() && a.vendor_tag == eff.vendor_tag) {
            score += 50;
        }
        if (!desc_pat.empty()) {
            const std::string dl = util::to_lower_ascii(a.description + " " + a.display_name);
            if (dl.find(desc_pat) != std::string::npos) score += 40;
        }
        if (!alias_pat.empty()) {
            const std::string al = util::to_lower_ascii(a.friendly_name);
            if (al.find(alias_pat) != std::string::npos) score += 20;
        }
        if (score == 0) continue;

        // Strongly prefer live connected adapters over offline/installed-only stubs
        if (a.is_up) score += 100;
        else if (!a.is_installed_only) score += 10;

        if (score > best_score) {
            best_score = score;
            best_match = &a;
        }
    }

    if (best_match) return *best_match;
    return std::nullopt;
}

void WINAPI AdapterInventory::on_interface_change(
    PVOID caller_context,
    PMIB_IPINTERFACE_ROW /*row*/,
    MIB_NOTIFICATION_TYPE /*notification_type*/) {
    auto* self = static_cast<AdapterInventory*>(caller_context);
    if (self && self->watching_.load() && self->change_cb_) {
        self->change_cb_();
    }
}

void WINAPI AdapterInventory::on_route_change(
    PVOID caller_context,
    PMIB_IPFORWARD_ROW2 /*row*/,
    MIB_NOTIFICATION_TYPE /*notification_type*/) {
    auto* self = static_cast<AdapterInventory*>(caller_context);
    if (self && self->watching_.load() && self->change_cb_) {
        self->change_cb_();
    }
}

void AdapterInventory::start_watching(ChangeCallback cb) {
    stop_watching();
    change_cb_ = std::move(cb);
    watching_.store(true);
    NotifyIpInterfaceChange(AF_UNSPEC, &AdapterInventory::on_interface_change, this, FALSE, &iface_notify_handle_);
    NotifyRouteChange2(AF_UNSPEC, &AdapterInventory::on_route_change, this, FALSE, &route_notify_handle_);
}

void AdapterInventory::stop_watching() {
    watching_.store(false);
    if (iface_notify_handle_) {
        CancelMibChangeNotify2(iface_notify_handle_);
        iface_notify_handle_ = nullptr;
    }
    if (route_notify_handle_) {
        CancelMibChangeNotify2(route_notify_handle_);
        route_notify_handle_ = nullptr;
    }
}

} // namespace zenith
