#include "wfp_firewall.hpp"

#include <cstring>
#include <filesystem>
#include <functional>
#include <sstream>

#include "adapter_inventory.hpp"
#include "rule_engine.hpp"
#include "win_helpers.hpp"

namespace zenith {

namespace {

// {7D4F51A8-94D0-4A31-9B1A-8B5D3F1C0101}
static const GUID kProviderGuid = {
    0x7d4f51a8, 0x94d0, 0x4a31, {0x9b, 0x1a, 0x8b, 0x5d, 0x3f, 0x1c, 0x01, 0x01}
};

// {7D4F51A8-94D0-4A31-9B1A-8B5D3F1C0102}
static const GUID kSublayerGuid = {
    0x7d4f51a8, 0x94d0, 0x4a31, {0x9b, 0x1a, 0x8b, 0x5d, 0x3f, 0x1c, 0x01, 0x02}
};

struct SubnetV4 {
    uint32_t addr;
    uint32_t mask;
};

static constexpr SubnetV4 kLoopbackV4 = {0x7F000000u, 0xFF000000u};
static constexpr SubnetV4 kLanSubnetsV4[] = {
    {0x0A000000u, 0xFF000000u}, // 10.0.0.0/8
    {0xAC100000u, 0xFFF00000u}, // 172.16.0.0/12
    {0xC0A80000u, 0xFFFF0000u}, // 192.168.0.0/16
    {0xA9FE0000u, 0xFFFF0000u}, // 169.254.0.0/16
    {0xE0000000u, 0xF0000000u}, // 224.0.0.0/4
    {0xFFFFFFFFu, 0xFFFFFFFFu}, // 255.255.255.255/32
};

// ::1/128 loopback for IPv6
static const FWP_V6_ADDR_AND_MASK kLoopbackV6 = {
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
    128
};

std::string format_wfp_error(DWORD code, const char* step) {
    std::ostringstream oss;
    oss << step << " failed (0x" << std::hex << code << ")";
    return oss.str();
}

struct ScopedAppId {
    FWP_BYTE_BLOB* blob = nullptr;
    ~ScopedAppId() {
        if (blob) {
            FwpmFreeMemory0(reinterpret_cast<void**>(&blob));
            blob = nullptr;
        }
    }
    bool acquire(const std::wstring& exe_path) {
        if (exe_path.empty()) return false;
        return FwpmGetAppIdFromFileName0(exe_path.c_str(), &blob) == ERROR_SUCCESS && blob != nullptr;
    }
};

bool add_single_filter(
    HANDLE engine,
    std::vector<uint64_t>& out_ids,
    const GUID& layer_key,
    FWP_ACTION_TYPE action_type,
    const std::wstring& name,
    uint8_t weight_u8,
    bool persistent,
    FWPM_FILTER_CONDITION0* conditions,
    UINT32 num_conditions) {

    FWPM_FILTER0 filter{};
    filter.layerKey = layer_key;
    filter.subLayerKey = kSublayerGuid;
    filter.providerKey = const_cast<GUID*>(&kProviderGuid);
    filter.displayData.name = const_cast<wchar_t*>(name.c_str());
    filter.action.type = action_type;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight_u8;
    filter.flags = persistent ? FWPM_FILTER_FLAG_PERSISTENT : 0;
    filter.numFilterConditions = num_conditions;
    filter.filterCondition = conditions;

    UINT64 filter_id = 0;
    DWORD err = FwpmFilterAdd0(engine, &filter, nullptr, &filter_id);
    if (err == ERROR_SUCCESS) {
        out_ids.push_back(filter_id);
        return true;
    }
    return false;
}

std::string layer_guid_to_name(const GUID& g) {
    if (IsEqualGUID(g, FWPM_LAYER_ALE_AUTH_CONNECT_V4)) return "ALE_AUTH_CONNECT_V4";
    if (IsEqualGUID(g, FWPM_LAYER_ALE_AUTH_CONNECT_V6)) return "ALE_AUTH_CONNECT_V6";
    if (IsEqualGUID(g, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)) return "ALE_AUTH_RECV_ACCEPT_V4";
    if (IsEqualGUID(g, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)) return "ALE_AUTH_RECV_ACCEPT_V6";
    return "OTHER_LAYER";
}

} // namespace

WfpFirewall::~WfpFirewall() {
    shutdown(false);
}

bool WfpFirewall::initialize(std::string& out_error) {
    std::lock_guard<std::mutex> lock(mu_);
    if (initialized_) return true;

    FWPM_SESSION0 dyn_sess{};
    dyn_sess.flags = FWPM_SESSION_FLAG_DYNAMIC;
    // Never wait forever for BFE's write lock: fail the call after 5 s instead of
    // freezing the engine (and every new connection on the PC) behind it.
    dyn_sess.txnWaitTimeoutInMSec = 5000;
    dyn_sess.displayData.name = const_cast<wchar_t*>(L"Zenith Dynamic Firewall Session");
    DWORD err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &dyn_sess, &dynamic_engine_);
    if (err != ERROR_SUCCESS) {
        out_error = format_wfp_error(err, "FwpmEngineOpen0(dynamic)");
        return false;
    }

    FWPM_SESSION0 pers_sess{};
    pers_sess.flags = 0;
    pers_sess.txnWaitTimeoutInMSec = 5000;
    pers_sess.displayData.name = const_cast<wchar_t*>(L"Zenith Persistent KillSwitch Session");
    err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &pers_sess, &persistent_engine_);
    if (err != ERROR_SUCCESS) {
        FwpmEngineClose0(dynamic_engine_);
        dynamic_engine_ = nullptr;
        out_error = format_wfp_error(err, "FwpmEngineOpen0(persistent)");
        return false;
    }

    if (!ensure_provider_and_sublayer(out_error)) {
        FwpmEngineClose0(persistent_engine_);
        FwpmEngineClose0(dynamic_engine_);
        persistent_engine_ = nullptr;
        dynamic_engine_ = nullptr;
        return false;
    }

    // Clear any stale filters from a previous unclean shutdown before syncing fresh state
    std::string dummy_err;
    purge_all_zenith_filters(dummy_err);

    initialized_ = true;
    return true;
}

bool WfpFirewall::ensure_provider_and_sublayer(std::string& out_error) {
    FWPM_PROVIDER0* existing_prov = nullptr;
    if (FwpmProviderGetByKey0(persistent_engine_, &kProviderGuid, &existing_prov) == ERROR_SUCCESS && existing_prov) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&existing_prov));
    } else {
        FWPM_PROVIDER0 prov{};
        prov.providerKey = kProviderGuid;
        prov.displayData.name = const_cast<wchar_t*>(L"Zenith VPN Firewall");
        prov.displayData.description = const_cast<wchar_t*>(L"Per-App and Per-Website VPN Kill Switch & Split-Tunnel Sublayer");
        prov.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        DWORD err = FwpmProviderAdd0(persistent_engine_, &prov, nullptr);
        if (err != ERROR_SUCCESS && err != FWP_E_ALREADY_EXISTS) {
            out_error = format_wfp_error(err, "FwpmProviderAdd0");
            return false;
        }
    }

    FWPM_SUBLAYER0* existing_sub = nullptr;
    if (FwpmSubLayerGetByKey0(persistent_engine_, &kSublayerGuid, &existing_sub) == ERROR_SUCCESS && existing_sub) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&existing_sub));
    } else {
        FWPM_SUBLAYER0 sub{};
        sub.subLayerKey = kSublayerGuid;
        sub.providerKey = const_cast<GUID*>(&kProviderGuid);
        sub.displayData.name = const_cast<wchar_t*>(L"Zenith Kernel Enforcement Sublayer");
        sub.weight = 0x7FFF;
        sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        DWORD err = FwpmSubLayerAdd0(persistent_engine_, &sub, nullptr);
        if (err != ERROR_SUCCESS && err != FWP_E_ALREADY_EXISTS) {
            out_error = format_wfp_error(err, "FwpmSubLayerAdd0");
            return false;
        }
    }
    return true;
}

void WfpFirewall::clear_session_filters(HANDLE engine, std::vector<uint64_t>& ids) {
    if (!engine) {
        ids.clear();
        return;
    }
    for (uint64_t id : ids) {
        FwpmFilterDeleteById0(engine, id);
    }
    ids.clear();
}

bool WfpFirewall::purge_all_zenith_filters(std::string& out_error) {
    if (!persistent_engine_) return true;

    // Delete the filters we know about first.
    clear_session_filters(persistent_engine_, persistent_filter_ids_);

    // Then sweep for leftovers (an earlier crash, or a run whose ID list is gone). The old code
    // used an enum template with providerKey + FWP_FILTER_ENUM_OVERLAPPING and no layer, which
    // returned nothing, so filters survived a clean shutdown and kept apps blocked until reboot.
    // Enumerate everything and match our provider ourselves; delete only after enumerating.
    HANDLE enum_handle = nullptr;
    DWORD err = FwpmFilterCreateEnumHandle0(persistent_engine_, nullptr, &enum_handle);
    if (err != ERROR_SUCCESS) {
        out_error = format_wfp_error(err, "FwpmFilterCreateEnumHandle0");
        return false;
    }

    std::vector<UINT64> ours;
    FWPM_FILTER0** filters = nullptr;
    UINT32 num_entries = 0;
    while (FwpmFilterEnum0(persistent_engine_, enum_handle, 256, &filters, &num_entries) == ERROR_SUCCESS && num_entries > 0) {
        for (UINT32 i = 0; i < num_entries; ++i) {
            if (filters[i] && filters[i]->providerKey && IsEqualGUID(*filters[i]->providerKey, kProviderGuid)) {
                ours.push_back(filters[i]->filterId);
            }
        }
        FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
        filters = nullptr;
    }
    FwpmFilterDestroyEnumHandle0(persistent_engine_, enum_handle);

    for (UINT64 id : ours) {
        FwpmFilterDeleteById0(persistent_engine_, id);
    }
    persistent_filter_ids_.clear();
    dynamic_filter_ids_.clear();
    return true;
}

void WfpFirewall::shutdown(bool preserve_boot_killswitch) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_) return;

    clear_session_filters(dynamic_engine_, dynamic_filter_ids_);
    if (!preserve_boot_killswitch) {
        std::string dummy;
        purge_all_zenith_filters(dummy);
        if (persistent_engine_) {
            FwpmSubLayerDeleteByKey0(persistent_engine_, &kSublayerGuid);
            FwpmProviderDeleteByKey0(persistent_engine_, &kProviderGuid);
        }
    }

    if (dynamic_engine_) {
        FwpmEngineClose0(dynamic_engine_);
        dynamic_engine_ = nullptr;
    }
    if (persistent_engine_) {
        FwpmEngineClose0(persistent_engine_);
        persistent_engine_ = nullptr;
    }
    initialized_ = false;
}

bool WfpFirewall::add_app_block_filters(
    HANDLE engine,
    std::vector<uint64_t>& out_ids,
    const std::wstring& exe_path,
    const std::wstring& label,
    bool allow_lan,
    bool block_ipv6,
    uint8_t weight,
    bool persistent) {

    ScopedAppId app_id;
    if (!app_id.acquire(exe_path)) return false;

    // 1. Always permit 127.0.0.0/8 & ::1 loopback above block weight (weight + 2, capped at 15)
    const uint8_t permit_w = static_cast<uint8_t>(std::min<int>(15, weight + 2));

    FWP_V4_ADDR_AND_MASK lo_v4{kLoopbackV4.addr, kLoopbackV4.mask};
    FWPM_FILTER_CONDITION0 lo_cond[2]{};
    lo_cond[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    lo_cond[0].matchType = FWP_MATCH_EQUAL;
    lo_cond[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    lo_cond[0].conditionValue.byteBlob = app_id.blob;

    lo_cond[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    lo_cond[1].matchType = FWP_MATCH_EQUAL;
    lo_cond[1].conditionValue.type = FWP_V4_ADDR_MASK;
    lo_cond[1].conditionValue.v4AddrMask = &lo_v4;

    FWPM_FILTER_CONDITION0 blk_cond[1]{};
    blk_cond[0] = lo_cond[0];

    FWP_V6_ADDR_AND_MASK lo_v6 = kLoopbackV6;
    FWPM_FILTER_CONDITION0 lo6_cond[2]{};
    lo6_cond[0] = lo_cond[0];
    lo6_cond[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    lo6_cond[1].matchType = FWP_MATCH_EQUAL;
    lo6_cond[1].conditionValue.type = FWP_V6_ADDR_MASK;
    lo6_cond[1].conditionValue.v6AddrMask = &lo_v6;

    // Outbound connects AND inbound accepts: without the RECV_ACCEPT layer a listening app
    // (torrent client, game server) still accepts peers over Wi-Fi while its VPN is down.
    struct LayerPair { const GUID* v4; const GUID* v6; const wchar_t* tag; };
    const LayerPair layers[] = {
        {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, L""},
        {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, L" In"},
    };

    for (const auto& lp : layers) {
        const std::wstring tag = lp.tag;

        if (!add_single_filter(engine, out_ids, *lp.v4, FWP_ACTION_PERMIT,
                          label + L" [Loopback Permit V4" + tag + L"]", permit_w, persistent, lo_cond, 2)) return false;

        if (allow_lan) {
            for (const auto& sub : kLanSubnetsV4) {
                FWP_V4_ADDR_AND_MASK lan_sub = {sub.addr, sub.mask};
                FWPM_FILTER_CONDITION0 lan_cond[2]{};
                lan_cond[0] = lo_cond[0];
                lan_cond[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                lan_cond[1].matchType = FWP_MATCH_EQUAL;
                lan_cond[1].conditionValue.type = FWP_V4_ADDR_MASK;
                lan_cond[1].conditionValue.v4AddrMask = &lan_sub;

                if (!add_single_filter(engine, out_ids, *lp.v4, FWP_ACTION_PERMIT,
                                  label + L" [LAN Permit V4" + tag + L"]", permit_w, persistent, lan_cond, 2)) return false;
            }
        }

        // 2. Block all remaining IPv4 for this App
        if (!add_single_filter(engine, out_ids, *lp.v4, FWP_ACTION_BLOCK,
                          label + L" [Block V4" + tag + L"]", weight, persistent, blk_cond, 1)) return false;

        // 3. IPv6: allow ::1, block external IPv6 if requested
        if (block_ipv6) {
            if (!add_single_filter(engine, out_ids, *lp.v6, FWP_ACTION_PERMIT,
                              label + L" [Loopback Permit V6" + tag + L"]", permit_w, persistent, lo6_cond, 2)) return false;
            if (!add_single_filter(engine, out_ids, *lp.v6, FWP_ACTION_BLOCK,
                              label + L" [Block V6 Leak" + tag + L"]", weight, persistent, blk_cond, 1)) return false;
        }
    }

    return true;
}

bool WfpFirewall::add_app_interface_permit_filters(
    HANDLE engine,
    std::vector<uint64_t>& out_ids,
    const std::wstring& exe_path,
    const std::wstring& label,
    uint64_t interface_luid,
    bool allow_lan,
    bool permit_ipv6,
    uint8_t weight) {

    ScopedAppId app_id;
    if (!app_id.acquire(exe_path)) return false;

    UINT64 luid_val = interface_luid;

    FWPM_FILTER_CONDITION0 cond[2]{};
    cond[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    cond[0].matchType = FWP_MATCH_EQUAL;
    cond[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    cond[0].conditionValue.byteBlob = app_id.blob;

    cond[1].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
    cond[1].matchType = FWP_MATCH_EQUAL;
    cond[1].conditionValue.type = FWP_UINT64;
    cond[1].conditionValue.uint64 = &luid_val;

    // Same interface lock for outbound connects and inbound accepts (see add_app_block_filters).
    struct LayerPair { const GUID* v4; const GUID* v6; const wchar_t* tag; };
    const LayerPair layers[] = {
        {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, L""},
        {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, L" In"},
    };

    for (const auto& lp : layers) {
        const std::wstring tag = lp.tag;

        add_single_filter(engine, out_ids, *lp.v4, FWP_ACTION_PERMIT,
                          label + L" [VPN Interface Lock V4" + tag + L"]", weight, false, cond, 2);

        if (permit_ipv6) {
            add_single_filter(engine, out_ids, *lp.v6, FWP_ACTION_PERMIT,
                              label + L" [VPN Interface Lock V6" + tag + L"]", weight, false, cond, 2);
        }

        if (allow_lan) {
            for (const auto& sub : kLanSubnetsV4) {
                FWP_V4_ADDR_AND_MASK lan_sub = {sub.addr, sub.mask};
                FWPM_FILTER_CONDITION0 lan_cond[2]{};
                lan_cond[0] = cond[0];
                lan_cond[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                lan_cond[1].matchType = FWP_MATCH_EQUAL;
                lan_cond[1].conditionValue.type = FWP_V4_ADDR_MASK;
                lan_cond[1].conditionValue.v4AddrMask = &lan_sub;
                add_single_filter(engine, out_ids, *lp.v4, FWP_ACTION_PERMIT,
                                  label + L" [LAN Permit" + tag + L"]", weight, false, lan_cond, 2);
            }
        }
    }
    return true;
}

bool WfpFirewall::add_app_any_permit_filter(
    HANDLE engine,
    std::vector<uint64_t>& out_ids,
    const std::wstring& exe_path,
    const std::wstring& label,
    bool permit_ipv6,
    uint8_t weight) {

    ScopedAppId app_id;
    if (!app_id.acquire(exe_path)) return false;

    FWPM_FILTER_CONDITION0 cond[1]{};
    cond[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    cond[0].matchType = FWP_MATCH_EQUAL;
    cond[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    cond[0].conditionValue.byteBlob = app_id.blob;

    add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
                      label + L" [WinDivert Steered Permit V4]", weight, false, cond, 1);
    if (permit_ipv6) {
        add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT,
                          label + L" [WinDivert Steered Permit V6]", weight, false, cond, 1);
    }
    return true;
}

bool WfpFirewall::add_ip_block_filter_v4(
    HANDLE engine,
    std::vector<uint64_t>& out_ids,
    uint32_t ip_host_order,
    const std::wstring& label,
    uint8_t weight,
    bool persistent) {

    FWP_V4_ADDR_AND_MASK addr_mask{ip_host_order, 0xFFFFFFFFu};
    FWPM_FILTER_CONDITION0 cond[1]{};
    cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    cond[0].matchType = FWP_MATCH_EQUAL;
    cond[0].conditionValue.type = FWP_V4_ADDR_MASK;
    cond[0].conditionValue.v4AddrMask = &addr_mask;

    return add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK,
                             label, weight, persistent, cond, 1);
}

bool WfpFirewall::add_global_kill_switch_filters(
    HANDLE engine,
    std::vector<uint64_t>& out_ids,
    uint64_t primary_vpn_luid,
    bool vpn_online,
    bool allow_lan,
    bool block_ipv6,
    bool divert_active) {

    // Weight 1: Global catch-all block on V4 (and V6 if block_ipv6)
    // Note: Loopback & VPN/Zenith infrastructure get higher weights (8..14).
    FWP_V4_ADDR_AND_MASK lo_v4{kLoopbackV4.addr, kLoopbackV4.mask};
    FWPM_FILTER_CONDITION0 lo_cond[1]{};
    lo_cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    lo_cond[0].matchType = FWP_MATCH_EQUAL;
    lo_cond[0].conditionValue.type = FWP_V4_ADDR_MASK;
    lo_cond[0].conditionValue.v4AddrMask = &lo_v4;

    add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
                      L"Zenith Global KillSwitch [Loopback V4]", 8, false, lo_cond, 1);

    if (allow_lan) {
        for (const auto& sub : kLanSubnetsV4) {
            FWP_V4_ADDR_AND_MASK lan_sub = {sub.addr, sub.mask};
            FWPM_FILTER_CONDITION0 lan_cond[1]{};
            lan_cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            lan_cond[0].matchType = FWP_MATCH_EQUAL;
            lan_cond[0].conditionValue.type = FWP_V4_ADDR_MASK;
            lan_cond[0].conditionValue.v4AddrMask = &lan_sub;
            add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
                              L"Zenith Global KillSwitch [LAN V4]", 8, false, lan_cond, 1);
        }
    }

    // Permit DHCP (UDP 67/68) so network adapters can renew leases cleanly
    UINT16 dhcp_port = 67;
    FWPM_FILTER_CONDITION0 dhcp_cond[1]{};
    dhcp_cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    dhcp_cond[0].matchType = FWP_MATCH_EQUAL;
    dhcp_cond[0].conditionValue.type = FWP_UINT16;
    dhcp_cond[0].conditionValue.uint16 = dhcp_port;
    add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
                      L"Zenith Global KillSwitch [DHCP]", 8, false, dhcp_cond, 1);

    // Permit our own engine process so proxied sockets & diagnostics work
    wchar_t self_path[MAX_PATH * 2]{};
    if (GetModuleFileNameW(nullptr, self_path, MAX_PATH * 2) > 0) {
        ScopedAppId self_id;
        if (self_id.acquire(self_path)) {
            FWPM_FILTER_CONDITION0 self_cond[1]{};
            self_cond[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            self_cond[0].matchType = FWP_MATCH_EQUAL;
            self_cond[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
            self_cond[0].conditionValue.byteBlob = self_id.blob;
            add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
                              L"Zenith Global KillSwitch [Self Engine]", 11, false, self_cond, 1);
        }
    }

    if (vpn_online && primary_vpn_luid != 0) {
        UINT64 luid_val = primary_vpn_luid;
        FWPM_FILTER_CONDITION0 vpn_cond[1]{};
        vpn_cond[0].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        vpn_cond[0].matchType = FWP_MATCH_EQUAL;
        vpn_cond[0].conditionValue.type = FWP_UINT64;
        vpn_cond[0].conditionValue.uint64 = &luid_val;
        add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
                          L"Zenith Global KillSwitch [Primary VPN LUID]", 6, false, vpn_cond, 1);
    }

    // If WinDivert is actively intercepting for per-app steering, avoid blocking at ALE before WinDivert sees SYN;
    // otherwise lock all non-VPN traffic at kernel ALE layer!
    if (!divert_active || !vpn_online) {
        add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK,
                          L"Zenith Global KillSwitch [Default Block V4]", 1, false, nullptr, 0);
    }

    if (block_ipv6) {
        FWP_V6_ADDR_AND_MASK lo_v6 = kLoopbackV6;
        FWPM_FILTER_CONDITION0 lo6_cond[1]{};
        lo6_cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        lo6_cond[0].matchType = FWP_MATCH_EQUAL;
        lo6_cond[0].conditionValue.type = FWP_V6_ADDR_MASK;
        lo6_cond[0].conditionValue.v6AddrMask = &lo_v6;
        add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT,
                          L"Zenith Global KillSwitch [Loopback V6]", 8, false, lo6_cond, 1);
        add_single_filter(engine, out_ids, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK,
                          L"Zenith Global KillSwitch [Block V6]", 1, false, nullptr, 0);
    }
    return true;
}

bool WfpFirewall::sync_rules(
    const ZenithConfig& config,
    const std::vector<AdapterInfo>& adapters,
    const std::vector<std::string>& dynamic_matched_exes,
    const std::unordered_map<std::string, std::vector<uint32_t>>& blocked_domain_ips_v4,
    bool divert_steering_active,
    std::string& out_error) {

    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_) {
        out_error = "WFP Firewall not initialized";
        return false;
    }

    // A WFP transaction takes BFE's write lock for its session. Writing through the OTHER session
    // while it is open waits on that lock: the old code added dynamic-session filters inside the
    // persistent-session transaction, so as soon as a VPN was up (the only time dynamic permits
    // exist) the engine froze, and with it every new connection on the PC.
    // So: persistent filters in one transaction, then dynamic filters in their own transaction.
    // Dynamic work is queued here and replayed after the persistent commit.
    std::vector<std::function<void()>> dynamic_ops;

    DWORD tx_err = FwpmTransactionBegin0(persistent_engine_, 0);
    if (tx_err != ERROR_SUCCESS) {
        out_error = format_wfp_error(tx_err, "FwpmTransactionBegin0(persistent)");
        return false;
    }

    auto old_blocks = persistent_filter_ids_;
    auto old_permits = dynamic_filter_ids_;
    auto abort_blocks = [&]() {
        FwpmTransactionAbort0(persistent_engine_);
        persistent_filter_ids_.swap(old_blocks);
        out_error = "Could not install all app blocks. Previous policy retained.";
        return false;
    };
    clear_session_filters(persistent_engine_, persistent_filter_ids_);

    if (!config.settings.protection_enabled) {
        if (FwpmTransactionCommit0(persistent_engine_) != ERROR_SUCCESS) return abort_blocks();
        tx_err = FwpmTransactionBegin0(dynamic_engine_, 0);
        if (tx_err != ERROR_SUCCESS) {
            out_error = format_wfp_error(tx_err, "Pause dynamic filters");
            return false;
        }
        clear_session_filters(dynamic_engine_, dynamic_filter_ids_);
        tx_err = FwpmTransactionCommit0(dynamic_engine_);
        if (tx_err != ERROR_SUCCESS) {
            dynamic_filter_ids_.swap(old_permits);
            out_error = format_wfp_error(tx_err, "Commit paused filters");
            return false;
        }
        return true;
    }

    const bool use_persistent_fallback = config.settings.boot_time_kill_switch;

    // 1. Apply explicit AppRules for concrete resolved executable paths
    for (const auto& rule : config.app_rules) {
        if (!rule.enabled) continue;

        std::vector<std::string> candidate_paths;
        if (rule.match_type == AppMatchType::EXACT_PATH || rule.match_type == AppMatchType::PORTABLE_PATH) {
            std::string expanded = util::expand_portable_path(rule.pattern);
            std::error_code ec;
            if (!expanded.empty() && std::filesystem::exists(util::utf8_to_wide(expanded), ec)) {
                candidate_paths.push_back(expanded);
            } else if (!rule.raw_path_hint.empty() && std::filesystem::exists(util::utf8_to_wide(rule.raw_path_hint), ec)) {
                candidate_paths.push_back(rule.raw_path_hint);
            }
        }

        // Whole-folder rules: lock every .exe in the folder up front, not only those running now.
        // Electron apps (VS Code forks, Antigravity, Discord) start helper .exe files later;
        // this way they are blocked from the first packet, and also if the engine crashes.
        if (rule.match_type == AppMatchType::FOLDER_TREE) {
            std::string root = util::expand_portable_path(rule.pattern);
            while (!root.empty() && (root.back() == '*' || root.back() == '\\' || root.back() == '/')) root.pop_back();
            std::error_code ec;
            const std::filesystem::path root_path = util::utf8_to_wide(root);
            if (!root.empty() && std::filesystem::is_directory(root_path, ec)) {
                size_t found = 0;
                auto it = std::filesystem::recursive_directory_iterator(
                    root_path, std::filesystem::directory_options::skip_permission_denied, ec);
                for (; !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
                    if (it.depth() > 8) { it.disable_recursion_pending(); continue; }
                    if (it->is_symlink(ec)) { it.disable_recursion_pending(); continue; }
                    if (!it->is_regular_file(ec)) continue;
                    if (util::to_lower_ascii(util::wide_to_utf8(it->path().extension().wstring())) != ".exe") continue;
                    candidate_paths.push_back(util::wide_to_utf8(it->path().wstring()));
                    if (++found >= 300) break;
                }
            }
        }

        // Also include any live-discovered running executables matching this rule (e.g. FOLDER_TREE / PROCESS_NAME)
        for (const auto& dyn_exe : dynamic_matched_exes) {
            if (RuleEngine::is_protected_vpn_infrastructure(dyn_exe, "")) continue;
            // Filter dynamically matched exes against this specific rule
            std::string exe_lower = util::to_lower_ascii(dyn_exe);
            std::string proc_lower = util::basename_lower(dyn_exe);
            bool match = false;
            if (rule.match_type == AppMatchType::PROCESS_NAME) {
                match = RuleEngine::wildcard_match_ci(rule.pattern, proc_lower);
            } else if (rule.match_type == AppMatchType::FOLDER_TREE) {
                std::string pref = util::to_lower_ascii(util::expand_portable_path(rule.pattern));
                while (!pref.empty() && (pref.back() == '*' || pref.back() == '\\')) pref.pop_back();
                match = RuleEngine::in_folder(exe_lower, pref);
            }
            if (match) candidate_paths.push_back(dyn_exe);
        }

        // Same exe found twice (on disk and running) needs its filters only once.
        {
            std::set<std::string> seen;
            std::vector<std::string> unique;
            for (auto& p : candidate_paths) {
                if (seen.insert(util::to_lower_ascii(p)).second) unique.push_back(std::move(p));
            }
            candidate_paths.swap(unique);
        }

        for (const auto& exe : candidate_paths) {
            std::wstring wexe = util::utf8_to_wide(exe);
            std::wstring wlabel = L"Zenith App: " + util::utf8_to_wide(rule.display_name.empty() ? exe : rule.display_name);

            if (rule.action == RuleAction::BLOCK || rule.action == RuleAction::BLOCK_WAN) {
                bool allow_lan = (rule.action == RuleAction::BLOCK_WAN) && rule.allow_lan;
                if (!add_app_block_filters(persistent_engine_, persistent_filter_ids_, wexe, wlabel,
                                      allow_lan, true, 12, use_persistent_fallback)) return abort_blocks();
                continue;
            }

            if (rule.action == RuleAction::VPN_ONLY) {
                auto target = AdapterInventory::resolve_selector(rule.target_adapter, config.settings.primary_vpn, adapters);
                const bool vpn_up = target && target->is_up && target->has_ipv4;

                // Fail-Closed Kernel Kill Switch:
                // Persistent weight-3 BLOCK sits in the same sublayer.
                // When VPN is UP, dynamic weight-10 PERMIT overrides weight-3 BLOCK.
                // If VPN disconnects OR ZenithEngine crashes, weight-3 BLOCK immediately takes over!
                // IPv6 is always part of the fail-closed block. Passing block_ipv6_leak here left
                // IPv6 wide open over Wi-Fi when the VPN dropped and the user had turned that option off.
                // The dynamic permit below re-opens IPv6 on the VPN interface only, when allowed.
                if (!add_app_block_filters(persistent_engine_, persistent_filter_ids_, wexe, wlabel + L" [FailClosed]",
                                      rule.allow_lan, true, 3, use_persistent_fallback)) return abort_blocks();

                if (vpn_up) {
                    const uint64_t luid = target->luid;
                    const bool allow_lan = rule.allow_lan;
                    const bool permit_v6 = !rule.block_ipv6_leak || target->has_ipv6;
                    if (target->is_default_route || !divert_steering_active) {
                        // Fast-path native LUID lock: app may ONLY transmit through target->luid!
                        dynamic_ops.push_back([this, wexe, wlabel, luid, allow_lan, permit_v6]() {
                            add_app_interface_permit_filters(dynamic_engine_, dynamic_filter_ids_, wexe, wlabel,
                                                             luid, allow_lan, permit_v6, 10);
                        });
                    } else {
                        // Cross-interface WinDivert steering active: permit at ALE so WinDivert intercepts at IPPACKET
                        // and redirects via Loopback NAT -> IP_UNICAST_IF socket bound to target VPN.
                        // Inbound is not steered, so it must stay locked to the VPN interface.
                        dynamic_ops.push_back([this, wexe, wlabel, luid, allow_lan, permit_v6]() {
                            add_app_any_permit_filter(dynamic_engine_, dynamic_filter_ids_, wexe, wlabel, permit_v6, 10);
                            add_app_interface_permit_filters(dynamic_engine_, dynamic_filter_ids_, wexe, wlabel,
                                                             luid, allow_lan, permit_v6, 10);
                        });
                    }
                }
            }
        }
    }

    // Persistent half done: commit it before touching the dynamic session.
    DWORD commit_err = FwpmTransactionCommit0(persistent_engine_);
    if (commit_err != ERROR_SUCCESS) {
        FwpmTransactionAbort0(persistent_engine_);
        persistent_filter_ids_.swap(old_blocks);
        out_error = format_wfp_error(commit_err, "FwpmTransactionCommit0(persistent)");
        return false;
    }

    tx_err = FwpmTransactionBegin0(dynamic_engine_, 0);
    if (tx_err != ERROR_SUCCESS) {
        out_error = format_wfp_error(tx_err, "FwpmTransactionBegin0(dynamic)");
        return false;
    }
    clear_session_filters(dynamic_engine_, dynamic_filter_ids_);
    for (auto& op : dynamic_ops) op();

    // 2. Apply IP-level blocks for WebsiteRules whose target VPN is currently OFFLINE (or explicit BLOCK)
    for (const auto& [rule_id, ips] : blocked_domain_ips_v4) {
        std::wstring label = L"Zenith Website KillSwitch [" + util::utf8_to_wide(rule_id) + L"]";
        for (uint32_t ip_net : ips) {
            add_ip_block_filter_v4(dynamic_engine_, dynamic_filter_ids_, ntohl(ip_net), label, 11, false);
        }
    }

    // 3. Apply Global Kill Switch if enabled
    if (config.settings.global_kill_switch) {
        auto primary = AdapterInventory::resolve_selector(config.settings.primary_vpn, config.settings.primary_vpn, adapters);
        bool vpn_up = primary && primary->is_up && primary->has_ipv4;
        uint64_t luid = primary ? primary->luid : 0;
        add_global_kill_switch_filters(dynamic_engine_, dynamic_filter_ids_, luid, vpn_up,
                                       config.settings.allow_lan_globally,
                                       config.settings.block_ipv6_globally_on_vpn,
                                       divert_steering_active);

        // The default block above also caught the VPN clients themselves, so once the VPN dropped
        // it could never reconnect. Let running VPN client processes (trusted install folders only)
        // reach their servers on any interface.
        std::set<std::string> permitted_vpn_exes;
        for (const auto& dyn_exe : dynamic_matched_exes) {
            if (!RuleEngine::is_protected_vpn_infrastructure(dyn_exe, "")) continue;
            if (!permitted_vpn_exes.insert(util::to_lower_ascii(dyn_exe)).second) continue;
            add_app_any_permit_filter(dynamic_engine_, dynamic_filter_ids_, util::utf8_to_wide(dyn_exe),
                                      L"Zenith Global KillSwitch [VPN Client " + util::utf8_to_wide(util::basename_lower(dyn_exe)) + L"]",
                                      true, 9);
        }
    }

    commit_err = FwpmTransactionCommit0(dynamic_engine_);
    if (commit_err != ERROR_SUCCESS) {
        FwpmTransactionAbort0(dynamic_engine_);
        dynamic_filter_ids_.swap(old_permits);
        out_error = format_wfp_error(commit_err, "FwpmTransactionCommit0(dynamic)");
        return false;
    }

    return true;
}

uint32_t WfpFirewall::kill_leaking_tcp_connections(
    const std::set<uint32_t>& target_pids,
    const std::set<uint32_t>& allowed_local_ipv4_net) {

    if (target_pids.empty()) return 0;

    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return 0;

    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
        return 0;
    }

    auto* table = reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(buf.data());
    uint32_t killed = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwState == MIB_TCP_STATE_LISTEN || row.dwState == MIB_TCP_STATE_CLOSED) continue;
        if (target_pids.find(row.dwOwningPid) == target_pids.end()) continue;
        if (RuleEngine::is_loopback_v4(row.dwLocalAddr) || RuleEngine::is_loopback_v4(row.dwRemoteAddr)) continue;
        if (allowed_local_ipv4_net.count(row.dwLocalAddr) > 0) continue;

        MIB_TCPROW del_row{};
        del_row.dwState = MIB_TCP_STATE_DELETE_TCB;
        del_row.dwLocalAddr = row.dwLocalAddr;
        del_row.dwLocalPort = row.dwLocalPort;
        del_row.dwRemoteAddr = row.dwRemoteAddr;
        del_row.dwRemotePort = row.dwRemotePort;
        if (SetTcpEntry(&del_row) == NO_ERROR) {
            ++killed;
        }
    }
    return killed;
}

uint32_t WfpFirewall::active_filter_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return static_cast<uint32_t>(persistent_filter_ids_.size() + dynamic_filter_ids_.size());
}

std::vector<WfpFirewall::FilterAuditEntry> WfpFirewall::audit_active_filters() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<FilterAuditEntry> entries;
    if (!persistent_engine_) return entries;

    // No template: the provider+OVERLAPPING template returned nothing (see purge_all_zenith_filters).
    HANDLE enum_handle = nullptr;
    if (FwpmFilterCreateEnumHandle0(persistent_engine_, nullptr, &enum_handle) != ERROR_SUCCESS) {
        return entries;
    }

    FWPM_FILTER0** filters = nullptr;
    UINT32 num_entries = 0;
    while (FwpmFilterEnum0(persistent_engine_, enum_handle, 128, &filters, &num_entries) == ERROR_SUCCESS && num_entries > 0) {
        for (UINT32 i = 0; i < num_entries; ++i) {
            const auto* f = filters[i];
            if (!f || !f->providerKey || !IsEqualGUID(*f->providerKey, kProviderGuid)) continue;
            FilterAuditEntry e;
            e.filter_id = f->filterId;
            e.name = f->displayData.name ? util::wide_to_utf8(f->displayData.name) : "";
            e.layer = layer_guid_to_name(f->layerKey);
            e.action = (f->action.type == FWP_ACTION_BLOCK) ? "BLOCK" : "PERMIT";
            e.persistent = (f->flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
            entries.push_back(std::move(e));
        }
        FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
        filters = nullptr;
    }
    FwpmFilterDestroyEnumHandle0(persistent_engine_, enum_handle);
    return entries;
}

} // namespace zenith
