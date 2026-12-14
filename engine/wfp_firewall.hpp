#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>

#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "rule_model.hpp"

namespace zenith {

class WfpFirewall {
public:
    WfpFirewall() = default;
    ~WfpFirewall();

    WfpFirewall(const WfpFirewall&) = delete;
    WfpFirewall& operator=(const WfpFirewall&) = delete;

    // Opens persistent + dynamic BFE sessions and ensures provider & sublayer exist.
    bool initialize(std::string& out_error);

    // Cleans up dynamic & persistent filters (unless preserve_boot_killswitch is true).
    void shutdown(bool preserve_boot_killswitch = false);

    // Synchronizes WFP kernel filters to match the current ZenithConfig + Adapter list + divert status.
    bool sync_rules(
        const ZenithConfig& config,
        const std::vector<AdapterInfo>& adapters,
        const std::vector<std::string>& dynamic_matched_exes,
        const std::unordered_map<std::string, std::vector<uint32_t>>& blocked_domain_ips_v4,
        bool divert_steering_active,
        std::string& out_error);

    // Immediately deletes live OS TCP connections belonging to processes matching BLOCK or offline VPN_ONLY rules
    // (or connections NOT bound to target_vpn_ips when strict VPN lock engages).
    uint32_t kill_leaking_tcp_connections(
        const std::set<uint32_t>& target_pids,
        const std::set<uint32_t>& allowed_local_ipv4_net);

    // Removes every filter created by Zenith in BFE (including leftover persistent boot filters).
    bool purge_all_zenith_filters(std::string& out_error);

    uint32_t active_filter_count() const;
    bool is_initialized() const { return initialized_; }

    struct FilterAuditEntry {
        uint64_t filter_id = 0;
        std::string name;
        std::string layer;
        std::string action;
        bool persistent = false;
    };
    std::vector<FilterAuditEntry> audit_active_filters() const;

private:
    bool ensure_provider_and_sublayer(std::string& out_error);
    void clear_session_filters(HANDLE engine, std::vector<uint64_t>& ids);

    bool add_app_block_filters(
        HANDLE engine,
        std::vector<uint64_t>& out_ids,
        const std::wstring& exe_path,
        const std::wstring& label,
        bool allow_lan,
        bool block_ipv6,
        uint8_t weight,
        bool persistent);

    bool add_app_interface_permit_filters(
        HANDLE engine,
        std::vector<uint64_t>& out_ids,
        const std::wstring& exe_path,
        const std::wstring& label,
        uint64_t interface_luid,
        bool allow_lan,
        bool permit_ipv6,
        uint8_t weight);

    bool add_app_any_permit_filter(
        HANDLE engine,
        std::vector<uint64_t>& out_ids,
        const std::wstring& exe_path,
        const std::wstring& label,
        bool permit_ipv6,
        uint8_t weight);

    bool add_ip_block_filter_v4(
        HANDLE engine,
        std::vector<uint64_t>& out_ids,
        uint32_t ip_host_order,
        const std::wstring& label,
        uint8_t weight,
        bool persistent);

    bool add_global_kill_switch_filters(
        HANDLE engine,
        std::vector<uint64_t>& out_ids,
        uint64_t primary_vpn_luid,
        bool vpn_online,
        bool allow_lan,
        bool block_ipv6,
        bool divert_active);

    mutable std::mutex mu_;
    bool initialized_ = false;
    HANDLE persistent_engine_ = nullptr;
    HANDLE dynamic_engine_ = nullptr;
    std::vector<uint64_t> persistent_filter_ids_;
    std::vector<uint64_t> dynamic_filter_ids_;
};

} // namespace zenith
