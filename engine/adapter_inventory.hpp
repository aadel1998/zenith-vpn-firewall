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
#include <iphlpapi.h>
#include <netioapi.h>

#include <atomic>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "rule_model.hpp"

namespace zenith {

class AdapterInventory {
public:
    using ChangeCallback = std::function<void()>;

    AdapterInventory() = default;
    ~AdapterInventory();

    AdapterInventory(const AdapterInventory&) = delete;
    AdapterInventory& operator=(const AdapterInventory&) = delete;

    // Enumerates live IP Helper adapters + RAS VPN entries + offline installed VPN adapters.
    std::vector<AdapterInfo> scan();

    // Thread-safe access to last scanned snapshot.
    std::vector<AdapterInfo> get_cached() const;

    // Resolves a portable AdapterSelector against the provided adapter list.
    // Returns nullopt if no matching adapter exists on the system.
    static std::optional<AdapterInfo> resolve_selector(
        const AdapterSelector& selector,
        const AdapterSelector& primary_vpn_selector,
        const std::vector<AdapterInfo>& adapters);

    // Returns the best active Physical WAN adapter (for DIRECT_ONLY bypass).
    static std::optional<AdapterInfo> find_best_direct_wan(
        const std::vector<AdapterInfo>& adapters);

    // Pure helper for classifying adapter vendor & category (also unit-tested).
    static void classify_adapter(
        const std::string& friendly_name,
        const std::string& description,
        IFTYPE if_type,
        std::string& out_vendor_tag,
        std::string& out_display_name,
        AdapterCategory& out_category);

    // Starts/stops sub-100ms OS interface & route change watchers.
    void start_watching(ChangeCallback cb);
    void stop_watching();

private:
    static void WINAPI on_interface_change(
        PVOID caller_context,
        PMIB_IPINTERFACE_ROW row,
        MIB_NOTIFICATION_TYPE notification_type);

    static void WINAPI on_route_change(
        PVOID caller_context,
        PMIB_IPFORWARD_ROW2 row,
        MIB_NOTIFICATION_TYPE notification_type);

    mutable std::mutex mu_;
    std::vector<AdapterInfo> cached_;
    HANDLE iface_notify_handle_ = nullptr;
    HANDLE route_notify_handle_ = nullptr;
    ChangeCallback change_cb_;
    std::atomic<bool> watching_{false};
};

} // namespace zenith
