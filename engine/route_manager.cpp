#include "route_manager.hpp"

#include <cstring>

namespace zenith {

RouteManager::~RouteManager() {
    cleanup_transient_routes();
}

uint32_t RouteManager::get_best_if_v4(uint32_t dst_ip_net) const {
    SOCKADDR_INET dst{};
    dst.si_family = AF_INET;
    dst.Ipv4.sin_family = AF_INET;
    dst.Ipv4.sin_addr.s_addr = dst_ip_net;

    MIB_IPFORWARD_ROW2 best_route{};
    SOCKADDR_INET best_src{};
    if (GetBestRoute2(nullptr, 0, nullptr, &dst, 0, &best_route, &best_src) == NO_ERROR) {
        return best_route.InterfaceIndex;
    }
    return 0;
}

uint32_t RouteManager::get_best_if_v6(const IN6_ADDR& dst_ip6) const {
    SOCKADDR_INET dst{};
    dst.si_family = AF_INET6;
    dst.Ipv6.sin6_family = AF_INET6;
    dst.Ipv6.sin6_addr = dst_ip6;

    MIB_IPFORWARD_ROW2 best_route{};
    SOCKADDR_INET best_src{};
    if (GetBestRoute2(nullptr, 0, nullptr, &dst, 0, &best_route, &best_src) == NO_ERROR) {
        return best_route.InterfaceIndex;
    }
    return 0;
}

bool RouteManager::ensure_transient_route_v4(const AdapterInfo& adapter) {
    if (!adapter.is_up || !adapter.has_ipv4 || adapter.if_index == 0) return false;
    if (adapter.has_default_v4_route) return true;

    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& r : transient_routes_) {
        if (r.InterfaceIndex == adapter.if_index) return true;
    }

    MIB_IPFORWARD_ROW2 row{};
    InitializeIpForwardEntry(&row);
    row.InterfaceIndex = adapter.if_index;
    row.InterfaceLuid.Value = adapter.luid;
    row.DestinationPrefix.Prefix.si_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = 0;
    row.DestinationPrefix.PrefixLength = 0;

    row.NextHop.si_family = AF_INET;
    row.NextHop.Ipv4.sin_family = AF_INET;
    if (!adapter.gateways_v4.empty()) {
        inet_pton(AF_INET, adapter.gateways_v4[0].c_str(), &row.NextHop.Ipv4.sin_addr);
    } else {
        row.NextHop.Ipv4.sin_addr.s_addr = 0; // On-link (Wintun / WireGuard L3 TUN)
    }

    row.Metric = 9000; // High metric so OS default traffic never touches it unexpectedly
    row.Protocol = MIB_IPPROTO_NETMGMT;

    DWORD err = CreateIpForwardEntry2(&row);
    if (err == NO_ERROR || err == ERROR_OBJECT_ALREADY_EXISTS) {
        if (err == NO_ERROR) {
            transient_routes_.push_back(row);
        }
        return true;
    }
    return false;
}

void RouteManager::cleanup_transient_routes() {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& row : transient_routes_) {
        DeleteIpForwardEntry2(&row);
    }
    transient_routes_.clear();
}

} // namespace zenith
