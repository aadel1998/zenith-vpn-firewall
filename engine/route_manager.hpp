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

#include <cstdint>
#include <mutex>
#include <vector>

#include "rule_model.hpp"

namespace zenith {

class RouteManager {
public:
    RouteManager() = default;
    ~RouteManager();

    RouteManager(const RouteManager&) = delete;
    RouteManager& operator=(const RouteManager&) = delete;

    // Returns the interface index Windows natively chooses for dst_ip_net (network byte order).
    // Returns 0 on failure.
    uint32_t get_best_if_v4(uint32_t dst_ip_net) const;

    // Returns the interface index Windows natively chooses for an IPv6 destination.
    uint32_t get_best_if_v6(const IN6_ADDR& dst_ip6) const;

    // Ensures a connected secondary VPN/tether interface lacking a 0.0.0.0/0 route
    // has a high-metric (9000) transient default route so IP_UNICAST_IF sockets can use it
    // without disrupting default OS routing for other apps.
    bool ensure_transient_route_v4(const AdapterInfo& adapter);

    // Removes any transient routes we previously added (e.g., on disconnect or shutdown).
    void cleanup_transient_routes();

private:
    mutable std::mutex mu_;
    std::vector<MIB_IPFORWARD_ROW2> transient_routes_;
};

} // namespace zenith
