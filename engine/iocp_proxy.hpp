#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "rule_engine.hpp"

namespace zenith {

struct NatFlowMetadata {
    uint16_t nat_port = 0;         // host byte order
    uint32_t orig_app_ip_net = 0;
    uint16_t orig_app_port_net = 0;
    uint32_t orig_dst_ip_net = 0;
    uint16_t orig_dst_port_net = 0;
    uint32_t orig_if_index = 0;
    uint32_t pid = 0;
    std::string app_name;
    std::string exe_path;
    std::string process_name;
    std::string cached_domain;
    int64_t created_ms = 0;
};

using NatLookupFn = std::function<std::optional<NatFlowMetadata>(uint16_t nat_port_host)>;
using FlowLogFn = std::function<void(const FlowEvent&)>;
using StatByteFn = std::function<void(uint64_t tx_delta, uint64_t rx_delta)>;

// Transparent local TCP proxy accepting loopback-NATed connections on 127.0.0.1:<port>
// and forwarding upstream over sockets bound to target VPN / WAN interfaces via IP_UNICAST_IF.
class TransparentTcpProxy {
public:
    TransparentTcpProxy(
        RuleEngine& rule_engine,
        DomainIpCache& domain_cache,
        NatLookupFn nat_lookup,
        FlowLogFn flow_logger,
        StatByteFn stat_cb);
    ~TransparentTcpProxy();

    TransparentTcpProxy(const TransparentTcpProxy&) = delete;
    TransparentTcpProxy& operator=(const TransparentTcpProxy&) = delete;

    bool start(std::string& out_error);
    void stop();

    uint16_t listen_port_host() const { return listen_port_; }
    uint64_t active_connections() const { return active_conns_.load(); }

    // Immediately aborts and closes all active proxied connections using a specific ifIndex
    // (or all VPN_ONLY connections when VPN disconnects).
    uint32_t abort_connections_for_interface(uint32_t if_index);

private:
    struct ConnectionState {
        SOCKET client_sock = INVALID_SOCKET;
        SOCKET upstream_sock = INVALID_SOCKET;
        uint32_t bound_if_index = 0;
        std::atomic<bool> closed{false};
        std::mutex close_mu;
        void close_both(bool linger_rst = false);
    };

    void accept_loop();
    void handle_client(SOCKET client_sock, uint16_t peer_port_host);

    static bool configure_upstream_socket(
        SOCKET sock,
        uint32_t target_if_index,
        const std::string& target_local_ip,
        std::string& out_err);

    RuleEngine& rule_engine_;
    DomainIpCache& domain_cache_;
    NatLookupFn nat_lookup_;
    FlowLogFn flow_logger_;
    StatByteFn stat_cb_;

    SOCKET listen_sock_ = INVALID_SOCKET;
    uint16_t listen_port_ = 0;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> active_conns_{0};
    std::thread accept_thread_;

    std::mutex conns_mu_;
    std::unordered_map<uint64_t, std::shared_ptr<ConnectionState>> active_map_;
    std::atomic<uint64_t> next_conn_id_{1};
};

} // namespace zenith
