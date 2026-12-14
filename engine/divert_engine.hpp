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

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "dns_sni_inspector.hpp"
#include "iocp_proxy.hpp"
#include "process_resolver.hpp"
#include "route_manager.hpp"
#include "rule_engine.hpp"

namespace zenith {

struct DivertStats {
    uint64_t blocked_packets = 0;
    uint64_t vpn_routed_packets = 0;
    uint64_t total_bytes_tx = 0;
    uint64_t total_bytes_rx = 0;
    uint64_t tx_bps = 0;
    uint64_t rx_bps = 0;
    uint64_t active_tcp = 0;
    uint64_t active_udp = 0;
};

class DivertEngine {
public:
    DivertEngine(
        RuleEngine& rule_engine,
        ProcessResolver& proc_resolver,
        RouteManager& route_mgr,
        DomainIpCache& domain_cache,
        FlowLogFn flow_logger);
    ~DivertEngine();

    DivertEngine(const DivertEngine&) = delete;
    DivertEngine& operator=(const DivertEngine&) = delete;

    bool start(std::string& out_error);
    void stop();

    bool is_running() const { return running_.load(); }
    DivertStats get_stats();

    // Immediately kills active TCP/UDP relay & NAT sessions tied to if_index (0 = all).
    uint32_t abort_interface_sessions(uint32_t if_index);

private:
    struct SocketOwner {
        uint32_t pid = 0;
        std::string exe_path;
        std::string process_name;
        std::string app_name;
    };

    struct UdpRelaySession {
        uint64_t key = 0;
        uint32_t app_ip_net = 0;
        uint16_t app_port_net = 0;
        uint32_t orig_if_index = 0;
        uint32_t target_if_index = 0;
        SOCKET upstream_sock = INVALID_SOCKET;
        uint16_t local_bound_port_host = 0;
        int64_t last_active_ms = 0;
        std::atomic<bool> closed{false};
    };

    struct TupleKey {
        uint32_t app_ip_net;
        uint16_t app_port_net;
        uint32_t dst_ip_net;
        uint16_t dst_port_net;
        bool operator==(const TupleKey& o) const {
            return app_ip_net == o.app_ip_net && app_port_net == o.app_port_net &&
                   dst_ip_net == o.dst_ip_net && dst_port_net == o.dst_port_net;
        }
    };

    struct TupleHash {
        size_t operator()(const TupleKey& k) const {
            uint64_t h = (static_cast<uint64_t>(k.app_ip_net) << 32) | k.dst_ip_net;
            h ^= (static_cast<uint64_t>(k.app_port_net) << 16) | k.dst_port_net;
            return std::hash<uint64_t>{}(h);
        }
    };

    void socket_watcher_loop();
    void network_packet_loop();
    void udp_relay_rx_loop();

    std::optional<SocketOwner> resolve_packet_owner(uint8_t proto, uint32_t src_ip_net, uint16_t src_port_net);
    std::optional<SocketOwner> fallback_iphlp_owner(uint8_t proto, uint16_t local_port_net);

    void register_self_port(uint8_t proto, uint16_t port_host);
    void unregister_self_port(uint8_t proto, uint16_t port_host);
    bool is_self_port(uint8_t proto, uint16_t port_host) const;

    uint16_t get_or_create_tcp_nat(
        uint32_t app_ip_net,
        uint16_t app_port_net,
        uint32_t dst_ip_net,
        uint16_t dst_port_net,
        uint32_t orig_if_index,
        const SocketOwner& owner,
        const std::string& cached_domain);
    std::optional<NatFlowMetadata> lookup_tcp_nat_by_port(uint16_t nat_port_host);

    void inject_tcp_rst_inbound(
        const uint8_t* orig_pkt,
        UINT orig_len,
        uint32_t if_index);

    void inject_udp_payload_inbound(
        uint32_t src_ip_net,
        uint16_t src_port_net,
        uint32_t dst_ip_net,
        uint16_t dst_port_net,
        uint32_t if_index,
        const uint8_t* payload,
        size_t payload_len);

    void handle_dns_query_async(
        std::vector<uint8_t> dns_payload,
        uint32_t app_ip_net,
        uint16_t app_port_net,
        uint32_t orig_dns_ip_net,
        uint16_t orig_dns_port_net,
        uint32_t orig_if_index,
        uint32_t target_if_index,
        std::string target_local_ip,
        std::string target_dns_ip,
        SocketOwner owner,
        std::string qname,
        bool is_vpn);

    void forward_udp_via_relay(
        const uint8_t* payload,
        size_t payload_len,
        uint32_t app_ip_net,
        uint16_t app_port_net,
        uint32_t dst_ip_net,
        uint16_t dst_port_net,
        uint32_t orig_if_index,
        const AdapterInfo& target_adapter);

    void add_bytes(uint64_t tx, uint64_t rx);

    RuleEngine& rule_engine_;
    ProcessResolver& proc_resolver_;
    RouteManager& route_mgr_;
    DomainIpCache& domain_cache_;
    FlowLogFn flow_logger_;

    std::unique_ptr<TransparentTcpProxy> tcp_proxy_;

    HANDLE socket_handle_ = INVALID_HANDLE_VALUE;
    HANDLE net_handle_ = INVALID_HANDLE_VALUE;
    uint32_t self_pid_ = 0;
    uint32_t loopback_if_idx_ = 1;

    std::atomic<bool> running_{false};
    std::thread socket_thread_;
    std::thread net_thread_;
    std::thread udp_rx_thread_;

    // Socket owner map: key = (proto << 16) | local_port_host
    mutable std::mutex owner_mu_;
    std::unordered_map<uint32_t, SocketOwner> socket_owners_;

    // Self-socket ports to exclude from WinDivert interception
    mutable std::mutex self_mu_;
    std::unordered_set<uint32_t> self_ports_;

    // TCP Loopback NAT tables
    mutable std::mutex nat_mu_;
    std::unordered_map<TupleKey, uint16_t, TupleHash> tuple_to_nat_port_;
    std::unordered_map<uint16_t, NatFlowMetadata> nat_port_to_meta_;
    uint16_t next_nat_port_ = 42000;

    // UDP Relay sessions
    mutable std::mutex udp_mu_;
    std::unordered_map<uint64_t, std::shared_ptr<UdpRelaySession>> udp_sessions_;

    // Statistics
    std::atomic<uint64_t> blocked_pkts_{0};
    std::atomic<uint64_t> vpn_routed_pkts_{0};
    std::atomic<uint64_t> total_tx_{0};
    std::atomic<uint64_t> total_rx_{0};
    std::mutex rate_mu_;
    uint64_t prev_tx_ = 0;
    uint64_t prev_rx_ = 0;
    int64_t prev_rate_ms_ = 0;
    uint64_t cached_tx_bps_ = 0;
    uint64_t cached_rx_bps_ = 0;
};

} // namespace zenith
