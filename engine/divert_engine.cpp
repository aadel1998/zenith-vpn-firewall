#include "divert_engine.hpp"

#include <iphlpapi.h>
#include <windivert.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "win_helpers.hpp"

namespace zenith {

namespace {

inline uint32_t port_key(uint8_t proto, uint16_t port_host) {
    return (static_cast<uint32_t>(proto) << 16) | static_cast<uint32_t>(port_host);
}

inline int64_t current_time_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string ipv4_net_str(uint32_t ip_net) {
    char buf[INET_ADDRSTRLEN]{};
    IN_ADDR in{};
    in.s_addr = ip_net;
    inet_ntop(AF_INET, &in, buf, sizeof(buf));
    return buf;
}

uint32_t detect_loopback_if_index() {
    PMIB_IF_TABLE2 tbl = nullptr;
    if (GetIfTable2(&tbl) == NO_ERROR && tbl) {
        uint32_t found = 1;
        for (ULONG i = 0; i < tbl->NumEntries; ++i) {
            if (tbl->Table[i].Type == IF_TYPE_SOFTWARE_LOOPBACK) {
                found = tbl->Table[i].InterfaceIndex;
                break;
            }
        }
        FreeMibTable(tbl);
        return found;
    }
    return 1;
}

std::atomic<int> g_dns_workers{0};

} // namespace

DivertEngine::DivertEngine(
    RuleEngine& rule_engine,
    ProcessResolver& proc_resolver,
    RouteManager& route_mgr,
    DomainIpCache& domain_cache,
    FlowLogFn flow_logger)
    : rule_engine_(rule_engine),
      proc_resolver_(proc_resolver),
      route_mgr_(route_mgr),
      domain_cache_(domain_cache),
      flow_logger_(std::move(flow_logger)) {
    self_pid_ = GetCurrentProcessId();
    loopback_if_idx_ = detect_loopback_if_index();
}

DivertEngine::~DivertEngine() {
    stop();
}

bool DivertEngine::start(std::string& out_error) {
    if (running_.load()) return true;

    tcp_proxy_ = std::make_unique<TransparentTcpProxy>(
        rule_engine_,
        domain_cache_,
        [this](uint16_t nat_port) { return lookup_tcp_nat_by_port(nat_port); },
        flow_logger_,
        [this](uint64_t tx, uint64_t rx) { add_bytes(tx, rx); });

    if (!tcp_proxy_->start(out_error)) {
        tcp_proxy_.reset();
        return false;
    }

    const uint16_t proxy_port = tcp_proxy_->listen_port_host();

    socket_handle_ = WinDivertOpen(
        "tcp or udp",
        WINDIVERT_LAYER_SOCKET,
        100,
        WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (socket_handle_ == INVALID_HANDLE_VALUE) {
        out_error = "WinDivertOpen(SOCKET) failed (error " + std::to_string(GetLastError()) +
                    "). Ensure elevated privileges and WinDivert64.sys is alongside binary.";
        tcp_proxy_->stop();
        tcp_proxy_.reset();
        return false;
    }

    std::string net_filter =
        "(outbound and !loopback and (tcp or udp)) or "
        "(outbound and loopback and ip and tcp.SrcPort == " + std::to_string(proxy_port) + ") or "
        "(inbound and !loopback and ip and udp.SrcPort == 53)";

    net_handle_ = WinDivertOpen(net_filter.c_str(), WINDIVERT_LAYER_NETWORK, 0, 0);
    if (net_handle_ == INVALID_HANDLE_VALUE) {
        out_error = "WinDivertOpen(NETWORK) failed (error " + std::to_string(GetLastError()) + ")";
        WinDivertShutdown(socket_handle_, WINDIVERT_SHUTDOWN_BOTH);
        WinDivertClose(socket_handle_);
        socket_handle_ = INVALID_HANDLE_VALUE;
        tcp_proxy_->stop();
        tcp_proxy_.reset();
        return false;
    }

    WinDivertSetParam(net_handle_, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
    WinDivertSetParam(net_handle_, WINDIVERT_PARAM_QUEUE_SIZE, 8388608);

    running_.store(true);
    prev_rate_ms_ = current_time_ms();

    socket_thread_ = std::thread(&DivertEngine::socket_watcher_loop, this);
    net_thread_ = std::thread(&DivertEngine::network_packet_loop, this);
    udp_rx_thread_ = std::thread(&DivertEngine::udp_relay_rx_loop, this);
    return true;
}

void DivertEngine::stop() {
    if (!running_.exchange(false)) return;

    if (socket_handle_ != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(socket_handle_, WINDIVERT_SHUTDOWN_BOTH);
    }
    if (net_handle_ != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(net_handle_, WINDIVERT_SHUTDOWN_BOTH);
    }

    if (socket_thread_.joinable()) socket_thread_.join();
    if (net_thread_.joinable()) net_thread_.join();
    if (udp_rx_thread_.joinable()) udp_rx_thread_.join();

    // DNS forwarders are detached threads that use `this` and net_handle_. Their recv timeout is
    // 2.5 s, so wait for them before closing handles; otherwise they touch freed memory.
    for (int i = 0; i < 40 && g_dns_workers.load() > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (socket_handle_ != INVALID_HANDLE_VALUE) {
        WinDivertClose(socket_handle_);
        socket_handle_ = INVALID_HANDLE_VALUE;
    }
    if (net_handle_ != INVALID_HANDLE_VALUE) {
        WinDivertClose(net_handle_);
        net_handle_ = INVALID_HANDLE_VALUE;
    }

    if (tcp_proxy_) {
        tcp_proxy_->stop();
        tcp_proxy_.reset();
    }

    {
        std::lock_guard<std::mutex> lock(udp_mu_);
        for (auto& [k, sess] : udp_sessions_) {
            sess->closed.store(true);
            if (sess->upstream_sock != INVALID_SOCKET) {
                closesocket(sess->upstream_sock);
                sess->upstream_sock = INVALID_SOCKET;
            }
        }
        udp_sessions_.clear();
    }

    {
        std::lock_guard<std::mutex> lock(nat_mu_);
        tuple_to_nat_port_.clear();
        nat_port_to_meta_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(owner_mu_);
        socket_owners_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(self_mu_);
        self_ports_.clear();
    }
}

uint32_t DivertEngine::abort_interface_sessions(uint32_t if_index) {
    uint32_t killed = 0;
    if (tcp_proxy_) {
        killed += tcp_proxy_->abort_connections_for_interface(if_index);
    }
    std::lock_guard<std::mutex> lock(udp_mu_);
    for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
        if (if_index == 0 || it->second->target_if_index == if_index) {
            it->second->closed.store(true);
            if (it->second->upstream_sock != INVALID_SOCKET) {
                closesocket(it->second->upstream_sock);
                it->second->upstream_sock = INVALID_SOCKET;
            }
            it = udp_sessions_.erase(it);
            ++killed;
        } else {
            ++it;
        }
    }
    return killed;
}

void DivertEngine::register_self_port(uint8_t proto, uint16_t port_host) {
    if (port_host == 0) return;
    std::lock_guard<std::mutex> lock(self_mu_);
    self_ports_.insert(port_key(proto, port_host));
}

void DivertEngine::unregister_self_port(uint8_t proto, uint16_t port_host) {
    std::lock_guard<std::mutex> lock(self_mu_);
    self_ports_.erase(port_key(proto, port_host));
}

bool DivertEngine::is_self_port(uint8_t proto, uint16_t port_host) const {
    std::lock_guard<std::mutex> lock(self_mu_);
    return self_ports_.count(port_key(proto, port_host)) > 0;
}

void DivertEngine::add_bytes(uint64_t tx, uint64_t rx) {
    total_tx_.fetch_add(tx, std::memory_order_relaxed);
    total_rx_.fetch_add(rx, std::memory_order_relaxed);
}

DivertStats DivertEngine::get_stats() {
    DivertStats st;
    st.blocked_packets = blocked_pkts_.load();
    st.vpn_routed_packets = vpn_routed_pkts_.load();
    st.total_bytes_tx = total_tx_.load();
    st.total_bytes_rx = total_rx_.load();
    st.active_tcp = tcp_proxy_ ? tcp_proxy_->active_connections() : 0;
    {
        std::lock_guard<std::mutex> lock(udp_mu_);
        st.active_udp = udp_sessions_.size();
    }

    int64_t now = current_time_ms();
    std::lock_guard<std::mutex> rlock(rate_mu_);
    int64_t dt_ms = now - prev_rate_ms_;
    if (dt_ms >= 500) {
        uint64_t dtx = st.total_bytes_tx - prev_tx_;
        uint64_t drx = st.total_bytes_rx - prev_rx_;
        cached_tx_bps_ = (dtx * 1000) / static_cast<uint64_t>(dt_ms);
        cached_rx_bps_ = (drx * 1000) / static_cast<uint64_t>(dt_ms);
        prev_tx_ = st.total_bytes_tx;
        prev_rx_ = st.total_bytes_rx;
        prev_rate_ms_ = now;
    }
    st.tx_bps = cached_tx_bps_;
    st.rx_bps = cached_rx_bps_;
    return st;
}

void DivertEngine::socket_watcher_loop() {
    WINDIVERT_ADDRESS addr{};
    while (running_.load()) {
        if (!WinDivertRecv(socket_handle_, nullptr, 0, nullptr, &addr)) {
            if (!running_.load()) break;
            DWORD err = GetLastError();
            if (err == ERROR_NO_DATA) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }

        const uint32_t pid = addr.Socket.ProcessId;
        const uint8_t proto = addr.Socket.Protocol;
        const uint16_t lport = addr.Socket.LocalPort; // host order

        if (pid == self_pid_) {
            if (addr.Event == WINDIVERT_EVENT_SOCKET_CLOSE) {
                unregister_self_port(proto, lport);
            } else if (lport != 0) {
                register_self_port(proto, lport);
            }
            continue;
        }

        if (addr.Event == WINDIVERT_EVENT_SOCKET_CLOSE) {
            if (lport != 0) {
                std::lock_guard<std::mutex> lock(owner_mu_);
                socket_owners_.erase(port_key(proto, lport));
            }
            continue;
        }

        if (lport == 0) continue;

        auto id = proc_resolver_.resolve_pid(pid);
        SocketOwner owner;
        owner.pid = pid;
        if (id) {
            owner.exe_path = id->exe_path;
            owner.process_name = id->process_name;
            owner.app_name = id->display_name;
        } else {
            owner.app_name = "PID " + std::to_string(pid);
        }

        std::lock_guard<std::mutex> lock(owner_mu_);
        socket_owners_[port_key(proto, lport)] = std::move(owner);
    }
}

std::optional<DivertEngine::SocketOwner> DivertEngine::fallback_iphlp_owner(uint8_t proto, uint16_t local_port_net) {
    uint32_t found_pid = 0;
    if (proto == IPPROTO_TCP) {
        DWORD sz = 0;
        GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (sz > 0) {
            std::vector<BYTE> buf(sz);
            if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                auto* t = reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(buf.data());
                for (DWORD i = 0; i < t->dwNumEntries; ++i) {
                    if (static_cast<uint16_t>(t->table[i].dwLocalPort) == local_port_net) {
                        found_pid = t->table[i].dwOwningPid;
                        break;
                    }
                }
            }
        }
    } else if (proto == IPPROTO_UDP) {
        DWORD sz = 0;
        GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (sz > 0) {
            std::vector<BYTE> buf(sz);
            if (GetExtendedUdpTable(buf.data(), &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                auto* t = reinterpret_cast<PMIB_UDPTABLE_OWNER_PID>(buf.data());
                for (DWORD i = 0; i < t->dwNumEntries; ++i) {
                    if (static_cast<uint16_t>(t->table[i].dwLocalPort) == local_port_net) {
                        found_pid = t->table[i].dwOwningPid;
                        break;
                    }
                }
            }
        }
    }

    if (found_pid == 0) return std::nullopt;
    if (found_pid == self_pid_) {
        register_self_port(proto, ntohs(local_port_net));
    }
    auto id = proc_resolver_.resolve_pid(found_pid);
    SocketOwner owner;
    owner.pid = found_pid;
    if (id) {
        owner.exe_path = id->exe_path;
        owner.process_name = id->process_name;
        owner.app_name = id->display_name;
    }
    {
        std::lock_guard<std::mutex> lock(owner_mu_);
        socket_owners_[port_key(proto, ntohs(local_port_net))] = owner;
    }
    return owner;
}

std::optional<DivertEngine::SocketOwner> DivertEngine::resolve_packet_owner(
    uint8_t proto, uint32_t /*src_ip_net*/, uint16_t src_port_net) {
    uint16_t lport_host = ntohs(src_port_net);
    {
        std::lock_guard<std::mutex> lock(owner_mu_);
        auto it = socket_owners_.find(port_key(proto, lport_host));
        if (it != socket_owners_.end()) return it->second;
    }
    return fallback_iphlp_owner(proto, src_port_net);
}

uint16_t DivertEngine::get_or_create_tcp_nat(
    uint32_t app_ip_net,
    uint16_t app_port_net,
    uint32_t dst_ip_net,
    uint16_t dst_port_net,
    uint32_t orig_if_index,
    const SocketOwner& owner,
    const std::string& cached_domain) {

    TupleKey key{app_ip_net, app_port_net, dst_ip_net, dst_port_net};
    std::lock_guard<std::mutex> lock(nat_mu_);
    auto it = tuple_to_nat_port_.find(key);
    if (it != tuple_to_nat_port_.end()) {
        return it->second;
    }

    // Allocate unused ephemeral NAT port in [42000..64000]
    uint16_t chosen = 0;
    for (int attempt = 0; attempt < 22000; ++attempt) {
        uint16_t candidate = next_nat_port_;
        if (++next_nat_port_ > 64000) next_nat_port_ = 42000;
        if (nat_port_to_meta_.find(candidate) == nat_port_to_meta_.end()) {
            chosen = candidate;
            break;
        }
    }
    if (chosen == 0) {
        // Evict oldest entry if NAT table ever saturated
        auto oldest = nat_port_to_meta_.begin();
        if (oldest != nat_port_to_meta_.end()) {
            chosen = oldest->first;
            TupleKey old_k{oldest->second.orig_app_ip_net, oldest->second.orig_app_port_net,
                           oldest->second.orig_dst_ip_net, oldest->second.orig_dst_port_net};
            tuple_to_nat_port_.erase(old_k);
            nat_port_to_meta_.erase(oldest);
        }
    }

    NatFlowMetadata meta;
    meta.nat_port = chosen;
    meta.orig_app_ip_net = app_ip_net;
    meta.orig_app_port_net = app_port_net;
    meta.orig_dst_ip_net = dst_ip_net;
    meta.orig_dst_port_net = dst_port_net;
    meta.orig_if_index = orig_if_index;
    meta.pid = owner.pid;
    meta.app_name = owner.app_name;
    meta.exe_path = owner.exe_path;
    meta.process_name = owner.process_name;
    meta.cached_domain = cached_domain;
    meta.created_ms = current_time_ms();

    tuple_to_nat_port_[key] = chosen;
    nat_port_to_meta_[chosen] = std::move(meta);
    return chosen;
}

std::optional<NatFlowMetadata> DivertEngine::lookup_tcp_nat_by_port(uint16_t nat_port_host) {
    std::lock_guard<std::mutex> lock(nat_mu_);
    auto it = nat_port_to_meta_.find(nat_port_host);
    if (it == nat_port_to_meta_.end()) return std::nullopt;
    return it->second;
}

void DivertEngine::inject_tcp_rst_inbound(const uint8_t* orig_pkt, UINT orig_len, uint32_t if_index) {
    PWINDIVERT_IPHDR ip = nullptr;
    PWINDIVERT_TCPHDR tcp = nullptr;
    if (!WinDivertHelperParsePacket(orig_pkt, orig_len, &ip, nullptr, nullptr, nullptr, nullptr,
                                    &tcp, nullptr, nullptr, nullptr, nullptr, nullptr) || !ip || !tcp) {
        return;
    }

    uint8_t rst_pkt[40]{};
    auto* rip = reinterpret_cast<PWINDIVERT_IPHDR>(rst_pkt);
    auto* rtcp = reinterpret_cast<PWINDIVERT_TCPHDR>(rst_pkt + 20);

    rip->Version = 4;
    rip->HdrLength = 5;
    rip->Length = htons(40);
    rip->Id = htons(0x1337);
    rip->TTL = 64;
    rip->Protocol = IPPROTO_TCP;
    rip->SrcAddr = ip->DstAddr;
    rip->DstAddr = ip->SrcAddr;

    rtcp->SrcPort = tcp->DstPort;
    rtcp->DstPort = tcp->SrcPort;
    rtcp->HdrLength = 5;
    rtcp->Rst = 1;
    rtcp->Ack = 1;
    rtcp->SeqNum = 0;
    rtcp->AckNum = htonl(ntohl(tcp->SeqNum) + 1);

    WINDIVERT_ADDRESS addr{};
    addr.Outbound = 0;
    addr.Loopback = 0;
    addr.Network.IfIdx = if_index;
    WinDivertHelperCalcChecksums(rst_pkt, sizeof(rst_pkt), &addr, 0);
    WinDivertSend(net_handle_, rst_pkt, sizeof(rst_pkt), nullptr, &addr);
}

void DivertEngine::inject_udp_payload_inbound(
    uint32_t src_ip_net,
    uint16_t src_port_net,
    uint32_t dst_ip_net,
    uint16_t dst_port_net,
    uint32_t if_index,
    const uint8_t* payload,
    size_t payload_len) {

    if (payload_len > 65500) return;
    const size_t total_len = 20 + 8 + payload_len;
    std::vector<uint8_t> pkt(total_len, 0);

    auto* ip = reinterpret_cast<PWINDIVERT_IPHDR>(pkt.data());
    auto* udp = reinterpret_cast<PWINDIVERT_UDPHDR>(pkt.data() + 20);

    ip->Version = 4;
    ip->HdrLength = 5;
    ip->Length = htons(static_cast<uint16_t>(total_len));
    ip->Id = htons(0x4242);
    ip->TTL = 64;
    ip->Protocol = IPPROTO_UDP;
    ip->SrcAddr = src_ip_net;
    ip->DstAddr = dst_ip_net;

    udp->SrcPort = src_port_net;
    udp->DstPort = dst_port_net;
    udp->Length = htons(static_cast<uint16_t>(8 + payload_len));

    if (payload_len > 0) {
        std::memcpy(pkt.data() + 28, payload, payload_len);
    }

    WINDIVERT_ADDRESS addr{};
    addr.Outbound = 0;
    addr.Loopback = 0;
    addr.Network.IfIdx = if_index;
    WinDivertHelperCalcChecksums(pkt.data(), static_cast<UINT>(total_len), &addr, 0);
    WinDivertSend(net_handle_, pkt.data(), static_cast<UINT>(total_len), nullptr, &addr);
}

void DivertEngine::handle_dns_query_async(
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
    bool is_vpn) {

    if (g_dns_workers.fetch_add(1) >= 32) {
        g_dns_workers.fetch_sub(1);
        return;
    }

    std::thread([this,
                 dns_payload = std::move(dns_payload),
                 app_ip_net, app_port_net, orig_dns_ip_net, orig_dns_port_net, orig_if_index,
                 target_if_index, target_local_ip = std::move(target_local_ip),
                 target_dns_ip = std::move(target_dns_ip), owner = std::move(owner),
                 qname = std::move(qname), is_vpn]() {

        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        bool pinned_to_target = false;
        if (s != INVALID_SOCKET) {
            DWORD if_net = htonl(target_if_index);
            bool unicast_if_ok = setsockopt(s, IPPROTO_IP, IP_UNICAST_IF,
                                            reinterpret_cast<const char*>(&if_net), sizeof(if_net)) == 0;

            SOCKADDR_IN local_addr{};
            local_addr.sin_family = AF_INET;
            if (!target_local_ip.empty() && inet_pton(AF_INET, target_local_ip.c_str(), &local_addr.sin_addr) == 1) {
                local_addr.sin_port = 0;
                if (bind(s, reinterpret_cast<const SOCKADDR*>(&local_addr), sizeof(local_addr)) == 0) {
                    pinned_to_target = unicast_if_ok;
                    int nl = sizeof(local_addr);
                    if (getsockname(s, reinterpret_cast<SOCKADDR*>(&local_addr), &nl) == 0) {
                        register_self_port(IPPROTO_UDP, ntohs(local_addr.sin_port));
                    }
                }
            }

            // A VPN_ONLY query that could not be pinned to the VPN would leave over the default
            // route (the ISP). Drop it instead; the app sees a timeout, not a DNS leak.
            if (is_vpn && !pinned_to_target) {
                if (local_addr.sin_port != 0) unregister_self_port(IPPROTO_UDP, ntohs(local_addr.sin_port));
                closesocket(s);
                blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
                g_dns_workers.fetch_sub(1);
                return;
            }

            SOCKADDR_IN dns_dst{};
            dns_dst.sin_family = AF_INET;
            dns_dst.sin_port = htons(53);
            if (inet_pton(AF_INET, target_dns_ip.c_str(), &dns_dst.sin_addr) != 1) {
                inet_pton(AF_INET, "1.1.1.1", &dns_dst.sin_addr);
            }

            DWORD timeout_ms = 2500;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));

            sendto(s, reinterpret_cast<const char*>(dns_payload.data()), static_cast<int>(dns_payload.size()),
                   0, reinterpret_cast<const SOCKADDR*>(&dns_dst), sizeof(dns_dst));

            uint8_t resp_buf[4096]{};
            int n = recvfrom(s, reinterpret_cast<char*>(resp_buf), sizeof(resp_buf), 0, nullptr, nullptr);
            if (n > 0 && running_.load()) {
                if (auto parsed = DnsSniInspector::parse_dns_response(resp_buf, static_cast<size_t>(n))) {
                    std::string dom = parsed->qname.empty() ? qname : parsed->qname;
                    domain_cache_.record_domain_ips(dom, parsed->records);
                }
                inject_udp_payload_inbound(
                    orig_dns_ip_net, orig_dns_port_net,
                    app_ip_net, app_port_net,
                    orig_if_index,
                    resp_buf, static_cast<size_t>(n));
                add_bytes(dns_payload.size(), static_cast<uint64_t>(n));
                vpn_routed_pkts_.fetch_add(1, std::memory_order_relaxed);
            }

            if (local_addr.sin_port != 0) {
                unregister_self_port(IPPROTO_UDP, ntohs(local_addr.sin_port));
            }
            closesocket(s);

            if (flow_logger_) {
                FlowEvent fe;
                fe.timestamp_ms = current_time_ms();
                fe.pid = owner.pid;
                fe.app_name = owner.app_name;
                fe.exe_path = owner.exe_path;
                fe.protocol = "DNS";
                fe.local_addr = ipv4_net_str(app_ip_net);
                fe.local_port = ntohs(app_port_net);
                fe.remote_addr = target_dns_ip;
                fe.remote_port = 53;
                fe.domain_sni = qname;
                fe.target_adapter_name = target_dns_ip;
                fe.action_taken = is_vpn ? "DNS_VPN" : "DIRECT_BYPASS";
                flow_logger_(fe);
            }
        }
        g_dns_workers.fetch_sub(1);
    }).detach();
}

void DivertEngine::forward_udp_via_relay(
    const uint8_t* payload,
    size_t payload_len,
    uint32_t app_ip_net,
    uint16_t app_port_net,
    uint32_t dst_ip_net,
    uint16_t dst_port_net,
    uint32_t orig_if_index,
    const AdapterInfo& target_adapter) {

    const uint64_t sess_key =
        (static_cast<uint64_t>(app_port_net) << 48) ^
        (static_cast<uint64_t>(target_adapter.if_index) << 32) ^
        static_cast<uint64_t>(app_ip_net);

    std::shared_ptr<UdpRelaySession> sess;
    {
        std::lock_guard<std::mutex> lock(udp_mu_);
        auto it = udp_sessions_.find(sess_key);
        if (it != udp_sessions_.end() && !it->second->closed.load()) {
            sess = it->second;
        } else {
            SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (us == INVALID_SOCKET) return;

            DWORD if_net = htonl(target_adapter.if_index);
            setsockopt(us, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));

            u_long nonblock = 1;
            ioctlsocket(us, FIONBIO, &nonblock);

            SOCKADDR_IN local_addr{};
            local_addr.sin_family = AF_INET;
            if (!target_adapter.ipv4_addresses.empty() &&
                inet_pton(AF_INET, target_adapter.ipv4_addresses[0].c_str(), &local_addr.sin_addr) == 1) {
                local_addr.sin_port = 0;
                if (bind(us, reinterpret_cast<const SOCKADDR*>(&local_addr), sizeof(local_addr)) != 0) {
                    closesocket(us);
                    return;
                }
                int nl = sizeof(local_addr);
                if (getsockname(us, reinterpret_cast<SOCKADDR*>(&local_addr), &nl) == 0) {
                    register_self_port(IPPROTO_UDP, ntohs(local_addr.sin_port));
                }
            }

            sess = std::make_shared<UdpRelaySession>();
            sess->key = sess_key;
            sess->app_ip_net = app_ip_net;
            sess->app_port_net = app_port_net;
            sess->orig_if_index = orig_if_index;
            sess->target_if_index = target_adapter.if_index;
            sess->upstream_sock = us;
            sess->local_bound_port_host = ntohs(local_addr.sin_port);
            sess->last_active_ms = current_time_ms();
            udp_sessions_[sess_key] = sess;
        }
    }

    sess->last_active_ms = current_time_ms();
    SOCKADDR_IN dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = dst_ip_net;
    dst.sin_port = dst_port_net;

    int sent = sendto(sess->upstream_sock, reinterpret_cast<const char*>(payload), static_cast<int>(payload_len),
                      0, reinterpret_cast<const SOCKADDR*>(&dst), sizeof(dst));
    if (sent > 0) {
        add_bytes(static_cast<uint64_t>(sent), 0);
        vpn_routed_pkts_.fetch_add(1, std::memory_order_relaxed);
    }
}

void DivertEngine::udp_relay_rx_loop() {
    std::vector<uint8_t> rx_buf(65536);
    while (running_.load()) {
        std::vector<std::shared_ptr<UdpRelaySession>> snapshot;
        int64_t now = current_time_ms();
        {
            std::lock_guard<std::mutex> lock(udp_mu_);
            for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
                if (it->second->closed.load() || (now - it->second->last_active_ms > 60000)) {
                    it->second->closed.store(true);
                    if (it->second->local_bound_port_host != 0) {
                        unregister_self_port(IPPROTO_UDP, it->second->local_bound_port_host);
                    }
                    if (it->second->upstream_sock != INVALID_SOCKET) {
                        closesocket(it->second->upstream_sock);
                        it->second->upstream_sock = INVALID_SOCKET;
                    }
                    it = udp_sessions_.erase(it);
                } else {
                    snapshot.push_back(it->second);
                    ++it;
                }
            }
        }

        if (snapshot.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            continue;
        }

        std::vector<WSAPOLLFD> pfds(snapshot.size());
        for (size_t i = 0; i < snapshot.size(); ++i) {
            pfds[i].fd = snapshot[i]->upstream_sock;
            pfds[i].events = POLLRDNORM;
            pfds[i].revents = 0;
        }

        int rc = WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), 50);
        if (rc <= 0) continue;

        for (size_t i = 0; i < snapshot.size(); ++i) {
            if (!(pfds[i].revents & POLLRDNORM)) continue;
            auto& sess = snapshot[i];
            if (sess->closed.load()) continue;

            SOCKADDR_IN from{};
            int from_len = sizeof(from);
            int n = recvfrom(sess->upstream_sock, reinterpret_cast<char*>(rx_buf.data()),
                             static_cast<int>(rx_buf.size()), 0,
                             reinterpret_cast<SOCKADDR*>(&from), &from_len);
            if (n > 0) {
                sess->last_active_ms = now;
                inject_udp_payload_inbound(
                    from.sin_addr.s_addr,
                    from.sin_port,
                    sess->app_ip_net,
                    sess->app_port_net,
                    sess->orig_if_index,
                    rx_buf.data(),
                    static_cast<size_t>(n));
                add_bytes(0, static_cast<uint64_t>(n));
            }
        }
    }
}

void DivertEngine::network_packet_loop() {
    std::vector<uint8_t> pkt(WINDIVERT_MTU_MAX);
    WINDIVERT_ADDRESS addr{};
    UINT recv_len = 0;

    const uint16_t proxy_port_host = tcp_proxy_->listen_port_host();
    const uint16_t proxy_port_net = htons(proxy_port_host);

    while (running_.load()) {
        if (!WinDivertRecv(net_handle_, pkt.data(), static_cast<UINT>(pkt.size()), &recv_len, &addr)) {
            if (!running_.load()) break;
            if (GetLastError() == ERROR_NO_DATA) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            continue;
        }

        PWINDIVERT_IPHDR ip = nullptr;
        PWINDIVERT_IPV6HDR ip6 = nullptr;
        UINT8 proto = 0;
        PWINDIVERT_TCPHDR tcp = nullptr;
        PWINDIVERT_UDPHDR udp = nullptr;
        PVOID payload = nullptr;
        UINT payload_len = 0;

        if (!WinDivertHelperParsePacket(pkt.data(), recv_len, &ip, &ip6, &proto, nullptr, nullptr,
                                        &tcp, &udp, &payload, &payload_len, nullptr, nullptr)) {
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // 1. Passive DNS response learning (inbound UDP src_port == 53)
        if (!addr.Outbound && ip && udp && ntohs(udp->SrcPort) == 53 && payload && payload_len > 12) {
            if (auto resp = DnsSniInspector::parse_dns_response(static_cast<const uint8_t*>(payload), payload_len)) {
                if (!resp->qname.empty() && !resp->records.empty()) {
                    domain_cache_.record_domain_ips(resp->qname, resp->records);
                }
            }
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // 2. Outbound loopback reply from our TransparentTcpProxy -> rewrite back to original remote:app tuple
        if (addr.Outbound && addr.Loopback && ip && tcp && tcp->SrcPort == proxy_port_net) {
            uint16_t nat_port_host = ntohs(tcp->DstPort);
            auto meta = lookup_tcp_nat_by_port(nat_port_host);
            if (!meta) {
                // Orphaned loopback reply -> drop
                continue;
            }
            ip->SrcAddr = meta->orig_dst_ip_net;
            ip->DstAddr = meta->orig_app_ip_net;
            tcp->SrcPort = meta->orig_dst_port_net;
            tcp->DstPort = meta->orig_app_port_net;

            addr.Outbound = 0;
            addr.Loopback = 0;
            addr.Impostor = 0;
            addr.Network.IfIdx = meta->orig_if_index;
            addr.Network.SubIfIdx = 0;
            WinDivertHelperCalcChecksums(pkt.data(), recv_len, &addr, 0);
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // Only process outbound non-loopback packets below
        if (!addr.Outbound || addr.Loopback) {
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        const uint16_t src_port_net = tcp ? tcp->SrcPort : (udp ? udp->SrcPort : 0);
        const uint16_t dst_port_net = tcp ? tcp->DstPort : (udp ? udp->DstPort : 0);
        const uint16_t src_port_host = ntohs(src_port_net);
        const uint16_t dst_port_host = ntohs(dst_port_net);

        // Never intercept Zenith's own proxied/relayed sockets!
        if (is_self_port(proto, src_port_host)) {
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        auto owner_opt = resolve_packet_owner(proto, ip ? ip->SrcAddr : 0, src_port_net);
        SocketOwner owner = owner_opt.value_or(SocketOwner{});
        if (owner.pid == self_pid_ || RuleEngine::is_protected_vpn_infrastructure(owner.exe_path, owner.process_name)) {
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // IPv6 leak guard: if rule requires VPN_ONLY and target VPN has no IPv6 (or global block_ipv6), drop external IPv6!
        if (ip6) {
            // Allow link-local fe80:: and loopback ::1
            const uint8_t* dst6 = reinterpret_cast<const uint8_t*>(ip6->DstAddr);
            bool is_lo6 = true;
            for (int i = 0; i < 15; ++i) { if (dst6[i] != 0) is_lo6 = false; }
            is_lo6 = is_lo6 && (dst6[15] == 1);
            bool is_ll6 = (dst6[0] == 0xFE && (dst6[1] & 0xC0) == 0x80) || (dst6[0] == 0xFF);
            if (is_lo6 || is_ll6) {
                WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
                continue;
            }
            auto ev6 = rule_engine_.evaluate(owner.exe_path, owner.process_name, 0, dst_port_host, "", owner.pid);
            if (ev6.should_block_now || (ev6.action == RuleAction::VPN_ONLY && ev6.block_ipv6_leak &&
                                         (!ev6.resolved_adapter || !ev6.resolved_adapter->has_ipv6))) {
                blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
                continue; // Drop IPv6 leak!
            }
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        if (!ip) {
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // Check if this TCP tuple is ALREADY mapped in Loopback NAT
        if (tcp) {
            TupleKey tk{ip->SrcAddr, tcp->SrcPort, ip->DstAddr, tcp->DstPort};
            uint16_t existing_nat_port = 0;
            {
                std::lock_guard<std::mutex> lock(nat_mu_);
                auto it = tuple_to_nat_port_.find(tk);
                if (it != tuple_to_nat_port_.end()) existing_nat_port = it->second;
            }
            if (existing_nat_port != 0) {
                ip->SrcAddr = htonl(INADDR_LOOPBACK);
                ip->DstAddr = htonl(INADDR_LOOPBACK);
                tcp->SrcPort = htons(existing_nat_port);
                tcp->DstPort = proxy_port_net;

                addr.Outbound = 1;
                addr.Loopback = 1;
                addr.Impostor = 0;
                addr.Network.IfIdx = loopback_if_idx_;
                addr.Network.SubIfIdx = 0;
                WinDivertHelperCalcChecksums(pkt.data(), recv_len, &addr, 0);
                WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
                continue;
            }
        }

        // 3. DNS Interception (UDP/53)
        if (udp && dst_port_host == 53 && payload && payload_len >= 12) {
            auto q = DnsSniInspector::parse_dns_query(static_cast<const uint8_t*>(payload), payload_len);
            if (q) {
                auto ev = rule_engine_.evaluate(owner.exe_path, owner.process_name, ip->DstAddr, 53, q->qname, owner.pid);
                if (ev.should_block_now) {
                    blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
                    auto refused = DnsSniInspector::build_dns_refused_response(static_cast<const uint8_t*>(payload), payload_len);
                    if (!refused.empty()) {
                        inject_udp_payload_inbound(ip->DstAddr, udp->DstPort, ip->SrcAddr, udp->SrcPort,
                                                   addr.Network.IfIdx, refused.data(), refused.size());
                    }
                    if (flow_logger_) {
                        FlowEvent fe;
                        fe.timestamp_ms = current_time_ms();
                        fe.pid = owner.pid;
                        fe.app_name = owner.app_name;
                        fe.exe_path = owner.exe_path;
                        fe.protocol = "DNS";
                        fe.local_addr = ipv4_net_str(ip->SrcAddr);
                        fe.local_port = src_port_host;
                        fe.remote_addr = ipv4_net_str(ip->DstAddr);
                        fe.remote_port = 53;
                        fe.domain_sni = q->qname;
                        fe.action_taken = "DNS_BLOCKED";
                        fe.matched_rule_id = ev.matched_rule_id;
                        flow_logger_(fe);
                    }
                    continue; // Drop original DNS query!
                }

                if ((ev.action == RuleAction::VPN_ONLY || ev.action == RuleAction::DIRECT_ONLY) &&
                    ev.resolved_adapter && ev.resolved_adapter->is_up &&
                    (ev.force_vpn_dns || ev.resolved_adapter->if_index != addr.Network.IfIdx)) {

                    auto cfg = rule_engine_.get_config();
                    std::string target_local_ip = ev.resolved_adapter->ipv4_addresses.empty()
                                                      ? ""
                                                      : ev.resolved_adapter->ipv4_addresses[0];
                    std::string target_dns = !ev.resolved_adapter->dns_v4.empty()
                                                 ? ev.resolved_adapter->dns_v4[0]
                                                 : cfg.settings.vpn_dns_fallback;
                    if (ev.action == RuleAction::DIRECT_ONLY && !ev.resolved_adapter->dns_v4.empty()) {
                        target_dns = ev.resolved_adapter->dns_v4[0];
                    }

                    std::vector<uint8_t> dns_copy(static_cast<const uint8_t*>(payload),
                                                  static_cast<const uint8_t*>(payload) + payload_len);
                    handle_dns_query_async(
                        std::move(dns_copy),
                        ip->SrcAddr, udp->SrcPort,
                        ip->DstAddr, udp->DstPort,
                        addr.Network.IfIdx,
                        ev.resolved_adapter->if_index,
                        std::move(target_local_ip),
                        std::move(target_dns),
                        owner,
                        q->qname,
                        ev.action == RuleAction::VPN_ONLY);
                    continue; // Drop original DNS query (forwarded inside tunnel)
                }
            }
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // Lookup any previously learned domain for dst_ip
        std::string cached_domain = domain_cache_.lookup_v4(ip->DstAddr).value_or("");
        auto ev = rule_engine_.evaluate(owner.exe_path, owner.process_name, ip->DstAddr, dst_port_host, cached_domain, owner.pid);
        auto cfg = rule_engine_.get_config();

        // Handle interactive PROMPT mode
        if (ev.action == RuleAction::PROMPT && !owner.exe_path.empty()) {
            PromptRequest pr;
            pr.prompt_id = util::to_lower_ascii(owner.exe_path);
            pr.pid = owner.pid;
            pr.app_name = owner.app_name;
            pr.exe_path = owner.exe_path;
            pr.portable_pattern = util::normalize_portable_path(owner.exe_path);
            pr.protocol = tcp ? "TCP" : "UDP";
            pr.remote_addr = ipv4_net_str(ip->DstAddr);
            pr.remote_port = dst_port_host;
            pr.domain_sni = cached_domain;
            pr.created_ms = current_time_ms();
            rule_engine_.record_prompt_if_new(pr);
            blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
            if (tcp && tcp->Syn) inject_tcp_rst_inbound(pkt.data(), recv_len, addr.Network.IfIdx);
            continue;
        }

        // Block DoT (853) & direct known DoH endpoints when DoH leak guard is active and protected rules exist
        if (cfg.settings.block_doh_bypass && !RuleEngine::is_lan_v4(ip->DstAddr) &&
            (dst_port_host == 853 || (dst_port_host == 443 && RuleEngine::is_known_doh_resolver_v4(ip->DstAddr))) &&
            (ev.action == RuleAction::VPN_ONLY || rule_engine_.has_active_domain_rules())) {
            if (ev.action != RuleAction::DIRECT_ONLY && (!ev.resolved_adapter || addr.Network.IfIdx != ev.resolved_adapter->if_index)) {
                blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
                if (tcp && tcp->Syn) inject_tcp_rst_inbound(pkt.data(), recv_len, addr.Network.IfIdx);
                continue;
            }
        }

        // Strict Kill Switch / Firewall Block
        if (ev.should_block_now) {
            blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
            if (tcp && tcp->Syn) {
                inject_tcp_rst_inbound(pkt.data(), recv_len, addr.Network.IfIdx);
                if (flow_logger_) {
                    FlowEvent fe;
                    fe.timestamp_ms = current_time_ms();
                    fe.pid = owner.pid;
                    fe.app_name = owner.app_name;
                    fe.exe_path = owner.exe_path;
                    fe.protocol = "TCP";
                    fe.local_addr = ipv4_net_str(ip->SrcAddr);
                    fe.local_port = src_port_host;
                    fe.remote_addr = ipv4_net_str(ip->DstAddr);
                    fe.remote_port = dst_port_host;
                    fe.domain_sni = cached_domain;
                    fe.target_adapter_name = ev.resolved_adapter ? ev.resolved_adapter->display_name : "Blocked";
                    fe.action_taken = (ev.action == RuleAction::VPN_ONLY) ? "BLOCKED_KILLSWITCH" : "BLOCKED_FIREWALL";
                    fe.matched_rule_id = ev.matched_rule_id;
                    flow_logger_(fe);
                }
            }
            continue;
        }

        // UDP packets
        if (udp) {
            // Drop QUIC UDP/443 when domain SNI inspection is required so browser falls back seamlessly to TCP/443 TLS
            if (dst_port_host == 443 && cfg.settings.block_quic_for_website_rules &&
                rule_engine_.has_active_domain_rules() && ev.action != RuleAction::DIRECT_ONLY) {
                if (ev.from_website_rule || ev.action == RuleAction::ALLOW || ev.action == RuleAction::VPN_ONLY) {
                    blocked_pkts_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
            }

            if ((ev.action == RuleAction::VPN_ONLY || ev.action == RuleAction::DIRECT_ONLY) &&
                ev.resolved_adapter && ev.resolved_adapter->is_up &&
                ev.resolved_adapter->if_index != addr.Network.IfIdx) {
                forward_udp_via_relay(
                    static_cast<const uint8_t*>(payload), payload_len,
                    ip->SrcAddr, udp->SrcPort,
                    ip->DstAddr, udp->DstPort,
                    addr.Network.IfIdx,
                    *ev.resolved_adapter);
                continue;
            }

            // Native fast-path UDP
            add_bytes(recv_len, 0);
            if (ev.action == RuleAction::VPN_ONLY) vpn_routed_pkts_.fetch_add(1, std::memory_order_relaxed);
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
            continue;
        }

        // TCP packets
        if (tcp) {
            const bool need_cross_if_steer =
                (ev.action == RuleAction::VPN_ONLY || ev.action == RuleAction::DIRECT_ONLY) &&
                ev.resolved_adapter && ev.resolved_adapter->is_up &&
                ev.resolved_adapter->if_index != addr.Network.IfIdx;

            const bool need_sni_inspection =
                (dst_port_host == 80 || dst_port_host == 443) &&
                !RuleEngine::is_lan_v4(ip->DstAddr) &&
                rule_engine_.has_active_domain_rules();

            if (tcp->Syn && (need_cross_if_steer || need_sni_inspection)) {
                uint16_t nat_port = get_or_create_tcp_nat(
                    ip->SrcAddr, tcp->SrcPort, ip->DstAddr, tcp->DstPort,
                    addr.Network.IfIdx, owner, cached_domain);

                ip->SrcAddr = htonl(INADDR_LOOPBACK);
                ip->DstAddr = htonl(INADDR_LOOPBACK);
                tcp->SrcPort = htons(nat_port);
                tcp->DstPort = proxy_port_net;

                addr.Outbound = 1;
                addr.Loopback = 1;
                addr.Impostor = 0;
                addr.Network.IfIdx = loopback_if_idx_;
                addr.Network.SubIfIdx = 0;
                WinDivertHelperCalcChecksums(pkt.data(), recv_len, &addr, 0);
                WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
                vpn_routed_pkts_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            // Native fast-path TCP (already on target VPN interface or normal allow)
            if (tcp->Syn && flow_logger_ && !RuleEngine::is_lan_v4(ip->DstAddr)) {
                FlowEvent fe;
                fe.timestamp_ms = current_time_ms();
                fe.pid = owner.pid;
                fe.app_name = owner.app_name;
                fe.exe_path = owner.exe_path;
                fe.protocol = "TCP";
                fe.local_addr = ipv4_net_str(ip->SrcAddr);
                fe.local_port = src_port_host;
                fe.remote_addr = ipv4_net_str(ip->DstAddr);
                fe.remote_port = dst_port_host;
                fe.domain_sni = cached_domain;
                fe.target_adapter_name = ev.resolved_adapter ? ev.resolved_adapter->display_name : "OS Default";
                fe.action_taken = (ev.action == RuleAction::VPN_ONLY) ? "VPN_ROUTED"
                                  : (ev.action == RuleAction::DIRECT_ONLY ? "DIRECT_BYPASS" : "ALLOWED");
                fe.matched_rule_id = ev.matched_rule_id;
                flow_logger_(fe);
            }

            add_bytes(recv_len, 0);
            if (ev.action == RuleAction::VPN_ONLY) vpn_routed_pkts_.fetch_add(1, std::memory_order_relaxed);
            WinDivertSend(net_handle_, pkt.data(), recv_len, nullptr, &addr);
        }
    }
}

} // namespace zenith
