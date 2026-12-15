#include "iocp_proxy.hpp"

#include <chrono>
#include <cstring>

#include "dns_sni_inspector.hpp"
#include "win_helpers.hpp"

namespace zenith {

namespace {

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string ip_net_to_str(uint32_t ip_net) {
    char buf[INET_ADDRSTRLEN]{};
    IN_ADDR in{};
    in.s_addr = ip_net;
    inet_ntop(AF_INET, &in, buf, sizeof(buf));
    return buf;
}

void set_tcp_nodelay(SOCKET s) {
    BOOL flag = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&flag), sizeof(flag));
}

} // namespace

void TransparentTcpProxy::ConnectionState::close_both(bool linger_rst) {
    std::lock_guard<std::mutex> lock(close_mu);
    if (closed.exchange(true)) return;
    if (client_sock != INVALID_SOCKET) {
        if (linger_rst) {
            LINGER l{1, 0};
            setsockopt(client_sock, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&l), sizeof(l));
        }
        shutdown(client_sock, SD_BOTH);
        closesocket(client_sock);
        client_sock = INVALID_SOCKET;
    }
    if (upstream_sock != INVALID_SOCKET) {
        if (linger_rst) {
            LINGER l{1, 0};
            setsockopt(upstream_sock, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&l), sizeof(l));
        }
        shutdown(upstream_sock, SD_BOTH);
        closesocket(upstream_sock);
        upstream_sock = INVALID_SOCKET;
    }
}

TransparentTcpProxy::TransparentTcpProxy(
    RuleEngine& rule_engine,
    DomainIpCache& domain_cache,
    NatLookupFn nat_lookup,
    FlowLogFn flow_logger,
    StatByteFn stat_cb)
    : rule_engine_(rule_engine),
      domain_cache_(domain_cache),
      nat_lookup_(std::move(nat_lookup)),
      flow_logger_(std::move(flow_logger)),
      stat_cb_(std::move(stat_cb)) {}

TransparentTcpProxy::~TransparentTcpProxy() {
    stop();
}

bool TransparentTcpProxy::start(std::string& out_error) {
    if (running_.load()) return true;

    listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock_ == INVALID_SOCKET) {
        out_error = "socket() failed for TransparentTcpProxy: " + std::to_string(WSAGetLastError());
        return false;
    }

    BOOL reuse = TRUE;
    setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    SOCKADDR_IN addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // Ephemeral port on 127.0.0.1

    if (bind(listen_sock_, reinterpret_cast<const SOCKADDR*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        out_error = "bind() failed for TransparentTcpProxy: " + std::to_string(WSAGetLastError());
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }

    int namelen = sizeof(addr);
    if (getsockname(listen_sock_, reinterpret_cast<SOCKADDR*>(&addr), &namelen) == SOCKET_ERROR) {
        out_error = "getsockname() failed: " + std::to_string(WSAGetLastError());
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }
    listen_port_ = ntohs(addr.sin_port);

    if (listen(listen_sock_, SOMAXCONN) == SOCKET_ERROR) {
        out_error = "listen() failed: " + std::to_string(WSAGetLastError());
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }

    running_.store(true);
    accept_thread_ = std::thread(&TransparentTcpProxy::accept_loop, this);
    return true;
}

void TransparentTcpProxy::stop() {
    if (!running_.exchange(false)) return;

    if (listen_sock_ != INVALID_SOCKET) {
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }

    std::vector<std::shared_ptr<ConnectionState>> snapshot;
    {
        std::lock_guard<std::mutex> lock(conns_mu_);
        for (auto& [id, st] : active_map_) {
            snapshot.push_back(st);
        }
        active_map_.clear();
    }
    for (auto& st : snapshot) {
        st->close_both(true);
    }

    // handle_client runs on detached threads that use `this`; closing the sockets above makes them
    // return, so wait (bounded) for them before the owner destroys this object.
    for (int i = 0; i < 50 && active_conns_.load() > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

uint32_t TransparentTcpProxy::abort_connections_for_interface(uint32_t if_index) {
    std::vector<std::shared_ptr<ConnectionState>> targets;
    {
        std::lock_guard<std::mutex> lock(conns_mu_);
        for (const auto& [id, st] : active_map_) {
            if (if_index == 0 || st->bound_if_index == if_index) {
                targets.push_back(st);
            }
        }
    }
    uint32_t count = 0;
    for (auto& st : targets) {
        st->close_both(true);
        ++count;
    }
    return count;
}

bool TransparentTcpProxy::configure_upstream_socket(
    SOCKET sock,
    uint32_t target_if_index,
    const std::string& target_local_ip,
    std::string& out_err) {

    if (target_if_index != 0) {
        DWORD if_net = htonl(target_if_index);
        if (setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net)) == SOCKET_ERROR) {
            out_err = "setsockopt(IP_UNICAST_IF) failed: " + std::to_string(WSAGetLastError());
            return false;
        }
    }

    if (!target_local_ip.empty()) {
        SOCKADDR_IN local_addr{};
        local_addr.sin_family = AF_INET;
        if (inet_pton(AF_INET, target_local_ip.c_str(), &local_addr.sin_addr) == 1) {
            local_addr.sin_port = 0;
            if (bind(sock, reinterpret_cast<const SOCKADDR*>(&local_addr), sizeof(local_addr)) == SOCKET_ERROR) {
                out_err = "bind(target_local_ip=" + target_local_ip + ") failed: " + std::to_string(WSAGetLastError());
                return false;
            }
        }
    }
    return true;
}

void TransparentTcpProxy::accept_loop() {
    while (running_.load()) {
        SOCKADDR_IN peer{};
        int peer_len = sizeof(peer);
        SOCKET client = accept(listen_sock_, reinterpret_cast<SOCKADDR*>(&peer), &peer_len);
        if (client == INVALID_SOCKET) {
            if (!running_.load()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }

        uint16_t peer_port_host = ntohs(peer.sin_port);
        std::thread(&TransparentTcpProxy::handle_client, this, client, peer_port_host).detach();
    }
}

void TransparentTcpProxy::handle_client(SOCKET client_sock, uint16_t peer_port_host) {
    auto state = std::make_shared<ConnectionState>();
    state->client_sock = client_sock;
    const uint64_t conn_id = next_conn_id_.fetch_add(1);

    active_conns_.fetch_add(1);
    {
        std::lock_guard<std::mutex> lock(conns_mu_);
        active_map_[conn_id] = state;
    }

    auto cleanup = [&]() {
        state->close_both(false);
        {
            std::lock_guard<std::mutex> lock(conns_mu_);
            active_map_.erase(conn_id);
        }
        active_conns_.fetch_sub(1);
    };

    set_tcp_nodelay(client_sock);

    auto meta_opt = nat_lookup_ ? nat_lookup_(peer_port_host) : std::nullopt;
    if (!meta_opt) {
        state->close_both(true);
        cleanup();
        return;
    }
    NatFlowMetadata meta = *meta_opt;
    const uint16_t dst_port_host = ntohs(meta.orig_dst_port_net);

    // Inspect initial TLS ClientHello / HTTP Host when domain rules are active on HTTP/HTTPS ports
    std::vector<uint8_t> initial_buf;
    std::string effective_host = meta.cached_domain;

    if ((dst_port_host == 80 || dst_port_host == 443) && rule_engine_.has_active_domain_rules()) {
        WSAPOLLFD pfd{};
        pfd.fd = client_sock;
        pfd.events = POLLRDNORM;
        int pr = WSAPoll(&pfd, 1, 250);
        if (pr > 0 && (pfd.revents & POLLRDNORM)) {
            initial_buf.resize(4096);
            int n = recv(client_sock, reinterpret_cast<char*>(initial_buf.data()), static_cast<int>(initial_buf.size()), 0);
            if (n > 0) {
                initial_buf.resize(static_cast<size_t>(n));
                if (auto sni = DnsSniInspector::extract_tls_sni(initial_buf.data(), initial_buf.size())) {
                    effective_host = *sni;
                    domain_cache_.record_single_ip_v4(effective_host, meta.orig_dst_ip_net, ip_net_to_str(meta.orig_dst_ip_net), 300);
                } else if (auto h = DnsSniInspector::extract_http_host(initial_buf.data(), initial_buf.size())) {
                    effective_host = *h;
                    domain_cache_.record_single_ip_v4(effective_host, meta.orig_dst_ip_net, ip_net_to_str(meta.orig_dst_ip_net), 300);
                }
            } else {
                initial_buf.clear();
            }
        }
    }

    RuleEvaluation ev = rule_engine_.evaluate(
        meta.exe_path, meta.process_name, meta.orig_dst_ip_net, dst_port_host, effective_host, meta.pid);

    FlowEvent flow_ev;
    flow_ev.timestamp_ms = now_ms();
    flow_ev.pid = meta.pid;
    flow_ev.app_name = meta.app_name;
    flow_ev.exe_path = meta.exe_path;
    flow_ev.protocol = "TCP";
    flow_ev.local_addr = ip_net_to_str(meta.orig_app_ip_net);
    flow_ev.local_port = ntohs(meta.orig_app_port_net);
    flow_ev.remote_addr = ip_net_to_str(meta.orig_dst_ip_net);
    flow_ev.remote_port = dst_port_host;
    flow_ev.domain_sni = effective_host;
    flow_ev.matched_rule_id = ev.matched_rule_id;

    if (ev.should_block_now) {
        flow_ev.action_taken = (ev.action == RuleAction::VPN_ONLY) ? "BLOCKED_KILLSWITCH" : "BLOCKED_FIREWALL";
        flow_ev.target_adapter_name = ev.resolved_adapter ? ev.resolved_adapter->display_name : "Offline VPN";
        if (flow_logger_) flow_logger_(flow_ev);
        state->close_both(true);
        cleanup();
        return;
    }

    uint32_t target_if = 0;
    std::string target_ip;
    if ((ev.action == RuleAction::VPN_ONLY || ev.action == RuleAction::DIRECT_ONLY) && ev.resolved_adapter) {
        target_if = ev.resolved_adapter->if_index;
        if (!ev.resolved_adapter->ipv4_addresses.empty()) {
            target_ip = ev.resolved_adapter->ipv4_addresses[0];
        }
        flow_ev.target_adapter_name = ev.resolved_adapter->display_name;
        flow_ev.action_taken = (ev.action == RuleAction::VPN_ONLY) ? "VPN_ROUTED" : "DIRECT_BYPASS";
    } else {
        flow_ev.target_adapter_name = "OS Default";
        flow_ev.action_taken = "ALLOWED";
    }

    SOCKET upstream = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (upstream == INVALID_SOCKET) {
        state->close_both(true);
        cleanup();
        return;
    }
    state->upstream_sock = upstream;
    state->bound_if_index = target_if;
    set_tcp_nodelay(upstream);

    std::string bind_err;
    if (!configure_upstream_socket(upstream, target_if, target_ip, bind_err)) {
        flow_ev.action_taken = "BLOCKED_KILLSWITCH";
        if (flow_logger_) flow_logger_(flow_ev);
        state->close_both(true);
        cleanup();
        return;
    }

    // Set non-blocking for connect with bounded timeout so shutdown/VPN drops never hang
    u_long nonblock = 1;
    ioctlsocket(upstream, FIONBIO, &nonblock);

    SOCKADDR_IN dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = meta.orig_dst_ip_net;
    dst.sin_port = meta.orig_dst_port_net;

    int rc = connect(upstream, reinterpret_cast<const SOCKADDR*>(&dst), sizeof(dst));
    if (rc == SOCKET_ERROR) {
        int werr = WSAGetLastError();
        if (werr != WSAEWOULDBLOCK && werr != WSAEINPROGRESS) {
            flow_ev.action_taken = (ev.action == RuleAction::VPN_ONLY) ? "BLOCKED_KILLSWITCH" : "BLOCKED_FIREWALL";
            if (flow_logger_) flow_logger_(flow_ev);
            state->close_both(true);
            cleanup();
            return;
        }
        WSAPOLLFD cfd{};
        cfd.fd = upstream;
        cfd.events = POLLWRNORM;
        int poll_rc = WSAPoll(&cfd, 1, 8000);
        if (poll_rc <= 0 || (cfd.revents & (POLLERR | POLLHUP | POLLNVAL)) || !(cfd.revents & POLLWRNORM)) {
            state->close_both(true);
            cleanup();
            return;
        }
        int so_err = 0;
        int optlen = sizeof(so_err);
        if (getsockopt(upstream, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &optlen) != 0 || so_err != 0) {
            state->close_both(true);
            cleanup();
            return;
        }
    }

    // Switch both sockets back to non-blocking for unified WSAPoll relay
    ioctlsocket(client_sock, FIONBIO, &nonblock);

    if (flow_logger_) flow_logger_(flow_ev);

    // Flush buffered ClientHello / HTTP payload first
    uint64_t total_tx = 0;
    uint64_t total_rx = 0;
    if (!initial_buf.empty()) {
        size_t sent = 0;
        while (sent < initial_buf.size() && !state->closed.load() && running_.load()) {
            int n = send(upstream, reinterpret_cast<const char*>(initial_buf.data() + sent),
                         static_cast<int>(initial_buf.size() - sent), 0);
            if (n > 0) {
                sent += static_cast<size_t>(n);
                total_tx += static_cast<uint64_t>(n);
            } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
                WSAPOLLFD wfd{upstream, POLLWRNORM, 0};
                if (WSAPoll(&wfd, 1, 2000) <= 0) break;
            } else {
                state->close_both(true);
                cleanup();
                return;
            }
        }
        if (stat_cb_ && total_tx > 0) stat_cb_(total_tx, 0);
    }

    // Full-duplex non-blocking relay loop
    std::vector<char> buf(65536);
    bool client_eof = false;
    bool upstream_eof = false;

    while (running_.load() && !state->closed.load() && (!client_eof || !upstream_eof)) {
        WSAPOLLFD pfds[2]{};
        int nfds = 0;
        int c_idx = -1, u_idx = -1;

        if (!client_eof && client_sock != INVALID_SOCKET) {
            c_idx = nfds;
            pfds[nfds].fd = client_sock;
            pfds[nfds].events = POLLRDNORM;
            ++nfds;
        }
        if (!upstream_eof && upstream != INVALID_SOCKET) {
            u_idx = nfds;
            pfds[nfds].fd = upstream;
            pfds[nfds].events = POLLRDNORM;
            ++nfds;
        }
        if (nfds == 0) break;

        int pr = WSAPoll(pfds, nfds, 1000);
        if (pr < 0) break;
        if (pr == 0) continue;

        auto forward_chunk = [&](SOCKET src, SOCKET dst_s, bool is_tx, bool& src_eof) -> bool {
            int n = recv(src, buf.data(), static_cast<int>(buf.size()), 0);
            if (n == 0) {
                src_eof = true;
                shutdown(dst_s, SD_SEND);
                return true;
            }
            if (n < 0) {
                int e = WSAGetLastError();
                if (e == WSAEWOULDBLOCK) return true;
                return false;
            }
            int off = 0;
            while (off < n && !state->closed.load() && running_.load()) {
                int s = send(dst_s, buf.data() + off, n - off, 0);
                if (s > 0) {
                    off += s;
                } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
                    WSAPOLLFD w{dst_s, POLLWRNORM, 0};
                    if (WSAPoll(&w, 1, 2000) <= 0) return false;
                } else {
                    return false;
                }
            }
            if (is_tx) {
                total_tx += static_cast<uint64_t>(off);
                if (stat_cb_) stat_cb_(static_cast<uint64_t>(off), 0);
            } else {
                total_rx += static_cast<uint64_t>(off);
                if (stat_cb_) stat_cb_(0, static_cast<uint64_t>(off));
            }
            return true;
        };

        if (c_idx >= 0 && (pfds[c_idx].revents & (POLLRDNORM | POLLHUP | POLLERR))) {
            if (!forward_chunk(client_sock, upstream, true, client_eof)) break;
        }
        if (u_idx >= 0 && (pfds[u_idx].revents & (POLLRDNORM | POLLHUP | POLLERR))) {
            if (!forward_chunk(upstream, client_sock, false, upstream_eof)) break;
        }
    }

    cleanup();
}

} // namespace zenith
