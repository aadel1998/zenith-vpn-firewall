#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "leak_diagnostics.hpp"
#include "dns_sni_inspector.hpp"
#include "win_helpers.hpp"

#include <chrono>
#include <cstring>
#include <sstream>

namespace zenith {

namespace {

// Sends a minimal DNS A-record query for `host` directly over `if_index` to `dns_server`.
bool resolve_a_on_interface(
    uint32_t if_index,
    const std::string& local_ip,
    const std::string& dns_server,
    const std::string& host,
    uint32_t& out_ip_net,
    std::string& out_ip_str,
    std::string& out_err) {

    std::vector<uint8_t> q;
    q.reserve(64);
    // Transaction ID 0x5A4E, RD=1, QDCOUNT=1
    const uint8_t hdr[12] = {0x5A, 0x4E, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    q.insert(q.end(), hdr, hdr + 12);

    std::istringstream iss(host);
    std::string label;
    while (std::getline(iss, label, '.')) {
        if (label.empty() || label.size() > 63) continue;
        q.push_back(static_cast<uint8_t>(label.size()));
        q.insert(q.end(), label.begin(), label.end());
    }
    q.push_back(0);
    // QTYPE = A (1), QCLASS = IN (1)
    q.push_back(0); q.push_back(1);
    q.push_back(0); q.push_back(1);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        out_err = "UDP socket failed";
        return false;
    }

    if (if_index != 0) {
        DWORD if_net = htonl(if_index);
        setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
    }

    SOCKADDR_IN laddr{};
    laddr.sin_family = AF_INET;
    if (!local_ip.empty() && inet_pton(AF_INET, local_ip.c_str(), &laddr.sin_addr) == 1) {
        laddr.sin_port = 0;
        if (bind(s, reinterpret_cast<const SOCKADDR*>(&laddr), sizeof(laddr)) != 0) {
            out_err = "bind(" + local_ip + ") failed (" + std::to_string(WSAGetLastError()) + ")";
            closesocket(s);
            return false;
        }
    }

    SOCKADDR_IN daddr{};
    daddr.sin_family = AF_INET;
    daddr.sin_port = htons(53);
    if (inet_pton(AF_INET, dns_server.c_str(), &daddr.sin_addr) != 1) {
        closesocket(s);
        out_err = "Invalid DNS IP: " + dns_server;
        return false;
    }

    DWORD tv = 2500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

    if (sendto(s, reinterpret_cast<const char*>(q.data()), static_cast<int>(q.size()),
               0, reinterpret_cast<const SOCKADDR*>(&daddr), sizeof(daddr)) == SOCKET_ERROR) {
        out_err = "DNS sendto failed (" + std::to_string(WSAGetLastError()) + ")";
        closesocket(s);
        return false;
    }

    uint8_t resp[1500]{};
    int n = recvfrom(s, reinterpret_cast<char*>(resp), sizeof(resp), 0, nullptr, nullptr);
    closesocket(s);
    if (n <= 0) {
        out_err = "DNS timeout on " + dns_server;
        return false;
    }

    auto parsed = DnsSniInspector::parse_dns_response(resp, static_cast<size_t>(n));
    if (!parsed) {
        out_err = "Malformed DNS reply";
        return false;
    }
    for (const auto& rec : parsed->records) {
        if (!rec.is_ipv6 && rec.ipv4_net != 0) {
            out_ip_net = rec.ipv4_net;
            out_ip_str = rec.ip_str;
            return true;
        }
    }
    out_err = "No A record in DNS reply";
    return false;
}

bool fetch_public_ip_on_interface(
    uint32_t if_index,
    const std::string& local_ip,
    uint32_t remote_ip_net,
    const std::string& host_header,
    std::string& out_public_ip,
    std::string& out_err) {

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        out_err = "TCP socket failed";
        return false;
    }

    if (if_index != 0) {
        DWORD if_net = htonl(if_index);
        setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
    }

    SOCKADDR_IN laddr{};
    laddr.sin_family = AF_INET;
    if (!local_ip.empty() && inet_pton(AF_INET, local_ip.c_str(), &laddr.sin_addr) == 1) {
        laddr.sin_port = 0;
        if (bind(s, reinterpret_cast<const SOCKADDR*>(&laddr), sizeof(laddr)) != 0) {
            out_err = "bind(" + local_ip + ") failed (" + std::to_string(WSAGetLastError()) + ")";
            closesocket(s);
            return false;
        }
    }

    DWORD tv = 3500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

    SOCKADDR_IN raddr{};
    raddr.sin_family = AF_INET;
    raddr.sin_port = htons(80);
    raddr.sin_addr.s_addr = remote_ip_net;

    if (connect(s, reinterpret_cast<const SOCKADDR*>(&raddr), sizeof(raddr)) != 0) {
        out_err = "HTTP connect failed (" + std::to_string(WSAGetLastError()) + ")";
        closesocket(s);
        return false;
    }

    std::string req = "GET / HTTP/1.1\r\nHost: " + host_header + "\r\nUser-Agent: ZenithProbe/1.0\r\nConnection: close\r\n\r\n";
    send(s, req.data(), static_cast<int>(req.size()), 0);

    std::string resp;
    char buf[1024]{};
    int n = 0;
    while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
        resp.append(buf, static_cast<size_t>(n));
        if (resp.size() > 8192) break;
    }
    closesocket(s);

    auto hdr_end = resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        out_err = "Invalid HTTP response";
        return false;
    }
    std::string body = util::trim_ascii(resp.substr(hdr_end + 4));
    if (body.empty() || body.size() > 64) {
        out_err = "Unexpected IP response body";
        return false;
    }
    out_public_ip = body;
    return true;
}

} // namespace

DiagnosticsReport LeakDiagnostics::run(
    const std::vector<AdapterInfo>& adapters,
    const WfpFirewall& wfp,
    bool divert_running,
    const std::string& dns_fallback) {

    DiagnosticsReport rep;
    rep.timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    rep.wfp_initialized = wfp.is_initialized();
    rep.wfp_filter_count = wfp.active_filter_count();
    rep.divert_running = divert_running;
    rep.wfp_filters = wfp.audit_active_filters();

    const std::string probe_host = "api.ipify.org";

    for (const auto& a : adapters) {
        if (!a.is_up || !a.has_ipv4 || a.ipv4_addresses.empty()) continue;
        if (a.category == AdapterCategory::VIRTUAL_OTHER) continue;

        AdapterEgressProbe probe;
        probe.adapter_name = a.display_name;
        probe.if_index = a.if_index;
        probe.local_ip = a.ipv4_addresses[0];
        probe.dns_server_tested = !a.dns_v4.empty() ? a.dns_v4[0] : (dns_fallback.empty() ? "1.1.1.1" : dns_fallback);

        uint32_t ip_net = 0;
        std::string err;
        if (resolve_a_on_interface(a.if_index, probe.local_ip, probe.dns_server_tested, probe_host,
                                   ip_net, probe.resolved_probe_ip, err)) {
            if (fetch_public_ip_on_interface(a.if_index, probe.local_ip, ip_net, probe_host,
                                             probe.public_egress_ip, err)) {
                probe.reachable = true;
            } else {
                probe.error = err;
            }
        } else {
            probe.error = err;
        }
        rep.adapter_probes.push_back(std::move(probe));
    }

    int ok_count = 0;
    for (const auto& p : rep.adapter_probes) {
        if (p.reachable) ++ok_count;
    }

    std::ostringstream oss;
    oss << "WFP " << (rep.wfp_initialized ? "ACTIVE" : "INACTIVE")
        << " (" << rep.wfp_filter_count << " filters), WinDivert "
        << (rep.divert_running ? "ACTIVE" : "INACTIVE")
        << ", " << ok_count << "/" << rep.adapter_probes.size() << " active adapters verified online.";
    rep.summary = oss.str();
    return rep;
}

} // namespace zenith
