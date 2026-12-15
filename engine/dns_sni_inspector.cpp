#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "dns_sni_inspector.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace zenith {

namespace {

inline uint16_t read_u16_be(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t read_u32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline std::string to_lower_str(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

// Safely decodes a DNS wire QNAME/NAME supporting compression pointers without infinite loops.
bool read_dns_name(const uint8_t* pkt, size_t pkt_len, size_t offset, std::string& out_name, size_t& out_next_offset) {
    out_name.clear();
    if (offset >= pkt_len) return false;

    size_t cur = offset;
    bool jumped = false;
    size_t hops = 0;
    constexpr size_t kMaxHops = 32;

    while (cur < pkt_len) {
        uint8_t label_len = pkt[cur];
        if (label_len == 0) {
            if (!jumped) out_next_offset = cur + 1;
            if (!out_name.empty() && out_name.back() == '.') out_name.pop_back();
            return !out_name.empty();
        }
        if ((label_len & 0xC0u) == 0xC0u) {
            if (cur + 1 >= pkt_len) return false;
            uint16_t ptr = static_cast<uint16_t>(((label_len & 0x3Fu) << 8) | pkt[cur + 1]);
            if (ptr >= pkt_len || ++hops > kMaxHops) return false;
            if (!jumped) {
                out_next_offset = cur + 2;
                jumped = true;
            }
            cur = ptr;
            continue;
        }
        if (label_len > 63 || cur + 1 + label_len > pkt_len) return false;
        if (!out_name.empty()) out_name.push_back('.');
        for (uint8_t i = 0; i < label_len; ++i) {
            out_name.push_back(static_cast<char>(std::tolower(pkt[cur + 1 + i])));
        }
        cur += 1 + label_len;
        if (out_name.size() > 255) return false;
    }
    return false;
}

} // namespace

std::optional<CidrBlockV4> CidrBlockV4::parse(const std::string& s) {
    if (s.empty()) return std::nullopt;
    std::string ip_part = s;
    uint8_t prefix = 32;
    auto slash = s.find('/');
    if (slash != std::string::npos) {
        ip_part = s.substr(0, slash);
        std::string pstr = s.substr(slash + 1);
        // At most 2 digits: std::stoi throws on huge values, which would crash the reconcile thread
        // when a bad CIDR arrives through config.json or import_config.
        if (pstr.empty() || pstr.size() > 2) return std::nullopt;
        for (char c : pstr) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
        }
        int val = std::stoi(pstr);
        if (val < 0 || val > 32) return std::nullopt;
        prefix = static_cast<uint8_t>(val);
    }

    IN_ADDR addr{};
    if (inet_pton(AF_INET, ip_part.c_str(), &addr) != 1) return std::nullopt;

    CidrBlockV4 block;
    block.prefix_len = prefix;
    block.mask_host = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
    block.network_host = ntohl(addr.s_addr) & block.mask_host;
    return block;
}

bool CidrBlockV4::contains_net(uint32_t ip_net) const {
    uint32_t ip_host = ntohl(ip_net);
    return (ip_host & mask_host) == network_host;
}

std::optional<DnsQueryInfo> DnsSniInspector::parse_dns_query(const uint8_t* data, size_t len) {
    if (!data || len < 12) return std::nullopt;
    uint16_t flags = read_u16_be(data + 2);
    // QR bit == 0 means query
    if ((flags & 0x8000u) != 0) return std::nullopt;
    uint16_t qdcount = read_u16_be(data + 4);
    if (qdcount == 0) return std::nullopt;

    DnsQueryInfo info;
    info.tx_id = read_u16_be(data);

    size_t next = 12;
    if (!read_dns_name(data, len, 12, info.qname, next)) return std::nullopt;
    if (next + 4 > len) return std::nullopt;

    info.qtype = read_u16_be(data + next);
    info.qclass = read_u16_be(data + next + 2);
    info.question_end_offset = next + 4;
    return info;
}

std::optional<DnsResponseInfo> DnsSniInspector::parse_dns_response(const uint8_t* data, size_t len) {
    if (!data || len < 12) return std::nullopt;
    uint16_t flags = read_u16_be(data + 2);
    if ((flags & 0x8000u) == 0) return std::nullopt; // must be response
    uint16_t qdcount = read_u16_be(data + 4);
    uint16_t ancount = read_u16_be(data + 6);

    DnsResponseInfo resp;
    resp.tx_id = read_u16_be(data);

    size_t offset = 12;
    for (uint16_t q = 0; q < qdcount; ++q) {
        std::string qname;
        size_t next = 0;
        if (!read_dns_name(data, len, offset, qname, next)) return std::nullopt;
        if (q == 0) resp.qname = std::move(qname);
        if (next + 4 > len) return std::nullopt;
        offset = next + 4;
    }

    for (uint16_t a = 0; a < ancount; ++a) {
        std::string rr_name;
        size_t next = 0;
        if (!read_dns_name(data, len, offset, rr_name, next)) break;
        if (next + 10 > len) break;

        uint16_t type = read_u16_be(data + next);
        uint16_t cls = read_u16_be(data + next + 2);
        uint32_t ttl = read_u32_be(data + next + 4);
        uint16_t rdlength = read_u16_be(data + next + 8);
        size_t rdata_off = next + 10;
        if (rdata_off + rdlength > len) break;

        uint32_t clamped_ttl = std::clamp<uint32_t>(ttl, 30, 3600);

        if (cls == 1 && type == 1 && rdlength == 4) { // A record
            DnsResolvedRecord rec;
            rec.is_ipv6 = false;
            std::memcpy(&rec.ipv4_net, data + rdata_off, 4);
            char buf[INET_ADDRSTRLEN]{};
            IN_ADDR in{};
            in.s_addr = rec.ipv4_net;
            if (inet_ntop(AF_INET, &in, buf, sizeof(buf))) {
                rec.ip_str = buf;
            }
            rec.ttl_sec = clamped_ttl;
            resp.records.push_back(std::move(rec));
        } else if (cls == 1 && type == 28 && rdlength == 16) { // AAAA record
            DnsResolvedRecord rec;
            rec.is_ipv6 = true;
            std::memcpy(rec.ipv6_bytes, data + rdata_off, 16);
            char buf[INET6_ADDRSTRLEN]{};
            IN6_ADDR in6{};
            std::memcpy(&in6, rec.ipv6_bytes, 16);
            if (inet_ntop(AF_INET6, &in6, buf, sizeof(buf))) {
                rec.ip_str = buf;
            }
            rec.ttl_sec = clamped_ttl;
            resp.records.push_back(std::move(rec));
        }

        offset = rdata_off + rdlength;
    }

    return resp;
}

std::vector<uint8_t> DnsSniInspector::build_dns_refused_response(const uint8_t* query, size_t query_len) {
    auto parsed = parse_dns_query(query, query_len);
    if (!parsed) return {};
    size_t copy_len = std::min(query_len, parsed->question_end_offset);
    std::vector<uint8_t> out(query, query + copy_len);
    if (out.size() < 12) return {};
    // Set QR=1, keep RD bit from query, set RA=1, RCODE=5 (Refused)
    uint8_t rd = query[2] & 0x01u;
    out[2] = static_cast<uint8_t>(0x80u | rd);
    out[3] = 0x85u; // RA=1, Z=0, RCODE=5
    out[4] = 0x00;
    out[5] = 0x01; // QDCOUNT = 1
    out[6] = 0; out[7] = 0; // ANCOUNT = 0
    out[8] = 0; out[9] = 0; // NSCOUNT = 0
    out[10] = 0; out[11] = 0; // ARCOUNT = 0
    return out;
}

std::optional<std::string> DnsSniInspector::extract_tls_sni(const uint8_t* data, size_t len) {
    // TLS record header (5) + Handshake header (4) + Version (2) + Random (32) + SessionIdLen (1)
    if (!data || len < 44) return std::nullopt;
    if (data[0] != 0x16) return std::nullopt; // Handshake record
    uint16_t rec_len = read_u16_be(data + 3);
    size_t rec_end = std::min(len, static_cast<size_t>(5 + rec_len));
    if (rec_end < 44) return std::nullopt;

    if (data[5] != 0x01) return std::nullopt; // ClientHello
    size_t pos = 5 + 4 + 2 + 32; // Skip handshake header + legacy version + random
    if (pos >= rec_end) return std::nullopt;

    uint8_t sid_len = data[pos++];
    pos += sid_len;
    if (pos + 2 > rec_end) return std::nullopt;

    uint16_t cs_len = read_u16_be(data + pos);
    pos += 2 + cs_len;
    if (pos + 1 > rec_end) return std::nullopt;

    uint8_t comp_len = data[pos++];
    pos += comp_len;
    if (pos + 2 > rec_end) return std::nullopt;

    uint16_t ext_total_len = read_u16_be(data + pos);
    pos += 2;
    size_t ext_end = std::min(rec_end, pos + ext_total_len);

    while (pos + 4 <= ext_end) {
        uint16_t ext_type = read_u16_be(data + pos);
        uint16_t ext_len = read_u16_be(data + pos + 2);
        pos += 4;
        if (pos + ext_len > ext_end) break;

        if (ext_type == 0x0000 && ext_len >= 5) { // server_name extension
            uint16_t list_len = read_u16_be(data + pos);
            size_t list_pos = pos + 2;
            size_t list_end = std::min(pos + ext_len, list_pos + list_len);
            while (list_pos + 3 <= list_end) {
                uint8_t name_type = data[list_pos];
                uint16_t name_len = read_u16_be(data + list_pos + 1);
                list_pos += 3;
                if (list_pos + name_len > list_end) break;
                if (name_type == 0x00 && name_len > 0 && name_len <= 253) {
                    std::string host(reinterpret_cast<const char*>(data + list_pos), name_len);
                    return to_lower_str(std::move(host));
                }
                list_pos += name_len;
            }
        }
        pos += ext_len;
    }
    return std::nullopt;
}

std::optional<std::string> DnsSniInspector::extract_http_host(const uint8_t* data, size_t len) {
    if (!data || len < 12) return std::nullopt;
    size_t inspect_len = std::min<size_t>(len, 4096);
    std::string text(reinterpret_cast<const char*>(data), inspect_len);

    // Quick sanity check for HTTP method prefix
    static constexpr const char* kMethods[] = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "
    };
    bool is_http = false;
    for (const char* m : kMethods) {
        if (text.rfind(m, 0) == 0) {
            is_http = true;
            break;
        }
    }
    if (!is_http) return std::nullopt;

    // Handle HTTP CONNECT host:port directly
    if (text.rfind("CONNECT ", 0) == 0) {
        auto sp = text.find(' ', 8);
        if (sp != std::string::npos && sp > 8) {
            std::string authority = text.substr(8, sp - 8);
            auto colon = authority.rfind(':');
            if (colon != std::string::npos) authority = authority.substr(0, colon);
            if (!authority.empty()) return to_lower_str(authority);
        }
    }

    std::string lower = to_lower_str(text);
    size_t pos = lower.find("\r\nhost:");
    size_t skip = 7;
    if (pos == std::string::npos) {
        pos = lower.find("\nhost:");
        skip = 6;
    }
    if (pos == std::string::npos) return std::nullopt;

    size_t val_start = pos + skip;
    while (val_start < lower.size() && (lower[val_start] == ' ' || lower[val_start] == '\t')) {
        ++val_start;
    }
    size_t val_end = lower.find_first_of("\r\n", val_start);
    if (val_end == std::string::npos) val_end = lower.size();
    std::string host = lower.substr(val_start, val_end - val_start);
    // Trim trailing spaces and optional :port
    while (!host.empty() && (host.back() == ' ' || host.back() == '\t')) host.pop_back();
    if (!host.empty() && host.front() != '[') {
        auto colon = host.rfind(':');
        if (colon != std::string::npos) host = host.substr(0, colon);
    }
    return host.empty() ? std::nullopt : std::optional<std::string>(host);
}

bool DnsSniInspector::domain_matches(const std::string& pattern, const std::string& hostname) {
    if (pattern.empty() || hostname.empty()) return false;
    std::string pat = to_lower_str(pattern);
    std::string host = to_lower_str(hostname);
    while (!pat.empty() && pat.back() == '.') pat.pop_back();
    while (!host.empty() && host.back() == '.') host.pop_back();

    if (pat.rfind("*.", 0) == 0) {
        std::string suffix = pat.substr(2);
        if (suffix.empty()) return false;
        if (host == suffix) return true; // *.example.com matches example.com too
        if (host.size() > suffix.size() + 1) {
            size_t offset = host.size() - suffix.size();
            if (host[offset - 1] == '.' && host.compare(offset, suffix.size(), suffix) == 0) {
                return true;
            }
        }
        return false;
    }
    return pat == host;
}

void DomainIpCache::record_domain_ips(const std::string& domain, const std::vector<DnsResolvedRecord>& records) {
    if (domain.empty() || records.empty()) return;
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& rec : records) {
        if (!rec.is_ipv6 && rec.ipv4_net != 0) {
            CachedEntry e;
            e.domain = to_lower_str(domain);
            e.ip_str = rec.ip_str;
            e.expires_at = now + std::chrono::seconds(rec.ttl_sec);
            v4_map_[rec.ipv4_net] = std::move(e);
        }
    }
}

void DomainIpCache::record_single_ip_v4(const std::string& domain, uint32_t ip_net, const std::string& ip_str, uint32_t ttl_sec) {
    if (domain.empty() || ip_net == 0) return;
    std::lock_guard<std::mutex> lock(mu_);
    CachedEntry e;
    e.domain = to_lower_str(domain);
    e.ip_str = ip_str;
    e.expires_at = std::chrono::steady_clock::now() + std::chrono::seconds(ttl_sec);
    v4_map_[ip_net] = std::move(e);
}

std::optional<std::string> DomainIpCache::lookup_v4(uint32_t ip_net) const {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mu_);
    auto it = v4_map_.find(ip_net);
    if (it == v4_map_.end()) return std::nullopt;
    if (it->second.expires_at < now) return std::nullopt;
    return it->second.domain;
}

std::vector<std::string> DomainIpCache::get_ips_for_pattern(const std::string& domain_pattern) const {
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& [ip, entry] : v4_map_) {
        if (entry.expires_at < now) continue;
        if (DnsSniInspector::domain_matches(domain_pattern, entry.domain)) {
            if (!entry.ip_str.empty() && seen.insert(entry.ip_str).second) {
                out.push_back(entry.ip_str);
            }
        }
    }
    return out;
}

void DomainIpCache::prune_expired() {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = v4_map_.begin(); it != v4_map_.end();) {
        if (it->second.expires_at < now) it = v4_map_.erase(it);
        else ++it;
    }
}

void DomainIpCache::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    v4_map_.clear();
}

} // namespace zenith
